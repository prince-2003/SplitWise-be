import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { computeKid } from "@/utils/crypto";
import { runInTransaction } from "@/utils/db";
import {
  DeviceRevocationNotification,
  emitDeviceRevocationNotifications,
  MAX_DEVICES,
  parsePublicKeyJwk,
  recordDeviceRevocations,
  upsertPersonPublicKey,
} from "@/utils/deviceKeys";
import { logger } from "@/utils/logger";
import {
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import type { Jwk } from '@/utils/crypto';
import type { KeyEntry } from '@/utils/deviceKeys';
import type { BalanceKeyOp } from '@/utils/deviceKeys';

export const TTL_MS = 5 * 60 * 1000;
export const MAX_PENDING_APPROVALS = 5;
export const OTP_RESEND_COOLDOWN_MS = 30 * 1000;
export const OTP_EMAIL_WINDOW_MS = 15 * 60 * 1000;
export const MAX_OTP_REQUESTS_PER_EMAIL = 10;

export const deviceAuthLogger = logger.child({ component: "deviceAuth" });

export function emitAccountInvalidation(
  personId: string,
  actor?: QueryInvalidationActor
): void {
  notifyTrustedQueryInvalidation(
    [personId],
    [
      ["account", "approvals"],
      ["account", "devices"],
    ],
    actor
  );
  notifyQueryInvalidation([personId], [["user", personId, "groups"]], actor);
}

/**
 * Registers a device's ECDSA P-256 public key in `Person.publicKeys[]` and across the groups the
 * user belongs to, returning `{ groupId, groupSecret }[]` so the new device unlocks account-wide
 * access.
 *
 * Email-verification gate: group membership is created by OTHER people typing an email address,
 * so for an account that never proved it owns its email (`Person.emailVerifiedAt` null) only the
 * groups it has already accessed (>= 1 device key on its Balance there) are unlocked. Groups that
 * merely invited the email stay locked (`lockedCount`) until the owner verifies the address.
 */
export async function authorizeKeyAcrossAllGroups(
  personId: string,
  publicKeyJwk: Jwk,
  deviceLabel?: string
): Promise<{
  kid: string;
  secrets: { groupId: string; groupSecret: string }[];
  lockedCount: number;
}> {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const label = (deviceLabel || "Browser device").slice(0, 60);
  const now = new Date();

  const { secrets, revocations, lockedCount } = await runInTransaction(async (session) => {
    await upsertPersonPublicKey(
      personId,
      {
        kid,
        jwk: safeJwk,
        label,
        addedAt: now.toISOString(),
      },
      session
    );

    const memberGroups = await Group.find({ members: personId })
      .select("+groupSecret")
      .session(session)
      .lean();
    if (memberGroups.length === 0) {
      return {
        secrets: [] as { groupId: string; groupSecret: string }[],
        revocations: [] as DeviceRevocationNotification[],
        lockedCount: 0,
      };
    }

    const existingBalances = await Balance.find({
      person: personId,
      group: { $in: memberGroups.map((g) => g._id) },
    })
      .session(session)
      .lean();
    const balanceByGroup = new Map<string, (typeof existingBalances)[number]>();
    for (const b of existingBalances) {
      balanceByGroup.set(b.group.toString(), b);
    }

    const owner = await Person.findById(personId)
      .select("emailVerifiedAt")
      .session(session)
      .lean();
    const emailVerified = Boolean(owner?.emailVerifiedAt);
    const groups = emailVerified
      ? memberGroups
      : memberGroups.filter((g) => {
          const keys = balanceByGroup.get(g._id.toString())?.publicKeys;
          return Array.isArray(keys) && keys.length > 0;
        });
    const locked = memberGroups.length - groups.length;

    const evictedDevices = new Map<string, Jwk>();
    const bulkOps: BalanceKeyOp[] = [];
    const groupSecrets: { groupId: string; groupSecret: string }[] = [];

    for (const g of groups) {
      const gid = g._id.toString();
      const balanceDoc = balanceByGroup.get(gid);
      const keys: KeyEntry[] = Array.isArray(balanceDoc?.publicKeys)
        ? [...balanceDoc.publicKeys]
        : [];

      const existingIdx = keys.findIndex((k) => k.kid === kid);
      if (existingIdx >= 0) {
        keys[existingIdx] = {
          ...keys[existingIdx],
          jwk: safeJwk,
          label,
          trustedForAccount: true,
        };
      } else {
        while (keys.length >= MAX_DEVICES) {
          const evicted = keys.shift();
          const evictedJwk = evicted?.jwk || evicted;
          if (evictedJwk?.x && evictedJwk?.y) {
            const evictedKid = evicted?.kid || computeKid(evictedJwk);
            if (evictedKid !== kid && !evictedDevices.has(evictedKid)) {
              evictedDevices.set(evictedKid, evictedJwk);
            }
          }
        }
        keys.push({ kid, jwk: safeJwk, label, trustedForAccount: true, addedAt: now });
      }

      if (balanceDoc) {
        bulkOps.push({
          updateOne: {
            filter: { _id: balanceDoc._id },
            update: { $set: { publicKeys: keys, claimToken: null, claimTokenExpiresAt: null } },
          },
        });
      } else {
        bulkOps.push({
          updateOne: {
            filter: { person: personId, group: g._id },
            update: {
              $set: { publicKeys: keys, claimToken: null, claimTokenExpiresAt: null },
              $setOnInsert: { amount: 0, amountPaise: 0 },
            },
            upsert: true,
          },
        });
      }
      groupSecrets.push({ groupId: gid, groupSecret: g.groupSecret });
    }

    if (bulkOps.length > 0) {
      await Balance.bulkWrite(bulkOps, { session });
    }

    const revocationsToEmit = [];
    for (const [evictedKid, evictedJwk] of evictedDevices.entries()) {
      const stillPresent = bulkOps.some((op) =>
        (op.updateOne.update.$set.publicKeys || []).some(
          (k) =>
            (k.kid || (k.jwk?.x && k.jwk?.y ? computeKid(k.jwk) : "")) === evictedKid
        )
      );
      if (!stillPresent) {
        revocationsToEmit.push({
          kid: evictedKid,
          jwk: evictedJwk,
          removeFromPerson: true,
          reason: "max_devices_evicted",
        });
      }
    }

    const txRevocations =
      revocationsToEmit.length > 0
        ? await recordDeviceRevocations(personId, revocationsToEmit, session)
        : [];

    return { secrets: groupSecrets, revocations: txRevocations, lockedCount: locked };
  });

  // Notify any devices evicted due to MAX_DEVICES cap strictly after commit
  if (revocations.length > 0) {
    emitDeviceRevocationNotifications(personId, revocations);
  }

  deviceAuthLogger.info("device_auth.key_authorized_across_groups", {
    personId,
    kid,
    groupCount: secrets.length,
    lockedCount,
    evictedCount: revocations.length,
  });

  return { kid, secrets, lockedCount };
}
