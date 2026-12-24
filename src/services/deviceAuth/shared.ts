import type mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { runInTransaction } from "@/utils/db";
import {
  capGroupKeys,
  DeviceLimitOptions,
  emitDeviceRevocationNotifications,
  matchesKid,
  parsePublicKeyJwk,
  pickDeviceToRemove,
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
import type { DeviceRevocationTarget, KeyEntry } from '@/utils/deviceKeys';
import type { BalanceKeyOp } from '@/utils/deviceKeys';

export const TTL_MS = 5 * 60 * 1000;
/** Per account. Above what one network may open (see MAX_OTP_REQUESTS_PER_EMAIL), so it cannot fill it alone. */
export const MAX_PENDING_APPROVALS = 30;
export const OTP_RESEND_COOLDOWN_MS = 30 * 1000;
export const OTP_EMAIL_WINDOW_MS = 15 * 60 * 1000;
/** Per email and network; `overEmailLimit` adds a much higher total per email. */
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
 * For a client that can show the list: 409 with the devices when `kid` does not fit and no valid one
 * was chosen. Call it once the proof is known to be good and before using it up, so that asking
 * costs nothing. The transaction that adds the key decides again.
 */
export async function assertDeviceChoice(
  personId: string,
  kid: string,
  limit: DeviceLimitOptions
): Promise<void> {
  if (!limit.mustChoose) return;
  const account = await Person.findById(personId).select("publicKeys").lean();
  pickDeviceToRemove(account?.publicKeys ?? [], kid, limit);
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
 *
 * On a full account one device is removed (see `pickDeviceToRemove`); `removedDevice` is its label.
 * `useProof` runs in the same transaction: a one-time proof is used up exactly when the key is added.
 */
export async function authorizeKeyAcrossAllGroups(
  personId: string,
  publicKeyJwk: Jwk,
  deviceLabel?: string,
  limit: DeviceLimitOptions = {},
  useProof?: (session: mongoose.ClientSession) => Promise<void>
): Promise<{
  kid: string;
  secrets: { groupId: string; groupSecret: string }[];
  lockedCount: number;
  removedDevice?: string;
}> {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const label = (deviceLabel || "Browser device").slice(0, 60);
  const now = new Date();

  const { secrets, revocations, lockedCount, removedDevice } = await runInTransaction(async (session) => {
    await useProof?.(session);
    const account = await upsertPersonPublicKey(
      personId,
      {
        kid,
        jwk: safeJwk,
        label,
        addedAt: now.toISOString(),
      },
      session,
      limit
    );

    const memberGroups = await Group.find({ members: personId })
      .select("+groupSecret")
      .session(session)
      .lean();
    if (memberGroups.length === 0) {
      return {
        secrets: [] as { groupId: string; groupSecret: string }[],
        revocations: account.notifications,
        lockedCount: 0,
        removedDevice: account.removedDevice,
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

    const droppedKeys = new Map<string, DeviceRevocationTarget>();
    const bulkOps: BalanceKeyOp[] = [];
    const groupSecrets: { groupId: string; groupSecret: string }[] = [];

    for (const g of groups) {
      const gid = g._id.toString();
      const balanceDoc = balanceByGroup.get(gid);
      let keys: KeyEntry[] = Array.isArray(balanceDoc?.publicKeys)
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
        keys.push({ kid, jwk: safeJwk, label, trustedForAccount: true, addedAt: now });
        const capped = capGroupKeys(keys, account.accountKeys);
        keys = capped.keys;
        for (const d of capped.dropped) droppedKeys.set(d.kid, d);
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

    const goneEverywhere = [...droppedKeys.values()].filter(
      (d) =>
        !bulkOps.some((op) =>
          op.updateOne.update.$set.publicKeys.some((k) => matchesKid(d.kid, k.jwk ?? k, k.kid))
        )
    );
    const dropped = await recordDeviceRevocations(personId, goneEverywhere, session);

    return {
      secrets: groupSecrets,
      revocations: [...account.notifications, ...dropped],
      lockedCount: locked,
      removedDevice: account.removedDevice,
    };
  });

  // Notify any devices removed by the limit strictly after commit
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

  return { kid, secrets, lockedCount, removedDevice: removedDevice?.label };
}
