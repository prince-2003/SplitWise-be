import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { computeKid } from "@/utils/crypto";
import {
  MAX_DEVICES,
  parsePublicKeyJwk,
  recordDeviceRevocationsAndNotify,
  upsertPersonPublicKey,
} from "@/utils/deviceKeys";
import { logger } from "@/utils/logger";
import {
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";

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
 * Registers a device's ECDSA P-256 public key in `Person.publicKeys[]` and across all groups
 * the user belongs to, returning `{ groupId, groupSecret }[]` so the new device unlocks
 * account-wide access.
 */
export async function authorizeKeyAcrossAllGroups(
  personId: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{ kid: string; secrets: { groupId: string; groupSecret: string }[] }> {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const label = (deviceLabel || "Browser device").slice(0, 60);
  const now = new Date();

  await upsertPersonPublicKey(personId, {
    kid,
    jwk: safeJwk,
    label,
    addedAt: now.toISOString(),
  });

  const groups = await Group.find({ members: personId }).select("+groupSecret").lean();
  if (groups.length === 0) {
    deviceAuthLogger.info("device_auth.key_authorized_across_groups", {
      personId,
      kid,
      groupCount: 0,
      evictedCount: 0,
    });
    return { kid, secrets: [] };
  }

  const groupIds = groups.map((g) => g._id);
  const existingBalances = await Balance.find({
    person: personId,
    group: { $in: groupIds },
  }).lean();
  const balanceByGroup = new Map<string, any>();
  for (const b of existingBalances) {
    balanceByGroup.set(b.group.toString(), b);
  }

  const evictedDevices = new Map<string, Record<string, any>>();
  const bulkOps: any[] = [];
  const secrets: { groupId: string; groupSecret: string }[] = [];

  for (const g of groups) {
    const gid = g._id.toString();
    const balanceDoc = balanceByGroup.get(gid);
    const keys: any[] = Array.isArray(balanceDoc?.publicKeys)
      ? [...balanceDoc.publicKeys]
      : [];

    const existingIdx = keys.findIndex((k: any) => k.kid === kid);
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
          update: { $set: { publicKeys: keys, claimToken: null } },
        },
      });
    } else {
      bulkOps.push({
        updateOne: {
          filter: { person: personId, group: g._id },
          update: {
            $set: { publicKeys: keys, claimToken: null },
            $setOnInsert: { amount: 0 },
          },
          upsert: true,
        },
      });
    }
    secrets.push({ groupId: gid, groupSecret: g.groupSecret });
  }

  if (bulkOps.length > 0) {
    await Balance.bulkWrite(bulkOps);
  }

  // Notify any devices evicted due to MAX_DEVICES cap
  const revocationsToEmit = [];
  for (const [evictedKid, evictedJwk] of evictedDevices.entries()) {
    const stillPresent = bulkOps.some((op) =>
      (op.updateOne.update.$set.publicKeys || []).some(
        (k: any) =>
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
  if (revocationsToEmit.length > 0) {
    await recordDeviceRevocationsAndNotify(personId, revocationsToEmit);
  }

  deviceAuthLogger.info("device_auth.key_authorized_across_groups", {
    personId,
    kid,
    groupCount: secrets.length,
    evictedCount: revocationsToEmit.length,
  });

  return { kid, secrets };
}
