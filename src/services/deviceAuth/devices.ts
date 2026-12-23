import { Balance } from "@/models/balance";
import { Person } from "@/models/user";
import { computeKid } from "@/utils/crypto";
import { runInTransaction } from "@/utils/db";
import {
  emitDeviceRevocationNotifications,
  matchesKid,
  recordDeviceRevocations,
  removePersonPublicKey,
} from "@/utils/deviceKeys";
import { NotFoundError } from "@/utils/errors";
import { QueryInvalidationActor } from "@/ws/deviceAuthWs";
import { deviceAuthLogger, emitAccountInvalidation } from "./shared";
import type { Jwk } from '@/utils/crypto';
import type { KeyEntry } from '@/utils/deviceKeys';
import type { BalanceKeyOp } from '@/utils/deviceKeys';

/** Lists all unique linked devices across Person.publicKeys and every group the user belongs to. */
export const listAccountDevices = async (personId: string) => {
  const [person, balances] = await Promise.all([
    Person.findById(personId).select("publicKeys").lean(),
    Balance.find({ person: personId }).lean(),
  ]);

  const byKid = new Map<
    string,
    {
      kid: string;
      legacyKid?: string;
      label: string;
      addedAt: string | null;
      groupCount: number;
    }
  >();

  const personKeys = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
  for (const e of personKeys) {
    const jwk = e?.jwk || e;
    if (!jwk?.x || !jwk?.y) continue;
    const canonicalKid = computeKid(jwk);
    if (!byKid.has(canonicalKid)) {
      byKid.set(canonicalKid, {
        kid: canonicalKid,
        ...(e.kid && e.kid !== canonicalKid ? { legacyKid: e.kid } : {}),
        label: e.label || "Linked device",
        addedAt: e.addedAt ? new Date(e.addedAt).toISOString() : null,
        groupCount: 0,
      });
    }
  }

  for (const b of balances) {
    const entries: KeyEntry[] = Array.isArray(b.publicKeys) ? b.publicKeys : [];
    const seenInGroup = new Set<string>();
    for (const e of entries) {
      const jwk = e?.jwk || e;
      if (!jwk?.x || !jwk?.y) continue;
      const canonicalKid = computeKid(jwk);
      if (seenInGroup.has(canonicalKid)) continue;
      seenInGroup.add(canonicalKid);

      const existing = byKid.get(canonicalKid);
      if (existing) {
        existing.groupCount += 1;
        if (e.kid && e.kid !== canonicalKid) existing.legacyKid = e.kid;
      } else {
        byKid.set(canonicalKid, {
          kid: canonicalKid,
          ...(e.kid && e.kid !== canonicalKid ? { legacyKid: e.kid } : {}),
          label: e.label || "Linked device",
          addedAt: e.addedAt ? new Date(e.addedAt).toISOString() : null,
          groupCount: 1,
        });
      }
    }
  }

  return Array.from(byKid.values());
};

/** Revokes a device key by kid across Person.publicKeys and ALL groups the user belongs to. */
export const revokeAccountDevice = async (
  personId: string,
  kid: string,
  actor?: QueryInvalidationActor
) => {
  const { removedCount, notifications } = await runInTransaction(async (session) => {
    const personRemovedJwk = await removePersonPublicKey(personId, kid, session);
    const balances = await Balance.find({ person: personId }).session(session).lean();
    let count = 0;
    let removedJwk: Jwk | null = personRemovedJwk;
    const bulkOps: BalanceKeyOp[] = [];

    for (const balance of balances) {
      const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
      const filtered = existing.filter((e) => {
        const jwk = e?.jwk || e;
        const match = matchesKid(kid, jwk, e?.kid);
        if (match && !removedJwk && jwk?.x && jwk?.y) {
          removedJwk = jwk;
        }
        return !match;
      });

      if (filtered.length !== existing.length) {
        bulkOps.push({
          updateOne: {
            filter: { _id: balance._id },
            update: { $set: { publicKeys: filtered } },
          },
        });
        count += 1;
      }
    }

    if (count === 0 && !personRemovedJwk) {
      throw new NotFoundError("Device not found.");
    }

    if (bulkOps.length > 0) {
      await Balance.bulkWrite(bulkOps, { session });
    }

    const personPushDoc = await Person.findById(personId)
      .select("+pushSubscriptions")
      .session(session)
      .lean();
    if (
      Array.isArray(personPushDoc?.pushSubscriptions) &&
      personPushDoc.pushSubscriptions.some((s) => s?.kid === kid)
    ) {
      await Person.updateOne(
        { _id: personId },
        { $pull: { pushSubscriptions: { kid } } },
        { session }
      );
    }

    const revNotifications = await recordDeviceRevocations(
      personId,
      [
        {
          kid,
          jwk: removedJwk,
          removeFromPerson: false,
          reason: "account_device_revoked",
        },
      ],
      session
    );

    return { removedCount: count, notifications: revNotifications };
  });

  emitDeviceRevocationNotifications(personId, notifications);
  emitAccountInvalidation(personId, actor);

  deviceAuthLogger.info("device_auth.account_device_revoked", {
    personId,
    kid,
    removedGroupsCount: removedCount,
  });
};
