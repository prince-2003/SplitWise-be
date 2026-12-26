import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Person } from "@/models/user";
import { announceAccountAccess } from "@/services/accountAlerts";
import { generateToken, sha256Hex } from "@/utils/crypto";
import { DeviceLimitOptions, matchesKid, parsePublicKeyJwk } from "@/utils/deviceKeys";
import { BadRequestError, NotFoundError } from "@/utils/errors";
import { QueryInvalidationActor } from "@/ws/deviceAuthWs";
import { clearPendingApprovalsForPerson } from "./approvals";
import {
  assertDeviceChoice,
  authorizeKeyAcrossAllGroups,
  deviceAuthLogger,
  emitAccountInvalidation,
  TTL_MS,
} from "./shared";
import type { ClientSession } from "mongoose";
import type { Jwk } from '@/utils/crypto';
import type { KeyEntry } from '@/utils/deviceKeys';

/**
 * Cancels every still-usable account pairing link for this person. A pairing
 * link grants full account access to whoever opens it, so only one may ever be
 * live: creating a new one (refresh) or closing the pairing screen kills the
 * rest instead of leaving them valid until their 5-minute expiry.
 */
export const cancelAccountLinks = async (personId: string) => {
  const res = await DeviceAuthRequest.updateMany(
    {
      person: personId,
      kind: "account_link",
      status: "pending",
    },
    { $set: { status: "cancelled" } }
  );
  const cancelled = res?.modifiedCount ?? 0;
  if (cancelled > 0) {
    deviceAuthLogger.info("device_auth.account_links_cancelled", {
      personId,
      cancelled,
    });
  }
  return { cancelled };
};

/** `creatorKid`: the device showing the link, which must not be the one removed when it is used. */
export const createAccountLink = async (personId: string, creatorKid?: string) => {
  await cancelAccountLinks(personId);
  const token = generateToken();
  await DeviceAuthRequest.create({
    person: personId,
    kind: "account_link",
    kid: creatorKid,
    tokenHash: sha256Hex(token),
    status: "pending",
    expiresAt: new Date(Date.now() + TTL_MS),
  });
  deviceAuthLogger.info("device_auth.account_link_created", { personId });
  return { accountLinkToken: token };
};

/** Removing a device clears its key from the account and every group, so its links stop working too. */
async function isAccountDevice(
  personId: string,
  kid: string | undefined,
  session: ClientSession | null = null
): Promise<boolean> {
  if (!kid) return false;
  const holds = (keys?: KeyEntry[]) =>
    (keys ?? []).some((k) => k.trustedForAccount !== false && matchesKid(kid, k.jwk ?? k, k.kid));
  const person = await Person.findById(personId).select("publicKeys").session(session).lean();
  if (holds(person?.publicKeys as KeyEntry[])) return true;
  const balances = await Balance.find({ person: personId }).select("publicKeys").session(session).lean();
  return balances.some((b) => holds(b.publicKeys as KeyEntry[]));
}

export const completeAccountLink = async (
  accountLinkToken: string,
  publicKeyJwk: Jwk,
  deviceLabel?: string,
  choice: DeviceLimitOptions = {}
) => {
  // Validate the JWK curve point BEFORE consuming the one-time accountLinkToken
  const { kid: newKid } = parsePublicKeyJwk(publicKeyJwk);

  const usableLink = () => ({
    kind: "account_link" as const,
    tokenHash: sha256Hex(accountLinkToken.trim()),
    status: "pending" as const,
    expiresAt: { $gt: new Date() },
  });
  const invalidLink = () => {
    deviceAuthLogger.warn("device_auth.account_link_invalid_or_expired");
    return new BadRequestError("Account link expired or already used.");
  };
  const doc = await DeviceAuthRequest.findOne(usableLink()).lean();
  if (!doc) throw invalidLink();

  const personId = doc.person.toString();
  const person = await Person.findById(personId).select("name email").lean();
  if (!person) {
    throw new NotFoundError("Account not found.");
  }
  if (!(await isAccountDevice(personId, doc.kid))) throw invalidLink();

  const limit = { ...choice, keepKid: doc.kid };
  await assertDeviceChoice(personId, newKid, limit);
  const { kid, secrets: groups, removedDevice } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel,
    limit,
    async (session) => {
      const used = await DeviceAuthRequest.findOneAndUpdate(
        usableLink(),
        { $set: { status: "completed" } },
        { returnDocument: "after", session }
      );
      if (!used || !(await isAccountDevice(personId, doc.kid, session))) throw invalidLink();
    }
  );
  await clearPendingApprovalsForPerson(personId, { personId, kid });
  emitAccountInvalidation(personId, { personId, kid });
  announceAccountAccess(personId, "link_sign_in", kid);

  deviceAuthLogger.info("device_auth.account_link_completed", {
    personId,
    kid,
    groupCount: groups.length,
  });

  return {
    person,
    groups,
    removedDevice,
  };
};

/** Unlocks the member's groups for this device's account key (invited-only groups need a verified email). */
export const unlockInvitedGroups = async (
  personId: string,
  publicKeyJwk: Jwk,
  deviceLabel?: string,
  actor?: QueryInvalidationActor
) => {
  // A device unlocks groups for its own key only, so it cannot quietly add another one.
  const signerKid = actor?.kid;
  if (signerKid && parsePublicKeyJwk(publicKeyJwk).kid !== signerKid) {
    throw new BadRequestError("publicKeyJwk must be the key that signed the request.");
  }
  const { kid, secrets: groups, lockedCount, removedDevice } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel,
    { keepKid: signerKid },
    signerKid
      ? async (session) => {
          // Removed since the request was authenticated: do not put the key back.
          if (!(await isAccountDevice(personId, signerKid, session))) {
            throw new BadRequestError("This device has been removed.");
          }
        }
      : undefined
  );
  emitAccountInvalidation(personId, actor);
  deviceAuthLogger.info("device_auth.invited_groups_unlocked", {
    personId,
    kid,
    groupCount: groups.length,
    lockedCount,
  });
  // lockedGroupCount > 0: groups that invited this email stay locked until the account holder
  // verifies the email (POST /users/me/email-verification).
  return { groups, lockedGroupCount: lockedCount, removedDevice };
};
