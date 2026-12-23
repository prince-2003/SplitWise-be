import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Person } from "@/models/user";
import { generateToken, sha256Hex } from "@/utils/crypto";
import { DeviceLimitOptions, parsePublicKeyJwk } from "@/utils/deviceKeys";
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
import type { Jwk } from '@/utils/crypto';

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
      if (!used) throw invalidLink();
    }
  );
  await clearPendingApprovalsForPerson(personId, { personId, kid });
  emitAccountInvalidation(personId, { personId, kid });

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
  const { kid, secrets: groups, lockedCount, removedDevice } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel,
    { keepKid: actor?.kid }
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
