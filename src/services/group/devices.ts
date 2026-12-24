import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { computeKid, generateToken } from "@/utils/crypto";
import { runInTransaction } from "@/utils/db";
import { announceAccountAccess } from "@/services/accountAlerts";
import { assertDeviceChoice } from "@/services/deviceAuth/shared";
import {
  consumeEmailProof,
  invalidProofError,
  isEmailProofValid,
} from "@/services/emailVerification";
import {
  capGroupKeys,
  DeviceLimitOptions,
  DeviceRevocationNotification,
  emitDeviceRevocationNotifications,
  matchesKid,
  parsePublicKeyJwk,
  recordDeviceRevocations,
  upsertPersonPublicKey,
} from "@/utils/deviceKeys";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from "@/utils/errors";
import { serializeError } from "@/utils/logger";
import { sendPushToPerson } from "@/utils/webPush";
import {
  notifyMemberRecoveryIssued,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import { groupLogger, maskEmail } from "./shared";
import { UNTRUSTED_REVOKE_TRUSTED_MESSAGE } from '@contract/index';
import type { Jwk } from "@/utils/crypto";
import type { KeyEntry } from "@/utils/deviceKeys";
import type { MemberDoc } from "./shared";

async function isKidActiveInOtherGroups(
  personId: string,
  excludeGroupId: string,
  kid: string,
  session?: mongoose.ClientSession
): Promise<boolean> {
  const query = Balance.find({
    person: personId,
    group: { $ne: excludeGroupId },
  }).select("publicKeys");
  if (session) query.session(session);
  const otherBalances = await query.lean();
  return otherBalances.some((b) => {
    const entries: KeyEntry[] = Array.isArray(b.publicKeys) ? b.publicKeys : [];
    return entries.some((e) => matchesKid(kid, e?.jwk || e, e?.kid));
  });
}

/**
 * Generates a single-use link token: 5 minutes for a member's own link, 15 for an owner's recovery
 * link, whose receiver also has to wait for an emailed code.
 */
export const createDeviceLinkToken = async (
  groupId: string,
  personId: string,
  trusted = true,
  creatorKid?: string
): Promise<{ linkToken: string; expiresAt: Date }> => {
  const linkToken = generateToken();
  const minutes = !trusted && !creatorKid ? 15 : 5;
  const expiresAt = new Date(Date.now() + minutes * 60 * 1000);
  const updated = await Balance.findOneAndUpdate(
    { group: groupId, person: personId },
    {
      $set: {
        deviceLinkToken: linkToken,
        deviceLinkExpiresAt: expiresAt,
        deviceLinkTrusted: trusted,
        deviceLinkKid: creatorKid ?? null,
      },
    },
    { returnDocument: 'after' }
  );
  if (!updated) throw new NotFoundError("Member balance record not found.");

  groupLogger.info("group.device_link_created", {
    groupId,
    personId,
    trusted,
  });

  return { linkToken, expiresAt };
};

export const LINK_REQUIRES_EMAIL_VERIFICATION = "LINK_REQUIRES_EMAIL_VERIFICATION";

/** Members always make a link with a signed request, so theirs carries a kid; the owner's never does. */
const isOwnerIssuedLink = (link: { deviceLinkTrusted?: boolean; deviceLinkKid?: string | null }) =>
  !link.deviceLinkTrusted && !link.deviceLinkKid;

type DeviceLink = {
  deviceLinkTrusted?: boolean;
  deviceLinkKid?: string | null;
  publicKeys?: KeyEntry[] | null;
};

/** A member's link works only while the device that made it still holds the group with the same trust. */
const isCreatorGone = (link: DeviceLink) =>
  !isOwnerIssuedLink(link) &&
  !(link.publicKeys ?? []).some(
    (k) =>
      Boolean(link.deviceLinkKid) &&
      matchesKid(link.deviceLinkKid!, k?.jwk ?? k, k?.kid) &&
      (!link.deviceLinkTrusted || k.trustedForAccount !== false)
  );

/**
 * Consumes a deviceLinkToken and registers the new device's ECDSA public key (deduplicated).
 * The owner sees the token of a recovery link, so such a link also needs an `emailProofToken`
 * (purpose group_recovery) for the member's own inbox. A missing or wrong one does not use up the link.
 */
export const completeDeviceLink = async (
  groupId: string,
  linkToken: string,
  publicKeyJwk: Jwk,
  deviceLabel?: string,
  choice: DeviceLimitOptions = {},
  emailProofToken?: string
): Promise<{
  personId: string;
  person: { _id: string; name: string; email: string };
  trustedForAccount: boolean;
  removedDevice?: string;
}> => {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const label = (deviceLabel || "Linked device").slice(0, 60);
  const addedAt = new Date().toISOString();
  const usableLink = () => ({
    group: groupId,
    deviceLinkToken: linkToken,
    deviceLinkExpiresAt: { $gt: new Date() },
  });

  const link = await Balance.findOne(usableLink())
    .select("person deviceLinkTrusted deviceLinkKid publicKeys")
    .lean();
  const invalidLink = () => new ForbiddenError("Invalid or expired device link token.");
  if (link && isCreatorGone(link)) throw invalidLink();
  if (link && isOwnerIssuedLink(link)) {
    const email = (await Person.findById(link.person).select("email").lean())?.email ?? "";
    if (!emailProofToken) {
      // Older apps show this message as it is; newer ones ask for the code.
      throw new ConflictError(
        "This link now needs a code sent to the member's email. Reload Splitr to update it, then open the link again.",
        { code: LINK_REQUIRES_EMAIL_VERIFICATION, maskedEmail: maskEmail(email) }
      );
    }
    if (!(await isEmailProofValid(emailProofToken, email, "group_recovery"))) {
      throw invalidProofError();
    }
  }
  // Other links only reach this group and never push out an account device.
  if (choice.mustChoose && link?.deviceLinkTrusted) {
    await assertDeviceChoice(String(link.person), kid, {
      ...choice,
      keepKid: link.deviceLinkKid ?? undefined,
    });
  }

  const { personIdStr, personDoc, trustedForAccount, notifications, removedDevice } =
    await runInTransaction(async (session) => {
      const balance = await Balance.findOneAndUpdate(
        usableLink(),
        {
          $set: {
            deviceLinkToken: null,
            deviceLinkExpiresAt: null,
            deviceLinkTrusted: false,
            claimToken: null,
            claimTokenExpiresAt: null,
          },
        },
        { new: false, session }
      ).populate<{ person: MemberDoc & { name: string; email: string } }>("person", "name email");

      if (!balance || isCreatorGone(balance)) throw invalidLink();

      const trusted = Boolean(balance.deviceLinkTrusted);
      const pDoc = balance.person;
      const pIdStr = pDoc._id.toString();
      if (isOwnerIssuedLink(balance)) {
        await consumeEmailProof(emailProofToken, pDoc.email, "group_recovery", session);
      }

      // The account list first: it decides who is removed, and this group's list follows it.
      const account = trusted
        ? await upsertPersonPublicKey(
            pIdStr,
            { kid, jwk: safeJwk, label, addedAt },
            session,
            { ...choice, keepKid: balance.deviceLinkKid ?? undefined }
          )
        : {
            accountKeys: ((await Person.findById(pIdStr).select("publicKeys").session(session).lean())
              ?.publicKeys ?? []) as KeyEntry[],
            removedDevice: undefined,
            notifications: [],
          };
      const removedKid = account.removedDevice?.kid;
      // `balance` was read before the account step removed that device from it.
      const existingKeys = (Array.isArray(balance.publicKeys) ? balance.publicKeys : []).filter(
        (k) => !removedKid || !matchesKid(removedKid, k?.jwk || k, k?.kid)
      );
      const existingIdx = existingKeys.findIndex((k) => k.kid === kid);

      if (existingIdx >= 0) {
        existingKeys[existingIdx] = {
          ...existingKeys[existingIdx],
          kid,
          label,
          jwk: safeJwk,
          trustedForAccount:
            trusted || existingKeys[existingIdx].trustedForAccount === true,
        };
      } else {
        existingKeys.push({
          kid,
          label,
          addedAt,
          trustedForAccount: trusted,
          jwk: safeJwk,
        });
      }
      const capped =
        existingIdx >= 0
          ? { keys: existingKeys, dropped: [] }
          : capGroupKeys(existingKeys, [...account.accountKeys, { kid, jwk: safeJwk }]);

      await Balance.updateOne(
        { _id: balance._id },
        { $set: { publicKeys: capped.keys } },
        { session }
      );

      const goneEverywhere = [];
      for (const dropped of capped.dropped) {
        if (!(await isKidActiveInOtherGroups(pIdStr, groupId, dropped.kid, session))) {
          goneEverywhere.push(dropped);
        }
      }
      const txNotifications: DeviceRevocationNotification[] = [
        ...account.notifications,
        ...(await recordDeviceRevocations(pIdStr, goneEverywhere, session)),
      ];

      return {
        personIdStr: pIdStr,
        personDoc: pDoc,
        trustedForAccount: trusted,
        notifications: txNotifications,
        removedDevice: account.removedDevice?.label,
      };
    });

  if (notifications.length > 0) {
    emitDeviceRevocationNotifications(personIdStr, notifications);
  }

  notifyQueryInvalidation(
    [personIdStr],
    [
      ["group", groupId, "devices"],
      ["account", "devices"],
    ],
    { personId: personIdStr, kid }
  );

  // A group-only device cannot reach the account.
  if (trustedForAccount) announceAccountAccess(personIdStr, "link_sign_in", kid);

  groupLogger.info("group.device_link_completed", {
    groupId,
    personId: personIdStr,
    kid,
    trustedForAccount,
    evictedCount: notifications.length,
  });

  return {
    personId: personIdStr,
    person: {
      _id: personIdStr,
      name: personDoc.name,
      email: personDoc.email,
    },
    trustedForAccount,
    removedDevice,
  };
};

/** Lists all linked devices (kid, label, addedAt) for the authenticated member. */
export const listMyDevices = async (groupId: string, personId: string) => {
  const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
  if (!balance) throw new NotFoundError("Member balance record not found.");

  const entries: KeyEntry[] = Array.isArray(balance.publicKeys)
    ? balance.publicKeys
    : [];

  return entries.map((e) => {
    const jwk = e.jwk || e;
    return {
      kid: e.kid || computeKid(jwk),
      label: e.label || "Linked device",
      addedAt: e.addedAt || null,
    };
  });
};

export { UNTRUSTED_REVOKE_TRUSTED_MESSAGE };

async function isKidAccountTrusted(
  personId: string,
  kid: string,
  session?: mongoose.ClientSession
): Promise<boolean> {
  const query = Person.findById(personId).select("publicKeys");
  if (session) query.session(session);
  const person = await query.lean();
  const keys: KeyEntry[] = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
  return keys.some((e) => matchesKid(kid, e?.jwk || e, e?.kid));
}

/**
 * Revokes a specific linked device key by its `kid`.
 *
 * `callerTrusted === false` (a group-only key, e.g. from a member-recovery link) may only remove
 * group-only keys (`trustedForAccount === false`) in this group, and never touches
 * `Person.publicKeys` or emits account-wide revocations.
 */
export const revokeMyDevice = async (
  groupId: string,
  personId: string,
  kid: string,
  actor?: QueryInvalidationActor,
  options: { callerTrusted?: boolean } = {}
) => {
  const callerTrusted = options.callerTrusted !== false;
  const { stillActiveElsewhere, notifications } = await runInTransaction(
    async (session) => {
      const balance = await Balance.findOne({
        group: groupId,
        person: personId,
      }).session(session);
      if (!balance) throw new NotFoundError("Member balance record not found.");

      const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
      let removedBalanceJwk: Jwk | null = null;
      let removesTrustedEntry = false;
      const filtered = existing.filter((e) => {
        const jwk = e.jwk || e;
        const match = matchesKid(kid, jwk, e.kid);
        if (match && !removedBalanceJwk && jwk?.x && jwk?.y) {
          removedBalanceJwk = jwk;
        }
        if (match && e?.trustedForAccount !== false) {
          removesTrustedEntry = true;
        }
        return !match;
      });

      if (filtered.length === existing.length) {
        throw new NotFoundError("Device not found.");
      }

      if (
        !callerTrusted &&
        (removesTrustedEntry || (await isKidAccountTrusted(personId, kid, session)))
      ) {
        throw new ForbiddenError(UNTRUSTED_REVOKE_TRUSTED_MESSAGE);
      }

      balance.publicKeys = filtered;
      balance.markModified("publicKeys");
      await balance.save({ session });

      if (!callerTrusted) {
        // Group-only callers can only drop group-only keys from this group: no account-wide effects.
        return {
          stillActiveElsewhere: await isKidActiveInOtherGroups(
            personId,
            groupId,
            kid,
            session
          ),
          notifications: [] as DeviceRevocationNotification[],
        };
      }

      // Only kill the user's account-wide WS session & remove from Person.publicKeys if inactive in all other groups
      const activeElsewhere = await isKidActiveInOtherGroups(
        personId,
        groupId,
        kid,
        session
      );
      const txNotifications: DeviceRevocationNotification[] = !activeElsewhere
        ? await recordDeviceRevocations(
            personId,
            [
              {
                kid,
                jwk: removedBalanceJwk,
                removeFromPerson: true,
                reason: "group_device_revoked",
              },
            ],
            session
          )
        : [];

      return {
        stillActiveElsewhere: activeElsewhere,
        notifications: txNotifications,
      };
    }
  );

  if (notifications.length > 0) {
    emitDeviceRevocationNotifications(personId, notifications);
  }

  notifyQueryInvalidation(
    [personId],
    [
      ["group", groupId, "devices"],
      ["account", "devices"],
    ],
    actor
  );

  groupLogger.info("group.device_revoked", {
    groupId,
    personId,
    kid,
    stillActiveElsewhere,
  });
};

/**
 * Group Owner Recovery: Allows the group creator (owner) to issue a 5-min one-time
 * recovery link for a member who lost all of their devices.
 */
export const createMemberRecoveryToken = async (
  groupId: string,
  ownerPersonId: string,
  targetPersonId: string
): Promise<{ linkToken: string; expiresAt: Date }> => {
  const group = await Group.findById(groupId).lean();
  if (!group) throw new NotFoundError("Group not found.");

  const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
  if (effectiveOwner !== ownerPersonId) {
    throw new ForbiddenError(
      "Only the group owner can issue a recovery link for another member."
    );
  }

  const isMember = group.members.some((m) => m.toString() === targetPersonId);
  if (!isMember) {
    throw new NotFoundError("Target person is not a member of this group.");
  }

  const targetPerson = await Person.findById(targetPersonId).select("email name").lean();
  if (!targetPerson || isDeletedAccountEmail(targetPerson.email)) {
    throw new BadRequestError("Cannot create a recovery link for a deleted account.");
  }

  const result = await createDeviceLinkToken(groupId, targetPersonId, false);

  groupLogger.info("group.member_recovery_token_created", {
    groupId,
    ownerPersonId,
    targetPersonId,
  });

  await notifyMemberOfRecoveryLink(group, ownerPersonId, targetPersonId);

  return result;
};

/**
 * Tells the target member that an owner minted a recovery link for their account (WS alert to
 * their trusted devices + privacy-safe push), so a malicious or mistaken owner cannot silently
 * attach a device. Best-effort: notification failures never block issuance.
 */
async function notifyMemberOfRecoveryLink(
  group: { _id: mongoose.Types.ObjectId; name?: string | null },
  ownerPersonId: string,
  targetPersonId: string
): Promise<void> {
  const groupId = group._id.toString();
  try {
    const owner = await Person.findById(ownerPersonId).select("name").lean();
    notifyMemberRecoveryIssued(targetPersonId, {
      groupId,
      ...(group.name ? { groupName: String(group.name).slice(0, 100) } : {}),
      ...(owner?.name ? { issuedByName: String(owner.name).slice(0, 80) } : {}),
    });
  } catch (err) {
    groupLogger.warn("group.member_recovery_notify_failed", {
      groupId,
      targetPersonId,
      error: serializeError(err),
    });
  }
  void sendPushToPerson(targetPersonId, { groupId, kind: "member_recovery_issued" }).catch(
    (err) => {
      groupLogger.warn("group.member_recovery_push_failed", {
        groupId,
        targetPersonId,
        error: serializeError(err),
      });
    }
  );
}
