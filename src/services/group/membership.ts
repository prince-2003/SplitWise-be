import { randomUUID } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Expense } from "@/models/expenses";
import { Group } from "@/models/group";
import { Settlement } from "@/models/settlement";
import { Person, IPerson } from "@/models/user";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { runInTransaction } from "@/utils/db";
import {
  CLAIM_TOKEN_EXPIRED_MESSAGE,
  newClaimTokenExpiry,
  newGroupInviteExpiry,
} from "@/utils/inviteExpiry";
import { MAX_DEVICES, parsePublicKeyJwk } from "@/utils/deviceKeys";
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";
import { readPaise } from "@/utils/money";
import {
  notifyGroupKicked,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import {
  buildDeviceEntry,
  buildDirectConversionUpdate,
  DIRECT_LEDGER_KICK_MESSAGE,
  DIRECT_LEDGER_LEAVE_MESSAGE,
  emitGroupAndMembersInvalidation,
  findOrCreatePerson,
  formatSafeGroup,
  groupLogger,
  issueOneTimeClaimTokenWithExpiry,
} from "./shared";

const DELETED_EMAIL_REJECTION = "This email cannot be used.";

/**
 * A Person is "pristine" when nothing about it predates this request: no account
 * device keys, passkeys or recovery codes, no Balance in any group, no group
 * membership and no device-auth request. Only a pristine Person may have a
 * self-asserted (unverified) email bound to a new account-trusted device key;
 * otherwise anyone who knows an invited user's email could take over that account.
 * Mirrors the guard in `createPerson` (services/user.ts).
 */
const isPristinePerson = async (
  person: Pick<IPerson, "publicKeys" | "passkeys" | "recoveryCodes"> & { _id?: any },
  session: mongoose.ClientSession
): Promise<boolean> => {
  const hasAny = (v: unknown) => Array.isArray(v) && v.length > 0;
  if (hasAny(person.publicKeys) || hasAny(person.passkeys) || hasAny(person.recoveryCodes)) {
    return false;
  }
  // Sequential (not Promise.all): operations sharing one transaction session must not run concurrently.
  if (await Balance.exists({ person: person._id }).session(session)) return false;
  if (await Group.exists({ members: person._id }).session(session)) return false;
  if (await DeviceAuthRequest.exists({ person: person._id }).session(session)) return false;
  return true;
};

/**
 * An invitee's first device may become account-trusted when it claims its personal
 * invite link, but only if the account holds nothing beyond this one invite: no
 * account keys, passkeys or recovery codes, no device keys or membership in any
 * other group, and no device-auth request. The claim token is a one-time secret
 * held by the invitee (and the inviter who issued it), so trusting the claimant
 * can never expose another group's data. Anything more (e.g. invited to a second
 * group, or already has a device) stays group-only until a trusted device approves.
 */
const isFirstDeviceForInvitee = async (
  person: Pick<IPerson, "publicKeys" | "passkeys" | "recoveryCodes"> & { _id?: any },
  groupId: string,
  session: mongoose.ClientSession
): Promise<boolean> => {
  const hasAny = (v: unknown) => Array.isArray(v) && v.length > 0;
  if (hasAny(person.publicKeys) || hasAny(person.passkeys) || hasAny(person.recoveryCodes)) {
    return false;
  }
  // Sequential (not Promise.all): operations sharing one transaction session must not run concurrently.
  if (
    await Balance.exists({ person: person._id, group: { $ne: groupId } }).session(session)
  ) {
    return false;
  }
  if (
    await Balance.exists({ person: person._id, "publicKeys.0": { $exists: true } }).session(
      session
    )
  ) {
    return false;
  }
  if (await Group.exists({ members: person._id, _id: { $ne: groupId } }).session(session)) {
    return false;
  }
  if (await DeviceAuthRequest.exists({ person: person._id }).session(session)) return false;
  return true;
};

export const addMember = async (
  groupId: string,
  memberDetails: IPerson,
  actor?: QueryInvalidationActor
) => {
  if (isDeletedAccountEmail(memberDetails.email)) {
    throw new BadRequestError(DELETED_EMAIL_REJECTION);
  }

  const preGroup = await Group.findById(groupId)
    .populate("members", "name email")
    .lean();
  if (!preGroup) {
    throw new NotFoundError("Group not found.");
  }
  if (preGroup.archivedAt) {
    throw new BadRequestError("This group is archived.");
  }

  const inputEmail = memberDetails.email?.trim().toLowerCase();
  if (
    inputEmail &&
    preGroup.members.some(
      (m: any) => m.email?.trim().toLowerCase() === inputEmail
    )
  ) {
    throw new ConflictError("Person is already a member of this group.");
  }

  const inputName = memberDetails.name?.trim().toLowerCase();
  if (
    inputName &&
    preGroup.members.some(
      (m: any) => m.name?.trim().toLowerCase() === inputName
    )
  ) {
    throw new ConflictError(
      `A member named "${memberDetails.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  // Run person upsert outside the transaction so E11000 races do not abort a WiredTiger tx
  const person = await findOrCreatePerson(memberDetails);
  const personIdStr = person._id!.toString();

  const { updatedGroup, claimToken, claimTokenExpiresAt, memberIds, convertedFromDirect } = await runInTransaction(
    async (session) => {
      const existingGroup = await Group.findById(groupId)
        .populate("members", "name email")
        .session(session)
        .lean();
      if (!existingGroup) {
        throw new NotFoundError("Group not found.");
      }
      if (existingGroup.archivedAt) {
        throw new BadRequestError("This group is archived.");
      }

      const alreadyMember = existingGroup.members.some(
        (m: any) => m._id.toString() === personIdStr
      );
      if (alreadyMember) {
        throw new ConflictError("Person is already a member of this group.");
      }

      const targetName = (person.name || memberDetails.name).trim().toLowerCase();
      const duplicateName = existingGroup.members.some(
        (m: any) => m.name?.trim().toLowerCase() === targetName
      );
      if (duplicateName) {
        throw new ConflictError(
          `A member named "${person.name}" is already in this group. Please use a distinct name.`
        );
      }

      // Adding anyone to a 1:1 ledger converts it into a normal group (history is kept).
      const conversion = existingGroup.directPairKey
        ? buildDirectConversionUpdate(
            existingGroup as any,
            person.name || memberDetails.name,
            actor?.personId
          )
        : null;

      const nextGroup = await Group.findByIdAndUpdate(
        groupId,
        { $addToSet: { members: person._id }, ...(conversion ?? {}) },
        { returnDocument: 'after', session }
      ).populate("members", "name upiId email");

      const issued = await issueOneTimeClaimTokenWithExpiry(
        personIdStr,
        groupId,
        session
      );

      const ids = [
        ...(nextGroup?.members || []).map((m: any) => (m?._id ?? m).toString()),
        personIdStr,
      ];

      return {
        updatedGroup: nextGroup,
        claimToken: issued.claimToken,
        claimTokenExpiresAt: issued.expiresAt,
        memberIds: ids,
        convertedFromDirect: Boolean(conversion),
      };
    }
  );

  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.member_added", {
    groupId,
    personId: personIdStr,
    issuedClaimToken: Boolean(claimToken),
    convertedFromDirect,
  });

  return {
    group: updatedGroup ? formatSafeGroup(updatedGroup) : updatedGroup,
    claimToken,
    claimTokenExpiresAt,
    convertedFromDirect,
  };
};

/**
 * Allows a user with a valid invite secret (`x-group-secret`) to join a group directly
 * by registering their ECDSA P-256 public key.
 */
export const joinGroup = async (
  groupId: string,
  input: {
    name: string;
    email: string;
    publicKeyJwk: Record<string, any>;
    deviceLabel?: string;
  }
) => {
  if (isDeletedAccountEmail(input.email)) {
    throw new BadRequestError(DELETED_EMAIL_REJECTION);
  }

  const { safeJwk, kid } = parsePublicKeyJwk(input.publicKeyJwk);

  const preGroup = await Group.findById(groupId)
    .populate("members", "name email")
    .lean();
  if (!preGroup) {
    throw new NotFoundError("Group not found.");
  }
  if (preGroup.archivedAt) {
    throw new BadRequestError("This group is archived.");
  }

  const normalizedEmail = input.email.trim().toLowerCase();
  if (
    preGroup.members.some(
      (m: any) => m.email?.trim().toLowerCase() === normalizedEmail
    )
  ) {
    throw new ConflictError("Person is already a member of this group.");
  }

  const inputNameLower = input.name.trim().toLowerCase();
  if (
    preGroup.members.some(
      (m: any) => m.name?.trim().toLowerCase() === inputNameLower
    )
  ) {
    throw new ConflictError(
      `A member named "${input.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  // Run person upsert outside the transaction so E11000 races do not abort a WiredTiger tx
  const person = await findOrCreatePerson({
    name: input.name,
    email: normalizedEmail,
  });

  const personIdStr = person._id!.toString();
  const addedAt = new Date().toISOString();
  const label = (input.deviceLabel || "Primary device").slice(0, 60);

  const { updatedGroup, trustedForAccount, memberIds, convertedFromDirect } =
    await runInTransaction(
    async (session) => {
      const existingGroup = await Group.findById(groupId)
        .populate("members", "name email")
        .session(session)
        .lean();
      if (!existingGroup) {
        throw new NotFoundError("Group not found.");
      }
      if (existingGroup.archivedAt) {
        throw new BadRequestError("This group is archived.");
      }

      if (existingGroup.members.some((m: any) => m._id.toString() === personIdStr)) {
        throw new ConflictError("Person is already a member of this group.");
      }

      const resolvedNameLower = (person.name || input.name).trim().toLowerCase();
      if (
        existingGroup.members.some(
          (m: any) => m.name?.trim().toLowerCase() === resolvedNameLower
        )
      ) {
        throw new ConflictError(
          `A member named "${person.name}" is already in this group. Please use a distinct name.`
        );
      }

      // Re-read inside the transaction: `person` came from an upsert outside it.
      const freshPerson =
        (await Person.findById(person._id)
          .select("publicKeys passkeys recoveryCodes")
          .session(session)
          .lean()) ?? person;
      const personKeys = Array.isArray(freshPerson.publicKeys)
        ? freshPerson.publicKeys
        : [];

      // The joiner's email is self-asserted. Account trust is granted only when:
      //  - this exact key is already account-trusted on the Person (the user's own
      //    trusted browser joining another group), or
      //  - the Person is pristine (brand-new identity bootstrapping via its first join).
      // A pre-existing Person (invited-but-unclaimed, passkey/recovery-only, deleted,
      // or already keyed) only ever gets a group-scoped key here.
      const sameKidInPerson = personKeys.some((k: any) => k?.kid === kid);
      let trusted = sameKidInPerson;
      if (!sameKidInPerson && (await isPristinePerson(freshPerson, session))) {
        // Race-safe bind: only applies while the Person still has no account credentials.
        const bound = await Person.updateOne(
          {
            _id: person._id,
            "publicKeys.0": { $exists: false },
            "passkeys.0": { $exists: false },
            "recoveryCodes.0": { $exists: false },
          },
          { $set: { publicKeys: [{ kid, jwk: safeJwk, label, addedAt }] } },
          { session }
        );
        // Not bound (concurrent enrollment won) -> downgrade to group-only rather than fail.
        trusted = (bound?.matchedCount ?? 0) > 0;
      }

      const deviceEntry = buildDeviceEntry(safeJwk, {
        kid,
        label,
        addedAt,
        trustedForAccount: trusted,
      });

      const conversion = existingGroup.directPairKey
        ? buildDirectConversionUpdate(existingGroup as any, person.name || input.name, null)
        : null;

      const nextGroup = await Group.findByIdAndUpdate(
        groupId,
        { $addToSet: { members: person._id }, ...(conversion ?? {}) },
        { returnDocument: 'after', session }
      )
        .select("-groupSecret")
        .populate("members", "name upiId email")
        .lean();

      const existingBalance = await Balance.findOne({
        person: person._id,
        group: groupId,
      })
        .session(session)
        .lean();

      if (existingBalance) {
        const keys = Array.isArray(existingBalance.publicKeys)
          ? [...existingBalance.publicKeys]
          : [];
        const idx = keys.findIndex((k: any) => k?.kid === kid);
        if (idx >= 0) {
          keys[idx] = {
            ...keys[idx],
            ...deviceEntry,
            trustedForAccount: trusted || keys[idx].trustedForAccount === true,
          };
        } else {
          keys.push(deviceEntry);
          while (keys.length > MAX_DEVICES) keys.shift();
        }
        await Balance.updateOne(
          { _id: existingBalance._id },
          { $set: { publicKeys: keys, claimToken: null, claimTokenExpiresAt: null } },
          { session }
        );
      } else {
        await Balance.create(
          [
            {
              person: person._id,
              group: groupId,
              amount: 0,
              amountPaise: 0,
              publicKeys: [deviceEntry],
              claimToken: null,
              claimTokenExpiresAt: null,
            },
          ],
          { session }
        );
      }

      const ids = [
        ...((nextGroup?.members as any[]) || []).map((m: any) =>
          (m?._id ?? m).toString()
        ),
        personIdStr,
      ];

      return {
        updatedGroup: nextGroup,
        trustedForAccount: trusted,
        memberIds: ids,
        convertedFromDirect: Boolean(conversion),
      };
    }
  );

  const actor: QueryInvalidationActor = { personId: personIdStr, kid };
  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.member_joined", {
    groupId,
    personId: personIdStr,
    kid,
    trustedForAccount,
    convertedFromDirect,
  });

  return {
    personId: personIdStr,
    person: {
      _id: personIdStr,
      name: person.name,
      email: person.email,
    },
    trustedForAccount,
    group: updatedGroup ? formatSafeGroup(updatedGroup) : null,
  };
};

/**
 * Exchanges a one-time public claimToken to register the member's ECDSA P-256 Public Key.
 * The claimToken is atomically invalidated so it can never be reused.
 */
export const claimMemberToken = async (
  groupId: string,
  claimToken: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{
  personId: string;
  person: { _id: string; name: string; email: string };
  trustedForAccount: boolean;
}> => {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);

  const existingDoc = await Balance.findOne({ group: groupId, claimToken })
    .select("person claimTokenExpiresAt")
    .lean();
  if (!existingDoc) {
    throw new ForbiddenError("Invalid or already-claimed invite token.");
  }
  if (!existingDoc.claimTokenExpiresAt) {
    // Legacy token issued before expiry existed: stamp lazily so it keeps working for one TTL.
    await Balance.updateOne(
      { _id: existingDoc._id, claimToken, claimTokenExpiresAt: { $in: [null] } },
      { $set: { claimTokenExpiresAt: newClaimTokenExpiry() } }
    );
  } else if (new Date(existingDoc.claimTokenExpiresAt).getTime() <= Date.now()) {
    throw new ForbiddenError(CLAIM_TOKEN_EXPIRED_MESSAGE);
  }

  const personIdStr = existingDoc.person.toString();
  const addedAt = new Date().toISOString();
  const label = (deviceLabel || "Primary device").slice(0, 60);

  const { claimed, person, trustedForAccount } = await runInTransaction(async (session) => {
    const person = await Person.findById(personIdStr)
      .select("name email publicKeys passkeys recoveryCodes")
      .session(session)
      .lean();

    // The invitee's very first device becomes their account device (see
    // isFirstDeviceForInvitee); otherwise the claim is strictly group-only.
    let trusted = false;
    if (person && (await isFirstDeviceForInvitee(person, groupId, session))) {
      // Race-safe bind: only applies while the Person still has no account credentials.
      const bound = await Person.updateOne(
        {
          _id: personIdStr,
          "publicKeys.0": { $exists: false },
          "passkeys.0": { $exists: false },
          "recoveryCodes.0": { $exists: false },
        },
        { $set: { publicKeys: [{ kid, jwk: safeJwk, label, addedAt }] } },
        { session }
      );
      trusted = (bound?.matchedCount ?? 0) > 0;
    }

    const deviceEntry = buildDeviceEntry(safeJwk, {
      kid,
      label,
      addedAt,
      trustedForAccount: trusted,
    });

    const claimed = await Balance.findOneAndUpdate(
      { group: groupId, claimToken, claimTokenExpiresAt: { $gt: new Date() } },
      {
        $set: { claimToken: null, claimTokenExpiresAt: null },
        $push: {
          publicKeys: {
            $each: [deviceEntry],
            $slice: -MAX_DEVICES,
          },
        },
      },
      { returnDocument: 'after', session }
    );

    if (!claimed) {
      // Aborts the transaction, so a Person key bound above is rolled back.
      throw new ForbiddenError("Invalid or already-claimed invite token.");
    }
    return { claimed, person, trustedForAccount: trusted };
  });

  notifyQueryInvalidation(
    [personIdStr],
    [
      ["group", groupId, "devices"],
      ["account", "devices"],
    ],
    { personId: personIdStr, kid }
  );

  groupLogger.info("group.member_token_claimed", {
    groupId,
    personId: personIdStr,
    kid,
    trustedForAccount,
  });

  return {
    personId: claimed.person.toString(),
    person: {
      _id: personIdStr,
      name: person?.name || "",
      email: person?.email || "",
    },
    trustedForAccount,
  };
};

/**
 * Group Owner Kick: Removes a member from the group if their net balance is settled (0).
 * Keeps historical expenses intact for audit and revokes all of the removed member's device keys.
 */
/**
 * Called inside the leave/kick transaction. Pending ledger items can no longer be resolved
 * correctly once a party has left (confirming them would move a non-member's balance), so:
 * - pending settlements where the departing member is debtor or creditor -> 'cancelled'
 * - pending expenses that reference the departing member (creator, payer or split) -> 'rejected'
 * Confirmed/active history is never touched.
 */
const closePendingLedgerItemsForDeparture = async (
  groupId: string,
  personId: string,
  session: mongoose.ClientSession
): Promise<void> => {
  const now = new Date();
  await Settlement.updateMany(
    {
      group: groupId,
      status: "pending",
      $or: [{ from: personId }, { to: personId }],
    },
    { $set: { status: "cancelled", respondedAt: now } },
    { session }
  );

  const pendingExpenses = await Expense.find({ group: groupId, status: "pending" })
    .select("_id paid_by created_by pendingPayerIds split_details")
    .session(session)
    .lean();
  const refersTo = (v: unknown) => v != null && String((v as any)?._id ?? v) === personId;
  const affectedIds = (pendingExpenses as any[])
    .filter(
      (e) =>
        refersTo(e.paid_by) ||
        refersTo(e.created_by) ||
        (Array.isArray(e.pendingPayerIds) && e.pendingPayerIds.some(refersTo)) ||
        (Array.isArray(e.split_details) && e.split_details.some((s: any) => refersTo(s?.id)))
    )
    .map((e) => e._id);
  if (affectedIds.length > 0) {
    await Expense.updateMany(
      { _id: { $in: affectedIds } },
      {
        $set: {
          status: "rejected",
          pendingPayerIds: [],
          rejectedReason: "A member involved in this expense left the group.",
          rejectedAt: now,
        },
      },
      { session }
    );
  }
};

export const kickMember = async (
  groupId: string,
  ownerPersonId: string,
  targetPersonId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const remainingMemberIds = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner !== ownerPersonId) {
      throw new ForbiddenError("Only the group owner can remove members.");
    }

    if (targetPersonId === ownerPersonId) {
      throw new BadRequestError("The group owner cannot remove themselves.");
    }

    if (group.directPairKey && group.members.length <= 2) {
      throw new BadRequestError(DIRECT_LEDGER_KICK_MESSAGE);
    }

    const isMember = group.members.some((m) => m.toString() === targetPersonId);
    if (!isMember) {
      throw new NotFoundError("Target person is not a member of this group.");
    }

    const balance = await Balance.findOne({
      group: groupId,
      person: targetPersonId,
    }).session(session);
    if (balance && Math.abs(readPaise(balance)) >= 1) {
      throw new BadRequestError(
        "Cannot remove a member with an unsettled balance. Please settle up first."
      );
    }

    group.members = group.members.filter(
      (m) => m.toString() !== targetPersonId
    );
    if (group.kittyHolder?.toString() === targetPersonId) {
      group.kittyHolder = null;
    }
    // Rotate groupSecret so the removed member immediately loses read and enrollment access
    group.groupSecret = randomUUID();
    group.groupSecretExpiresAt = newGroupInviteExpiry();
    // A stale pair key on a >2-member group (pre-conversion data) no longer describes a 1:1.
    if (group.directPairKey) group.directPairKey = undefined;
    await group.save({ session });
    await closePendingLedgerItemsForDeparture(groupId, targetPersonId, session);

    if (balance) {
      balance.publicKeys = [];
      balance.claimToken = null;
      balance.claimTokenExpiresAt = null;
      balance.deviceLinkToken = null;
      balance.deviceLinkExpiresAt = null;
      balance.markModified("publicKeys");
      await balance.save({ session });
    }

    return group.members.map((m) => m.toString());
  });

  notifyGroupKicked(targetPersonId, groupId);
  emitGroupAndMembersInvalidation(
    remainingMemberIds,
    groupId,
    [
      ["group", groupId, "balances"],
      ["group", groupId, "expenses"],
      ["group", groupId, "settlements"],
      ["group", groupId, "settlementsHistory"],
    ],
    actor
  );
  notifyQueryInvalidation(
    [targetPersonId],
    [["user", targetPersonId, "groups"]],
    actor
  );

  groupLogger.info("group.member_kicked", {
    groupId,
    ownerPersonId,
    targetPersonId,
  });
};

/**
 * Allows a settled non-owner member to leave a non-direct group.
 * Rotates groupSecret, revokes the member's group device keys, and retains historical balance/expenses.
 */
export const leaveGroup = async (
  groupId: string,
  personId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const remainingMemberIds = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    if (group.directPairKey && group.members.length <= 2) {
      throw new BadRequestError(DIRECT_LEDGER_LEAVE_MESSAGE);
    }

    const isMember = group.members.some((m) => m.toString() === personId);
    if (!isMember) {
      throw new NotFoundError("You are not a member of this group.");
    }

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner === personId) {
      throw new BadRequestError(
        "Transfer ownership before leaving, or archive the group."
      );
    }

    const balance = await Balance.findOne({
      group: groupId,
      person: personId,
    }).session(session);
    if (balance && Math.abs(readPaise(balance)) >= 1) {
      throw new BadRequestError(
        "Cannot leave a group with an unsettled balance. Please settle up first."
      );
    }

    group.members = group.members.filter((m) => m.toString() !== personId);
    if (group.kittyHolder?.toString() === personId) {
      group.kittyHolder = null;
    }
    group.groupSecret = randomUUID();
    group.groupSecretExpiresAt = newGroupInviteExpiry();
    if (group.directPairKey) group.directPairKey = undefined;
    await group.save({ session });
    await closePendingLedgerItemsForDeparture(groupId, personId, session);

    if (balance) {
      balance.publicKeys = [];
      balance.claimToken = null;
      balance.claimTokenExpiresAt = null;
      balance.deviceLinkToken = null;
      balance.deviceLinkExpiresAt = null;
      balance.markModified("publicKeys");
      await balance.save({ session });
    }

    return group.members.map((m) => m.toString());
  });

  notifyGroupKicked(personId, groupId);
  emitGroupAndMembersInvalidation(
    remainingMemberIds,
    groupId,
    [
      ["group", groupId, "balances"],
      ["group", groupId, "expenses"],
      ["group", groupId, "settlements"],
      ["group", groupId, "settlementsHistory"],
    ],
    actor
  );
  notifyQueryInvalidation(
    [personId],
    [["user", personId, "groups"]],
    actor
  );

  groupLogger.info("group.member_left", {
    groupId,
    personId,
  });
};

/**
 * Issues a fresh one-time claim link token (new token, new expiry) for a member who has not
 * claimed their seat yet. Any previously shared token for the slot stops working.
 * Registered users get `claimToken: null`: they unlock the group from their own device instead.
 */
export const inviteMember = async (
  groupId: string,
  personId: string
): Promise<{ claimToken: string | null; expiresAt: Date | null; message?: string }> => {
  const group = await Group.findOne({ _id: groupId, members: personId }).select("_id").lean();
  if (!group) throw new NotFoundError("Member not found in this group.");

  const balance = await Balance.findOne({ person: personId, group: groupId })
    .select("publicKeys")
    .lean();
  if (Array.isArray(balance?.publicKeys) && balance!.publicKeys!.length > 0) {
    throw new ConflictError("This member has already claimed their seat.");
  }

  if (balance) {
    await Balance.updateOne(
      { _id: balance._id },
      { $set: { claimToken: null, claimTokenExpiresAt: null } }
    );
  }
  const issued = await issueOneTimeClaimTokenWithExpiry(personId, groupId);
  groupLogger.info("group.member_invite_reissued", {
    groupId,
    personId,
    issued: Boolean(issued.claimToken),
  });
  if (!issued.claimToken) {
    return {
      claimToken: null,
      expiresAt: null,
      message: "This member has an account and can unlock the group from their own device.",
    };
  }
  return { claimToken: issued.claimToken, expiresAt: issued.expiresAt };
};
