import { randomUUID } from "crypto";
import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { Person, IPerson } from "@/models/user";
import { runInTransaction } from "@/utils/db";
import {
  MAX_DEVICES,
  parsePublicKeyJwk,
  upsertPersonPublicKey,
} from "@/utils/deviceKeys";
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";
import {
  notifyGroupKicked,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import {
  buildDeviceEntry,
  emitGroupAndMembersInvalidation,
  findOrCreatePerson,
  formatSafeGroup,
  groupLogger,
  hasExistingDeviceKey,
  issueOneTimeClaimToken,
} from "./shared";

export const addMember = async (
  groupId: string,
  memberDetails: IPerson,
  actor?: QueryInvalidationActor
) => {
  const existingGroup = await Group.findById(groupId)
    .populate("members", "name email")
    .lean();
  if (!existingGroup) {
    throw new NotFoundError("Group not found.");
  }

  const inputEmail = memberDetails.email?.trim().toLowerCase();
  if (
    inputEmail &&
    existingGroup.members.some(
      (m: any) => m.email?.trim().toLowerCase() === inputEmail
    )
  ) {
    throw new ConflictError("Person is already a member of this group.");
  }

  const inputName = memberDetails.name?.trim().toLowerCase();
  if (
    inputName &&
    existingGroup.members.some(
      (m: any) => m.name?.trim().toLowerCase() === inputName
    )
  ) {
    throw new ConflictError(
      `A member named "${memberDetails.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  const person = await findOrCreatePerson(memberDetails);

  const alreadyMember = existingGroup.members.some(
    (m: any) => m._id.toString() === person._id!.toString()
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

  const updatedGroup = await Group.findByIdAndUpdate(
    groupId,
    { $addToSet: { members: person._id } },
    { new: true }
  ).populate("members", "name");

  const claimToken = await issueOneTimeClaimToken(
    person._id!.toString(),
    groupId
  );

  const memberIds = [
    ...(updatedGroup?.members || []).map((m: any) => (m?._id ?? m).toString()),
    person._id!.toString(),
  ];
  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.member_added", {
    groupId,
    personId: person._id!.toString(),
    issuedClaimToken: Boolean(claimToken),
  });

  return {
    group: updatedGroup,
    claimToken,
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
  const { safeJwk, kid } = parsePublicKeyJwk(input.publicKeyJwk);

  const existingGroup = await Group.findById(groupId)
    .populate("members", "name email")
    .lean();
  if (!existingGroup) {
    throw new NotFoundError("Group not found.");
  }

  const normalizedEmail = input.email.trim().toLowerCase();
  if (
    existingGroup.members.some(
      (m: any) => m.email?.trim().toLowerCase() === normalizedEmail
    )
  ) {
    throw new ConflictError("Person is already a member of this group.");
  }

  const inputNameLower = input.name.trim().toLowerCase();
  if (
    existingGroup.members.some(
      (m: any) => m.name?.trim().toLowerCase() === inputNameLower
    )
  ) {
    throw new ConflictError(
      `A member named "${input.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  const person = await findOrCreatePerson({
    name: input.name,
    email: normalizedEmail,
  });

  const personIdStr = person._id!.toString();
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

  const personKeys = Array.isArray(person.publicKeys) ? person.publicKeys : [];
  const { sameKidInPerson, trustedForAccount } = await hasExistingDeviceKey(
    personKeys,
    person._id,
    groupId,
    kid
  );

  const addedAt = new Date().toISOString();
  const label = (input.deviceLabel || "Primary device").slice(0, 60);
  const deviceEntry = buildDeviceEntry(safeJwk, {
    kid,
    label,
    addedAt,
    trustedForAccount,
  });

  const updatedGroup = await Group.findByIdAndUpdate(
    groupId,
    { $addToSet: { members: person._id } },
    { new: true }
  )
    .select("-groupSecret")
    .populate("members", "name")
    .lean();

  const existingBalance = await Balance.findOne({
    person: person._id,
    group: groupId,
  }).lean();

  if (existingBalance) {
    const keys = Array.isArray(existingBalance.publicKeys)
      ? [...existingBalance.publicKeys]
      : [];
    const idx = keys.findIndex((k: any) => k?.kid === kid);
    if (idx >= 0) {
      keys[idx] = {
        ...keys[idx],
        ...deviceEntry,
        trustedForAccount: trustedForAccount || keys[idx].trustedForAccount === true,
      };
    } else {
      keys.push(deviceEntry);
      while (keys.length > MAX_DEVICES) keys.shift();
    }
    await Balance.updateOne(
      { _id: existingBalance._id },
      { $set: { publicKeys: keys, claimToken: null } }
    );
  } else {
    await Balance.create({
      person: person._id,
      group: groupId,
      amount: 0,
      publicKeys: [deviceEntry],
      claimToken: null,
    });
  }

  if (trustedForAccount && !sameKidInPerson) {
    await upsertPersonPublicKey(personIdStr, {
      kid,
      jwk: safeJwk,
      label,
      addedAt,
    });
  }

  const memberIds = [
    ...((updatedGroup?.members as any[]) || []).map((m: any) =>
      (m?._id ?? m).toString()
    ),
    personIdStr,
  ];
  const actor: QueryInvalidationActor = { personId: personIdStr, kid };
  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.member_joined", {
    groupId,
    personId: personIdStr,
    kid,
    trustedForAccount,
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
    .select("person")
    .lean();
  if (!existingDoc) {
    throw new ForbiddenError("Invalid or already-claimed invite token.");
  }

  const personIdStr = existingDoc.person.toString();
  const person = await Person.findById(personIdStr)
    .select("name email publicKeys")
    .lean();
  const personKeys = Array.isArray(person?.publicKeys) ? person.publicKeys : [];

  // Only treat this claimed key as account-trusted if the user has no other verified devices yet.
  // If they already have a verified device elsewhere, this claimToken only unlocks THIS group.
  const { trustedForAccount } = await hasExistingDeviceKey(
    personKeys,
    existingDoc.person,
    groupId,
    kid
  );

  const addedAt = new Date().toISOString();
  const label = (deviceLabel || "Primary device").slice(0, 60);
  const deviceEntry = buildDeviceEntry(safeJwk, {
    kid,
    label,
    addedAt,
    trustedForAccount,
  });

  const claimed = await Balance.findOneAndUpdate(
    { group: groupId, claimToken },
    {
      $set: { claimToken: null },
      $push: {
        publicKeys: {
          $each: [deviceEntry],
          $slice: -MAX_DEVICES,
        },
      },
    },
    { new: true }
  );

  if (!claimed) {
    throw new ForbiddenError("Invalid or already-claimed invite token.");
  }

  if (trustedForAccount) {
    await upsertPersonPublicKey(personIdStr, {
      kid,
      jwk: safeJwk,
      label,
      addedAt,
    });
  }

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

    const isMember = group.members.some((m) => m.toString() === targetPersonId);
    if (!isMember) {
      throw new NotFoundError("Target person is not a member of this group.");
    }

    const balance = await Balance.findOne({
      group: groupId,
      person: targetPersonId,
    }).session(session);
    if (balance && Math.abs(Math.round((balance.amount || 0) * 100)) >= 1) {
      throw new BadRequestError(
        "Cannot remove a member with an unsettled balance. Please settle up first."
      );
    }

    group.members = group.members.filter(
      (m) => m.toString() !== targetPersonId
    );
    // Rotate groupSecret so the removed member immediately loses read and enrollment access
    group.groupSecret = randomUUID();
    await group.save({ session });

    if (balance) {
      balance.publicKeys = [];
      balance.claimToken = null;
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
    [["group", groupId, "balances"]],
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
