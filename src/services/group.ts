import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Person, IPerson } from "@/models/user";
import { generateToken, sha256Hex } from "@/utils/crypto";
import { runInTransaction } from "@/services/expenses";
import { notifyDeviceRevoked, notifyGroupKicked } from "@/ws/deviceAuthWs";
import { randomUUID } from "crypto";

function computeKid(jwk: Record<string, any>): string {
  return sha256Hex(`${jwk.x}:${jwk.y}`).slice(0, 16);
}

const findOrCreatePerson = async (personDetails: IPerson): Promise<IPerson> => {
  let person = await Person.findOne({
    email: personDetails.email.toLowerCase(),
  });

  if (!person) {
    person = await Person.create({
      email: personDetails.email.toLowerCase(),
      name: personDetails.name,
    });
  }

  return person;
};

/**
 * Creates a Balance record with a one-time public claimToken if none exists yet.
 * Never re-issues a claimToken or personToken for an already-claimed member.
 */
const issueOneTimeClaimToken = async (
  personId: string,
  groupId: string
): Promise<string | null> => {
  const existing = await Balance.findOne({ person: personId, group: groupId });
  if (existing) {
    const hasKey =
      (Array.isArray(existing.publicKeys) && existing.publicKeys.length > 0) ||
      !!existing.publicKeyJwk;
    return hasKey ? null : existing.claimToken ?? null;
  }
  const claimToken = generateToken();
  await Balance.create({
    person: personId,
    group: groupId,
    amount: 0,
    claimToken,
    publicKeyJwk: null,
    publicKeys: [],
  });
  return claimToken;
};

export const createGroup = async (
  name: string,
  members: IPerson[],
  category: string
) => {
  const memberDocs = await Promise.all(
    members.map((member) => findOrCreatePerson(member))
  );

  const memberIds = memberDocs.map((doc) => doc._id);

  const newGroup = await Group.create({
    name,
    members: memberIds,
    owner: memberIds[0],
    category,
  });

  // Issue one-time claimTokens for all initial members
  const claimTokens: Record<string, string> = {};
  for (const doc of memberDocs) {
    const ct = await issueOneTimeClaimToken(
      doc._id!.toString(),
      newGroup._id!.toString()
    );
    if (ct) claimTokens[doc._id!.toString()] = ct;
  }

  return {
    group: newGroup,
    groupSecret: newGroup.groupSecret,
    claimTokens,
  };
};

export const getGroupById = async (groupId: string) => {
  // Only expose _id and name for members — never expose email or groupSecret
  const group = await Group.findById(groupId)
    .populate("members", "name")
    .lean();

  if (!group) return null;

  const { groupSecret: _secret, ...safeGroup } = group as any;
  return safeGroup;
};

export const addMember = async (groupId: string, memberDetails: IPerson) => {
  const existingGroup = await Group.findById(groupId)
    .populate("members", "name email")
    .lean();
  if (!existingGroup) {
    throw new Error("Group not found.");
  }

  const inputEmail = memberDetails.email?.trim().toLowerCase();
  if (
    inputEmail &&
    existingGroup.members.some(
      (m: any) => m.email?.trim().toLowerCase() === inputEmail
    )
  ) {
    throw new Error("Person is already a member of this group.");
  }

  const inputName = memberDetails.name?.trim().toLowerCase();
  if (
    inputName &&
    existingGroup.members.some(
      (m: any) => m.name?.trim().toLowerCase() === inputName
    )
  ) {
    throw new Error(
      `A member named "${memberDetails.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  const person = await findOrCreatePerson(memberDetails);

  const alreadyMember = existingGroup.members.some(
    (m: any) => m._id.toString() === person._id!.toString()
  );

  if (alreadyMember) {
    throw new Error("Person is already a member of this group.");
  }

  const targetName = (person.name || memberDetails.name).trim().toLowerCase();
  const duplicateName = existingGroup.members.some(
    (m: any) => m.name?.trim().toLowerCase() === targetName
  );
  if (duplicateName) {
    throw new Error(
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

  return {
    group: updatedGroup,
    claimToken,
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
): Promise<{ personId: string }> => {
  if (
    !publicKeyJwk ||
    publicKeyJwk.kty !== "EC" ||
    publicKeyJwk.crv !== "P-256" ||
    !publicKeyJwk.x ||
    !publicKeyJwk.y
  ) {
    throw new Error("Invalid ECDSA P-256 publicKeyJwk.");
  }

  const existingDoc = await Balance.findOne({ group: groupId, claimToken }).select("person").lean();
  if (!existingDoc) {
    throw new Error("Invalid or already-claimed invite token.");
  }

  // Only treat this claimed key as account-trusted if the user has no other verified devices yet.
  // If they already have a verified device elsewhere, this claimToken only unlocks THIS group.
  const hasOtherVerifiedDevice = await Balance.exists({
    person: existingDoc.person,
    group: { $ne: groupId },
    $or: [
      { "publicKeys.0": { $exists: true } },
      { publicKeyJwk: { $ne: null } },
    ],
  });

  const safeJwk = {
    kty: publicKeyJwk.kty,
    crv: publicKeyJwk.crv,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
    ext: true,
  };
  const deviceEntry = {
    kid: computeKid(safeJwk),
    label: deviceLabel || "Primary device",
    addedAt: new Date().toISOString(),
    trustedForAccount: !hasOtherVerifiedDevice,
    jwk: safeJwk,
  };

  const claimed = await Balance.findOneAndUpdate(
    { group: groupId, claimToken },
    {
      $set: { claimToken: null, publicKeyJwk: null },
      $push: { publicKeys: deviceEntry },
    },
    { new: true }
  );

  if (!claimed) {
    throw new Error("Invalid or already-claimed invite token.");
  }

  return {
    personId: claimed.person.toString(),
  };
};

/** Returns the group's invite secret for an already-verified member. */
export const getGroupInviteSecret = async (groupId: string): Promise<string> => {
  const group = await Group.findById(groupId).select("+groupSecret").lean();
  if (!group) throw new Error("Group not found.");
  return group.groupSecret;
};

/** Rotates the group's invite secret (owner-only; invalidates old shared links, Google Drive style). */
export const rotateGroupInviteSecret = async (
  groupId: string,
  ownerPersonId: string
): Promise<string> => {
  const group = await Group.findById(groupId).lean();
  if (!group) throw new Error("Group not found.");

  const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
  if (effectiveOwner !== ownerPersonId) {
    throw new Error("Only the group owner can rotate the invite link.");
  }

  const newSecret = randomUUID();
  const updated = await Group.findByIdAndUpdate(
    groupId,
    { groupSecret: newSecret },
    { new: true }
  ).select("+groupSecret").lean();
  if (!updated) throw new Error("Group not found.");
  return updated.groupSecret;
};

/** Generates a 5-minute single-use token so an existing device can authorize a second device. */
export const createDeviceLinkToken = async (
  groupId: string,
  personId: string
): Promise<{ linkToken: string; expiresAt: Date }> => {
  const linkToken = generateToken();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
  const updated = await Balance.findOneAndUpdate(
    { group: groupId, person: personId },
    { $set: { deviceLinkToken: linkToken, deviceLinkExpiresAt: expiresAt } },
    { new: true }
  );
  if (!updated) throw new Error("Member balance record not found.");
  return { linkToken, expiresAt };
};

/** Consumes a deviceLinkToken and appends the new device's ECDSA public key to publicKeys[]. */
export const completeDeviceLink = async (
  groupId: string,
  linkToken: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{ personId: string; person: { _id: string; name: string; email: string } }> => {
  const safeJwk = {
    kty: publicKeyJwk.kty,
    crv: publicKeyJwk.crv,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
    ext: true,
  };
  const deviceEntry = {
    kid: computeKid(safeJwk),
    label: deviceLabel || "Linked device",
    addedAt: new Date().toISOString(),
    jwk: safeJwk,
  };

  const balance = await Balance.findOneAndUpdate(
    {
      group: groupId,
      deviceLinkToken: linkToken,
      deviceLinkExpiresAt: { $gt: new Date() },
    },
    {
      $set: { deviceLinkToken: null, deviceLinkExpiresAt: null },
      $push: {
        publicKeys: {
          $each: [deviceEntry],
          $slice: -5,
        },
      },
    },
    { new: true }
  ).populate("person", "name email");

  if (!balance) {
    throw new Error("Invalid or expired device link token.");
  }

  const personDoc = balance.person as any;
  return {
    personId: personDoc._id.toString(),
    person: {
      _id: personDoc._id.toString(),
      name: personDoc.name,
      email: personDoc.email,
    },
  };
};

/** Lists all linked devices (kid, label, addedAt) for the authenticated member. */
export const listMyDevices = async (groupId: string, personId: string) => {
  const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
  if (!balance) throw new Error("Member balance record not found.");

  const entries: any[] = [
    ...(Array.isArray(balance.publicKeys) ? balance.publicKeys : []),
    ...(balance.publicKeyJwk ? [{ jwk: balance.publicKeyJwk, label: "Legacy device" }] : []),
  ];

  return entries.map((e) => {
    const jwk = e.jwk || e;
    return {
      kid: e.kid || computeKid(jwk),
      label: e.label || "Linked device",
      addedAt: e.addedAt || null,
    };
  });
};

/** Revokes a specific linked device key by its `kid`. */
export const revokeMyDevice = async (groupId: string, personId: string, kid: string) => {
  const balance = await Balance.findOne({ group: groupId, person: personId });
  if (!balance) throw new Error("Member balance record not found.");

  const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
  const matchesKid = (jwk: Record<string, any>, storedKid?: string) => {
    if (storedKid === kid) return true;
    if (!jwk?.x || !jwk?.y) return false;
    return (
      computeKid(jwk) === kid ||
      sha256Hex(`${jwk.x}.${jwk.y}`).slice(0, 16) === kid
    );
  };
  const filtered = existing.filter((e: any) => {
    const jwk = e.jwk || e;
    return !matchesKid(jwk, e.kid);
  });

  // Also clear legacy publicKeyJwk if its kid matches
  let clearLegacy = false;
  if (balance.publicKeyJwk && matchesKid(balance.publicKeyJwk)) {
    clearLegacy = true;
  }

  if (filtered.length === existing.length && !clearLegacy) {
    throw new Error("Device not found.");
  }

  balance.publicKeys = filtered;
  if (clearLegacy) balance.publicKeyJwk = null;
  balance.markModified("publicKeys");
  await balance.save();
  notifyDeviceRevoked(personId, kid);
};

/**
 * Group Owner Kick: Removes a member from the group if their net balance is settled (0).
 * Keeps historical expenses intact for audit and revokes all of the removed member's device keys.
 */
export const kickMember = async (
  groupId: string,
  ownerPersonId: string,
  targetPersonId: string
): Promise<void> => {
  await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new Error("Group not found.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner !== ownerPersonId) {
      throw new Error("Only the group owner can remove members.");
    }

    if (targetPersonId === ownerPersonId) {
      throw new Error("The group owner cannot remove themselves.");
    }

    const isMember = group.members.some((m) => m.toString() === targetPersonId);
    if (!isMember) {
      throw new Error("Target person is not a member of this group.");
    }

    const balance = await Balance.findOne({ group: groupId, person: targetPersonId }).session(session);
    if (balance && Math.abs(balance.amount || 0) >= 0.01) {
      throw new Error("Cannot remove a member with an unsettled balance. Please settle up first.");
    }

    group.members = group.members.filter((m) => m.toString() !== targetPersonId);
    // Rotate groupSecret so the removed member immediately loses read and enrollment access
    group.groupSecret = randomUUID();
    await group.save({ session });

    if (balance) {
      balance.publicKeys = [];
      balance.publicKeyJwk = null;
      balance.claimToken = null;
      balance.deviceLinkToken = null;
      balance.deviceLinkExpiresAt = null;
      balance.markModified("publicKeys");
      await balance.save({ session });
    }
  });
  notifyGroupKicked(targetPersonId, groupId);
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
  if (!group) throw new Error("Group not found.");

  const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
  if (effectiveOwner !== ownerPersonId) {
    throw new Error("Only the group owner can issue a recovery link for another member.");
  }

  const isMember = group.members.some((m) => m.toString() === targetPersonId);
  if (!isMember) {
    throw new Error("Target person is not a member of this group.");
  }

  return createDeviceLinkToken(groupId, targetPersonId);
};
