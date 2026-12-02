import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Person, IPerson } from "@/models/user";
import { computeKid, generateToken, sha256Hex, validatePublicKeyJwk } from "@/utils/crypto";
import { runInTransaction } from "@/services/expenses";
import { notifyDeviceRevoked, notifyGroupKicked } from "@/ws/deviceAuthWs";
import { randomUUID } from "crypto";

const findOrCreatePerson = async (personDetails: IPerson): Promise<IPerson> => {
  const email = personDetails.email.trim().toLowerCase();
  const name = personDetails.name.trim();
  try {
    const person = await Person.findOneAndUpdate(
      { email },
      { $setOnInsert: { email, name } },
      { upsert: true, new: true }
    );
    return person!;
  } catch (err: any) {
    if (err?.code === 11000) {
      const existing = await Person.findOne({ email });
      if (existing) return existing;
    }
    throw err;
  }
};

/**
 * Creates a Balance record with a one-time public claimToken if none exists yet,
 * or re-issues a claimToken if an unclaimed/kicked member had claimToken cleared.
 * Never re-issues a claimToken for a member who already has a registered key.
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
    if (hasKey) return null;
    if (existing.claimToken) return existing.claimToken;
    const newToken = generateToken();
    existing.claimToken = newToken;
    await existing.save();
    return newToken;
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
  const seenEmails = new Set<string>();
  const seenInputNames = new Set<string>();
  for (const m of members) {
    const email = m.email.trim().toLowerCase();
    const memberName = m.name.trim().toLowerCase();
    if (seenEmails.has(email)) {
      throw new Error(`Duplicate member email "${email}" in group.`);
    }
    if (seenInputNames.has(memberName)) {
      throw new Error(`A member named "${m.name.trim()}" is duplicated in this group. Please use distinct names.`);
    }
    seenEmails.add(email);
    seenInputNames.add(memberName);
  }

  const memberDocs = await Promise.all(
    members.map((member) => findOrCreatePerson(member))
  );

  // Also check resolved Person.name collisions in case existing accounts share a display name
  const seenResolvedNames = new Set<string>();
  for (const doc of memberDocs) {
    const resolvedLower = doc.name.trim().toLowerCase();
    if (seenResolvedNames.has(resolvedLower)) {
      throw new Error(`A member named "${doc.name}" is already in this group. Please use distinct names.`);
    }
    seenResolvedNames.add(resolvedLower);
  }

  const memberIds = memberDocs.map((doc) => doc._id);

  return runInTransaction(async (session) => {
    const [newGroup] = await Group.create(
      [{
        name,
        members: memberIds,
        owner: memberIds[0],
        category,
      }],
      { session }
    );

    const claimTokens: Record<string, string> = {};
    const balanceDocs = memberDocs.map((doc) => {
      const ct = generateToken();
      claimTokens[doc._id!.toString()] = ct;
      return {
        person: doc._id,
        group: newGroup._id,
        amount: 0,
        claimToken: ct,
        publicKeyJwk: null,
        publicKeys: [],
      };
    });
    await Balance.insertMany(balanceDocs, { session });

    return {
      group: newGroup,
      groupSecret: newGroup.groupSecret,
      claimTokens,
    };
  });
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
  const { safeJwk, kid } = validatePublicKeyJwk(publicKeyJwk);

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

  const deviceEntry = {
    kid,
    label: (deviceLabel || "Primary device").slice(0, 60),
    addedAt: new Date().toISOString(),
    trustedForAccount: !hasOtherVerifiedDevice,
    jwk: safeJwk,
  };

  const claimed = await Balance.findOneAndUpdate(
    { group: groupId, claimToken },
    {
      $set: { claimToken: null, publicKeyJwk: null },
      $push: {
        publicKeys: {
          $each: [deviceEntry],
          $slice: -5,
        },
      },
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
  personId: string,
  trusted = true
): Promise<{ linkToken: string; expiresAt: Date }> => {
  const linkToken = generateToken();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
  const updated = await Balance.findOneAndUpdate(
    { group: groupId, person: personId },
    {
      $set: {
        deviceLinkToken: linkToken,
        deviceLinkExpiresAt: expiresAt,
        deviceLinkTrusted: trusted,
      },
    },
    { new: true }
  );
  if (!updated) throw new Error("Member balance record not found.");
  return { linkToken, expiresAt };
};

/** Consumes a deviceLinkToken and registers the new device's ECDSA public key (deduplicated, max 5). */
export const completeDeviceLink = async (
  groupId: string,
  linkToken: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{ personId: string; person: { _id: string; name: string; email: string } }> => {
  const { safeJwk, kid } = validatePublicKeyJwk(publicKeyJwk);

  const balance = await Balance.findOneAndUpdate(
    {
      group: groupId,
      deviceLinkToken: linkToken,
      deviceLinkExpiresAt: { $gt: new Date() },
    },
    {
      $set: {
        deviceLinkToken: null,
        deviceLinkExpiresAt: null,
        deviceLinkTrusted: false,
        claimToken: null,
      },
    },
    { new: false }
  ).populate("person", "name email");

  if (!balance) {
    throw new Error("Invalid or expired device link token.");
  }

  const label = (deviceLabel || "Linked device").slice(0, 60);
  const trustedForAccount = Boolean(balance.deviceLinkTrusted);
  const existingKeys = Array.isArray(balance.publicKeys) ? [...balance.publicKeys] : [];
  const existingIdx = existingKeys.findIndex((k: any) => k.kid === kid);
  const evictedDevices: { kid: string; jwk: Record<string, any> }[] = [];

  if (existingIdx >= 0) {
    existingKeys[existingIdx] = {
      ...existingKeys[existingIdx],
      kid,
      label,
      jwk: safeJwk,
      trustedForAccount:
        trustedForAccount || existingKeys[existingIdx].trustedForAccount === true,
    };
  } else {
    existingKeys.push({
      kid,
      label,
      addedAt: new Date().toISOString(),
      trustedForAccount,
      jwk: safeJwk,
    });
    while (existingKeys.length > 5) {
      const evicted = existingKeys.shift();
      const evictedJwk = evicted?.jwk || evicted;
      if (evictedJwk?.x && evictedJwk?.y) {
        const evictedKid = evicted?.kid || computeKid(evictedJwk);
        if (evictedKid !== kid) {
          evictedDevices.push({ kid: evictedKid, jwk: evictedJwk });
        }
      }
    }
  }

  await Balance.updateOne(
    { _id: balance._id },
    { $set: { publicKeys: existingKeys } }
  );

  const personDoc = balance.person as any;
  const personIdStr = personDoc._id.toString();

  for (const ev of evictedDevices) {
    const otherBalances = await Balance.find({ person: personIdStr, group: { $ne: groupId } })
      .select("publicKeys publicKeyJwk")
      .lean();
    const activeElsewhere = otherBalances.some((b) => {
      const entries: any[] = [
        ...(Array.isArray(b.publicKeys) ? b.publicKeys : []),
        ...(b.publicKeyJwk ? [b.publicKeyJwk] : []),
      ];
      return entries.some((e: any) => {
        const j = e.jwk || e;
        return e.kid === ev.kid || (j?.x && j?.y && computeKid(j) === ev.kid);
      });
    });
    if (!activeElsewhere) {
      const revDoc = await DeviceAuthRequest.create({
        person: personIdStr,
        kind: "revocation",
        kid: ev.kid,
        publicKeyJwk: ev.jwk,
        status: "pending",
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      });
      notifyDeviceRevoked(personIdStr, ev.kid, (revDoc._id as any).toString());
    }
  }

  return {
    personId: personIdStr,
    person: {
      _id: personIdStr,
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

  // Only kill the user's account-wide WS session if this kid is not still active in other groups
  const remainingBalances = await Balance.find({ person: personId, group: { $ne: groupId } })
    .select("publicKeys publicKeyJwk")
    .lean();
  const stillActiveElsewhere = remainingBalances.some((b) => {
    const entries: any[] = [
      ...(Array.isArray(b.publicKeys) ? b.publicKeys : []),
      ...(b.publicKeyJwk ? [b.publicKeyJwk] : []),
    ];
    return entries.some((e: any) => matchesKid(e.jwk || e, e.kid));
  });
  if (!stillActiveElsewhere) {
    notifyDeviceRevoked(personId, kid);
  }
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
    if (balance && Math.abs(Math.round((balance.amount || 0) * 100)) >= 1) {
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

  return createDeviceLinkToken(groupId, targetPersonId, false);
};
