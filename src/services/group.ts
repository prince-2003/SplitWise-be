import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Person, IPerson } from "@/models/user";
import mongoose from "mongoose";
import { computeKid, generateToken } from "@/utils/crypto";
import {
  MAX_DEVICES,
  matchesKid,
  parsePublicKeyJwk,
  removePersonPublicKey,
  upsertPersonPublicKey,
} from "@/utils/deviceKeys";
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";
import { runInTransaction } from "@/services/expenses";
import {
  notifyDeviceRevoked,
  notifyGroupKicked,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import { randomUUID } from "crypto";

const formatSafeGroup = (group: any) => ({
  _id: group._id,
  name: group.name,
  category: group.category,
  owner: group.owner,
  members: Array.isArray(group.members)
    ? group.members.map((m: any) =>
        m && typeof m === "object" && "_id" in m
          ? { _id: m._id, name: m.name }
          : { _id: m }
      )
    : [],
  createdAt: group.createdAt,
});

const findOrCreatePerson = async (personDetails: Pick<IPerson, "email" | "name">): Promise<IPerson> => {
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
    const hasKey = Array.isArray(existing.publicKeys) && existing.publicKeys.length > 0;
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
    publicKeys: [],
  });
  return claimToken;
};

export const createGroup = async (
  name: string,
  members: IPerson[],
  category: string
) => {
  if (!Array.isArray(members) || members.length === 0) {
    throw new BadRequestError("At least one member is required.");
  }
  const seenEmails = new Set<string>();
  const seenInputNames = new Set<string>();
  for (const m of members) {
    const email = m.email.trim().toLowerCase();
    const memberName = m.name.trim().toLowerCase();
    if (seenEmails.has(email)) {
      throw new ConflictError(`Duplicate member email "${email}" in group.`);
    }
    if (seenInputNames.has(memberName)) {
      throw new ConflictError(`A member named "${m.name.trim()}" is duplicated in this group. Please use distinct names.`);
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
      throw new ConflictError(`A member named "${doc.name}" is already in this group. Please use distinct names.`);
    }
    seenResolvedNames.add(resolvedLower);
  }

  const memberIds = memberDocs.map((doc) => doc._id);

  const txResult = await runInTransaction(async (session) => {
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

  for (const mId of memberIds) {
    const idStr = mId!.toString();
    notifyQueryInvalidation([idStr], [["user", idStr, "groups"]]);
  }

  return txResult;
};

const isDuplicateKeyError = (err: any): boolean =>
  err?.code === 11000 || err?.cause?.code === 11000;

const buildDeviceEntry = (
  jwkInput: Record<string, any>,
  opts?: { kid?: string; label?: string; addedAt?: Date | string }
) => {
  const { safeJwk, kid } = parsePublicKeyJwk(jwkInput);
  return {
    kid: opts?.kid || kid,
    label: (opts?.label || "Primary device").slice(0, 60),
    addedAt: opts?.addedAt || new Date().toISOString(),
    trustedForAccount: true,
    jwk: safeJwk,
  };
};

const resolveCallerDirectDeviceEntries = async (
  meId: string,
  mePublicKeys: any[],
  callerDevice?: { kid?: string; jwk?: Record<string, any>; label?: string }
): Promise<any[]> => {
  if (callerDevice?.jwk) {
    return [buildDeviceEntry(callerDevice.jwk, { kid: callerDevice.kid, label: callerDevice.label })];
  }

  const personEntries = Array.isArray(mePublicKeys) ? mePublicKeys : [];
  if (callerDevice?.kid) {
    const matched = personEntries.find((e: any) =>
      matchesKid(callerDevice.kid!, e?.jwk || e, e?.kid)
    );
    if (matched) {
      const jwk = matched.jwk || matched;
      if (jwk?.x && jwk?.y) {
        return [
          buildDeviceEntry(jwk, {
            label: callerDevice.label || matched.label,
            addedAt: matched.addedAt,
          }),
        ];
      }
    }

    const canQueryBalances =
      mongoose.connection.readyState === 1 || Boolean((Balance.find as any)?.mock);
    if (canQueryBalances) {
      const balances = await Balance.find({
        person: meId,
        "publicKeys.0": { $exists: true },
      })
        .select("publicKeys")
        .lean();
      for (const b of balances || []) {
        const entries: any[] = Array.isArray(b?.publicKeys) ? b.publicKeys : [];
        const found = entries.find(
          (e: any) =>
            e &&
            e.trustedForAccount !== false &&
            matchesKid(callerDevice.kid!, e.jwk || e, e.kid)
        );
        if (found) {
          const jwk = found.jwk || found;
          if (jwk?.x && jwk?.y) {
            return [
              buildDeviceEntry(jwk, {
                label: callerDevice.label || found.label,
                addedAt: found.addedAt,
              }),
            ];
          }
        }
      }
    }
    return [];
  }

  const entries: any[] = [];
  for (const entry of personEntries) {
    const jwk = entry?.jwk || entry;
    if (!jwk?.x || !jwk?.y) continue;
    try {
      entries.push(buildDeviceEntry(jwk, { label: entry.label, addedAt: entry.addedAt }));
    } catch {
      // ignore invalid stored key
    }
  }
  return entries.slice(-MAX_DEVICES);
};

const mergeBalanceDeviceEntries = async (balance: any, entries: any[]) => {
  const keys: any[] = Array.isArray(balance.publicKeys) ? [...balance.publicKeys] : [];
  let changed = false;
  for (const entry of entries) {
    const alreadyPresent = keys.some((k: any) =>
      matchesKid(entry.kid, k?.jwk || k, k?.kid)
    );
    if (!alreadyPresent) {
      keys.push(entry);
      while (keys.length > MAX_DEVICES) keys.shift();
      changed = true;
    }
  }
  if (changed || balance.claimToken) {
    await Balance.updateOne(
      { _id: balance._id },
      { $set: { publicKeys: keys, claimToken: null } }
    );
  }
};

export async function ensureDirectGroup(
  meId: string,
  friendId: string,
  callerDevice?: { kid?: string; jwk?: Record<string, any>; label?: string }
) {
  const meIdStr = meId.toString();
  const friendIdStr = friendId.toString();
  if (meIdStr === friendIdStr) {
    throw new BadRequestError("You cannot split with yourself.");
  }

  const [me, friend] = await Promise.all([
    Person.findById(meIdStr).select("name email publicKeys").lean(),
    Person.findById(friendIdStr).select("name email publicKeys").lean(),
  ]);
  if (!me || !friend) {
    throw new NotFoundError("Friend not found.");
  }

  const pairKey = [meIdStr, friendIdStr].sort().join(":");
  const meDeviceEntries = await resolveCallerDirectDeviceEntries(
    meIdStr,
    (me as any).publicKeys || [],
    callerDevice
  );

  const findExistingDirectGroup = () =>
    Group.findOne({
      $or: [
        { directPairKey: pairKey },
        { members: { $all: [meIdStr, friendIdStr], $size: 2 }, category: "default" },
      ],
    })
      .select("+groupSecret")
      .populate("members", "name")
      .lean();

  const syncExistingDirectGroupState = async (existing: any) => {
    const groupId = existing._id.toString();
    if (!existing.directPairKey) {
      try {
        await Group.updateOne({ _id: existing._id }, { $set: { directPairKey: pairKey } });
      } catch (err: any) {
        if (!isDuplicateKeyError(err)) throw err;
      }
    }

    const meBal = await Balance.findOne({ person: meIdStr, group: groupId }).lean();
    if (!meBal) {
      try {
        await Balance.create({
          person: meIdStr,
          group: groupId,
          amount: 0,
          publicKeys: meDeviceEntries,
          claimToken: meDeviceEntries.length > 0 ? null : generateToken(),
        });
      } catch (err: any) {
        if (!isDuplicateKeyError(err)) throw err;
        const retryMeBal = await Balance.findOne({ person: meIdStr, group: groupId }).lean();
        if (retryMeBal && meDeviceEntries.length > 0) {
          await mergeBalanceDeviceEntries(retryMeBal, meDeviceEntries);
        }
      }
    } else if (meDeviceEntries.length > 0) {
      await mergeBalanceDeviceEntries(meBal, meDeviceEntries);
    }

    let friendClaimToken: string | null = null;
    const friendBal = await Balance.findOne({ person: friendIdStr, group: groupId }).lean();
    if (!friendBal) {
      friendClaimToken = generateToken();
      try {
        await Balance.create({
          person: friendIdStr,
          group: groupId,
          amount: 0,
          claimToken: friendClaimToken,
          publicKeys: [],
        });
      } catch (err: any) {
        if (!isDuplicateKeyError(err)) throw err;
        const retryFriendBal = await Balance.findOne({
          person: friendIdStr,
          group: groupId,
        }).lean();
        if (retryFriendBal) {
          const hasKey =
            Array.isArray(retryFriendBal.publicKeys) &&
            retryFriendBal.publicKeys.length > 0;
          friendClaimToken = hasKey ? null : retryFriendBal.claimToken || null;
        }
      }
    } else {
      const friendHasKey =
        Array.isArray(friendBal.publicKeys) && friendBal.publicKeys.length > 0;
      if (!friendHasKey) {
        if (friendBal.claimToken) {
          friendClaimToken = friendBal.claimToken;
        } else {
          friendClaimToken = generateToken();
          await Balance.updateOne(
            { _id: friendBal._id },
            { $set: { claimToken: friendClaimToken } }
          );
        }
      }
    }

    return {
      group: formatSafeGroup(existing),
      groupSecret: existing.groupSecret,
      claimToken: friendClaimToken,
      created: false as const,
    };
  };

  const existing = await findExistingDirectGroup();
  if (existing) {
    return syncExistingDirectGroupState(existing);
  }

  const friendClaimToken = generateToken();
  const meClaimToken = meDeviceEntries.length > 0 ? null : generateToken();

  try {
    const createdResult = await runInTransaction(async (session) => {
      const [newGroup] = await Group.create(
        [
          {
            name: `${me.name} & ${friend.name}`,
            category: "default",
            members: [meIdStr, friendIdStr],
            owner: meIdStr,
            directPairKey: pairKey,
          },
        ],
        { session }
      );

      await Balance.insertMany(
        [
          {
            person: meIdStr,
            group: newGroup._id,
            amount: 0,
            publicKeys: meDeviceEntries,
            claimToken: meClaimToken,
          },
          {
            person: friendIdStr,
            group: newGroup._id,
            amount: 0,
            publicKeys: [],
            claimToken: friendClaimToken,
          },
        ],
        { session }
      );

      return {
        group: formatSafeGroup({
          _id: newGroup._id,
          name: newGroup.name,
          category: newGroup.category,
          owner: newGroup.owner,
          members: [
            { _id: me._id ?? meIdStr, name: me.name },
            { _id: friend._id ?? friendIdStr, name: friend.name },
          ],
          createdAt: (newGroup as any).createdAt,
        }),
        groupSecret: newGroup.groupSecret,
        claimToken: friendClaimToken,
        created: true as const,
      };
    });

    notifyQueryInvalidation(
      [meIdStr, friendIdStr],
      [
        ["user", meIdStr, "groups"],
        ["user", friendIdStr, "groups"],
      ]
    );

    return createdResult;
  } catch (err: any) {
    if (isDuplicateKeyError(err)) {
      const winner = await findExistingDirectGroup();
      if (winner) {
        return syncExistingDirectGroupState(winner);
      }
    }
    throw err;
  }
}

export const getGroupById = async (groupId: string) => {
  // Only expose _id, name, category, owner, members: [{ _id, name }], createdAt — never expose email or groupSecret
  const group = await Group.findById(groupId)
    .populate("members", "name")
    .lean();

  if (!group) return null;

  return formatSafeGroup(group);
};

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

  const memberIds = new Set<string>(
    (updatedGroup?.members || []).map((m: any) => (m?._id ?? m).toString())
  );
  memberIds.add(person._id!.toString());
  for (const mId of memberIds) {
    notifyQueryInvalidation(
      [mId],
      [
        ["group", groupId, "detail"],
        ["user", mId, "groups"],
      ],
      actor
    );
  }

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
  const sameKidInPerson = personKeys.some((k: any) => k?.kid === kid);
  const hasDifferentPersonKey = personKeys.some((k: any) => k?.kid !== kid);
  const hasOtherBalanceKey =
    !sameKidInPerson &&
    !hasDifferentPersonKey &&
    Boolean(
      await Balance.exists({
        person: person._id,
        group: { $ne: groupId },
        "publicKeys.0": { $exists: true },
      })
    );
  const trustedForAccount =
    sameKidInPerson || (!hasDifferentPersonKey && !hasOtherBalanceKey);

  const addedAt = new Date().toISOString();
  const label = (input.deviceLabel || "Primary device").slice(0, 60);
  const deviceEntry = {
    kid,
    label,
    addedAt,
    trustedForAccount,
    jwk: safeJwk,
  };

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

  const memberIds = new Set<string>(
    ((updatedGroup?.members as any[]) || []).map((m: any) => (m?._id ?? m).toString())
  );
  memberIds.add(personIdStr);
  const actor: QueryInvalidationActor = { personId: personIdStr, kid };
  for (const mId of memberIds) {
    notifyQueryInvalidation(
      [mId],
      [
        ["group", groupId, "detail"],
        ["user", mId, "groups"],
      ],
      actor
    );
  }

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

  const existingDoc = await Balance.findOne({ group: groupId, claimToken }).select("person").lean();
  if (!existingDoc) {
    throw new ForbiddenError("Invalid or already-claimed invite token.");
  }

  const personIdStr = existingDoc.person.toString();
  const person = await Person.findById(personIdStr).select("name email publicKeys").lean();
  const personKeys = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
  const sameKidInPerson = personKeys.some((k: any) => k?.kid === kid);
  const hasDifferentPersonKey = personKeys.some((k: any) => k?.kid !== kid);

  // Only treat this claimed key as account-trusted if the user has no other verified devices yet.
  // If they already have a verified device elsewhere, this claimToken only unlocks THIS group.
  const hasOtherVerifiedDevice =
    !sameKidInPerson &&
    (hasDifferentPersonKey ||
      Boolean(
        await Balance.exists({
          person: existingDoc.person,
          group: { $ne: groupId },
          "publicKeys.0": { $exists: true },
        })
      ));

  const trustedForAccount = sameKidInPerson || !hasOtherVerifiedDevice;
  const addedAt = new Date().toISOString();
  const label = (deviceLabel || "Primary device").slice(0, 60);

  const deviceEntry = {
    kid,
    label,
    addedAt,
    trustedForAccount,
    jwk: safeJwk,
  };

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

/** Returns the group's invite secret for an already-verified member. */
export const getGroupInviteSecret = async (groupId: string): Promise<string> => {
  const group = await Group.findById(groupId).select("+groupSecret").lean();
  if (!group) throw new NotFoundError("Group not found.");
  return group.groupSecret;
};

/** Rotates the group's invite secret (owner-only; invalidates old shared links, Google Drive style). */
export const rotateGroupInviteSecret = async (
  groupId: string,
  ownerPersonId: string,
  actor?: QueryInvalidationActor
): Promise<string> => {
  const group = await Group.findById(groupId).lean();
  if (!group) throw new NotFoundError("Group not found.");

  const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
  if (effectiveOwner !== ownerPersonId) {
    throw new ForbiddenError("Only the group owner can rotate the invite link.");
  }

  const newSecret = randomUUID();
  const updated = await Group.findByIdAndUpdate(
    groupId,
    { groupSecret: newSecret },
    { new: true }
  )
    .select("+groupSecret members")
    .lean();
  if (!updated) throw new NotFoundError("Group not found.");

  const memberIds = (updated.members || group.members || []).map((m: any) => m.toString());
  notifyQueryInvalidation(memberIds, [["group", groupId, "invite"]], actor);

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
  if (!updated) throw new NotFoundError("Member balance record not found.");
  return { linkToken, expiresAt };
};

/** Consumes a deviceLinkToken and registers the new device's ECDSA public key (deduplicated, max 5). */
export const completeDeviceLink = async (
  groupId: string,
  linkToken: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{
  personId: string;
  person: { _id: string; name: string; email: string };
  trustedForAccount: boolean;
}> => {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);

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
    throw new ForbiddenError("Invalid or expired device link token.");
  }

  const label = (deviceLabel || "Linked device").slice(0, 60);
  const addedAt = new Date().toISOString();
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
      addedAt,
      trustedForAccount,
      jwk: safeJwk,
    });
    while (existingKeys.length > MAX_DEVICES) {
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

  if (trustedForAccount) {
    await upsertPersonPublicKey(personIdStr, {
      kid,
      jwk: safeJwk,
      label,
      addedAt,
    });
  }

  for (const ev of evictedDevices) {
    const otherBalances = await Balance.find({ person: personIdStr, group: { $ne: groupId } })
      .select("publicKeys")
      .lean();
    const activeElsewhere = otherBalances.some((b) => {
      const entries: any[] = Array.isArray(b.publicKeys) ? b.publicKeys : [];
      return entries.some((e: any) => {
        const j = e.jwk || e;
        return e.kid === ev.kid || (j?.x && j?.y && computeKid(j) === ev.kid);
      });
    });
    if (!activeElsewhere) {
      await removePersonPublicKey(personIdStr, ev.kid);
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

  notifyQueryInvalidation(
    [personIdStr],
    [
      ["group", groupId, "devices"],
      ["account", "devices"],
    ],
    { personId: personIdStr, kid }
  );

  return {
    personId: personIdStr,
    person: {
      _id: personIdStr,
      name: personDoc.name,
      email: personDoc.email,
    },
    trustedForAccount,
  };
};

/** Lists all linked devices (kid, label, addedAt) for the authenticated member. */
export const listMyDevices = async (groupId: string, personId: string) => {
  const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
  if (!balance) throw new NotFoundError("Member balance record not found.");

  const entries: any[] = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];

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
export const revokeMyDevice = async (
  groupId: string,
  personId: string,
  kid: string,
  actor?: QueryInvalidationActor
) => {
  const balance = await Balance.findOne({ group: groupId, person: personId });
  if (!balance) throw new NotFoundError("Member balance record not found.");

  const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
  let removedBalanceJwk: Record<string, any> | null = null;
  const filtered = existing.filter((e: any) => {
    const jwk = e.jwk || e;
    const match = matchesKid(kid, jwk, e.kid);
    if (match && !removedBalanceJwk && jwk?.x && jwk?.y) {
      removedBalanceJwk = jwk;
    }
    return !match;
  });

  if (filtered.length === existing.length) {
    throw new NotFoundError("Device not found.");
  }

  balance.publicKeys = filtered;
  balance.markModified("publicKeys");
  await balance.save();

  // Only kill the user's account-wide WS session & remove from Person.publicKeys if inactive in all other groups
  const remainingBalances = await Balance.find({ person: personId, group: { $ne: groupId } })
    .select("publicKeys")
    .lean();
  const stillActiveElsewhere = remainingBalances.some((b) => {
    const entries: any[] = Array.isArray(b.publicKeys) ? b.publicKeys : [];
    return entries.some((e: any) => matchesKid(kid, e.jwk || e, e.kid));
  });
  if (!stillActiveElsewhere) {
    const removedPersonJwk = await removePersonPublicKey(personId, kid);
    const revJwk = removedPersonJwk || removedBalanceJwk;
    let requestId: string | undefined;
    if (revJwk) {
      const revDoc = await DeviceAuthRequest.create({
        person: personId,
        kind: "revocation",
        kid,
        publicKeyJwk: revJwk,
        status: "pending",
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      });
      requestId = (revDoc._id as any).toString();
    }
    notifyDeviceRevoked(personId, kid, requestId);
  }

  notifyQueryInvalidation(
    [personId],
    [
      ["group", groupId, "devices"],
      ["account", "devices"],
    ],
    actor
  );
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

    const balance = await Balance.findOne({ group: groupId, person: targetPersonId }).session(session);
    if (balance && Math.abs(Math.round((balance.amount || 0) * 100)) >= 1) {
      throw new BadRequestError("Cannot remove a member with an unsettled balance. Please settle up first.");
    }

    group.members = group.members.filter((m) => m.toString() !== targetPersonId);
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
  for (const mId of remainingMemberIds) {
    notifyQueryInvalidation(
      [mId],
      [
        ["group", groupId, "detail"],
        ["group", groupId, "balances"],
        ["user", mId, "groups"],
      ],
      actor
    );
  }
  notifyQueryInvalidation([targetPersonId], [["user", targetPersonId, "groups"]], actor);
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
    throw new ForbiddenError("Only the group owner can issue a recovery link for another member.");
  }

  const isMember = group.members.some((m) => m.toString() === targetPersonId);
  if (!isMember) {
    throw new NotFoundError("Target person is not a member of this group.");
  }

  return createDeviceLinkToken(groupId, targetPersonId, false);
};

/**
 * Transfers group ownership from the current owner to another active group member
 * who has at least one registered device key.
 */
export const transferOwnership = async (
  groupId: string,
  ownerPersonId: string,
  newOwnerId: string,
  actor?: QueryInvalidationActor
) => {
  const { safeGroup, memberIds } = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner !== ownerPersonId) {
      throw new ForbiddenError("Only the group owner can transfer ownership.");
    }

    if (newOwnerId === ownerPersonId) {
      throw new BadRequestError("Selected member is already the group owner.");
    }

    const isMember = group.members.some((m) => m.toString() === newOwnerId);
    if (!isMember) {
      throw new NotFoundError("Selected member is not in this group.");
    }

    const [bal, targetPerson] = await Promise.all([
      Balance.findOne({ group: groupId, person: newOwnerId }).select("publicKeys").session(session).lean(),
      Person.findById(newOwnerId).select("publicKeys").session(session).lean(),
    ]);
    const hasDevice =
      (Array.isArray(bal?.publicKeys) && bal.publicKeys.length > 0) ||
      (Array.isArray(targetPerson?.publicKeys) && targetPerson.publicKeys.length > 0);
    if (!hasDevice) {
      throw new BadRequestError("New owner must claim their device access before taking ownership.");
    }

    group.owner = new mongoose.Types.ObjectId(newOwnerId) as any;
    await group.save({ session });

    const populated = await Group.findById(groupId)
      .select("-groupSecret")
      .populate("members", "name _id")
      .session(session)
      .lean();
    const resolved = populated ?? group;
    return {
      safeGroup: formatSafeGroup(resolved),
      memberIds: (resolved.members ?? []).map((m: any) => (m._id ?? m).toString()),
    };
  });

  for (const mId of memberIds) {
    notifyQueryInvalidation(
      [mId],
      [
        ["group", groupId, "detail"],
        ["user", mId, "groups"],
      ],
      actor
    );
  }

  return safeGroup;
};
