import { randomUUID } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Group, GROUP_CATEGORIES, pushKittyLog } from "@/models/group";
import { Person, IPerson } from "@/models/user";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { generateToken } from "@/utils/crypto";
import { runInTransaction } from "@/utils/db";
import { newClaimTokenExpiry, newGroupInviteExpiry } from "@/utils/inviteExpiry";
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";
import { resolveCallerDirectDeviceEntries } from "./directGroup";
import {
  emitGroupAndMembersInvalidation,
  findOrCreatePerson,
  findClaimedMemberIds,
  formatSafeGroup,
  groupLogger,
  personHasAccountCredentials,
} from "./shared";
import type { KeyEntry } from "@/utils/deviceKeys";
import type { MemberDoc } from "./shared";
import type { IGroup } from "@/models/group";

export const createGroup = async (
  name: string,
  members: IPerson[],
  category: string,
  caller?: { personId: string; kid?: string }
) => {
  if (!Array.isArray(members) || members.length === 0) {
    throw new BadRequestError("At least one member is required.");
  }
  const seenEmails = new Set<string>();
  const seenInputNames = new Set<string>();
  for (const m of members) {
    const email = m.email.trim().toLowerCase();
    const memberName = m.name.trim().toLowerCase();
    if (isDeletedAccountEmail(email)) {
      // A deleted account's placeholder email must never be re-invited (and re-claimed).
      throw new BadRequestError("This email cannot be used.");
    }
    if (seenEmails.has(email)) {
      throw new ConflictError(`Duplicate member email "${email}" in group.`);
    }
    if (seenInputNames.has(memberName)) {
      throw new ConflictError(
        `A member named "${m.name.trim()}" is duplicated in this group. Please use distinct names.`
      );
    }
    seenEmails.add(email);
    seenInputNames.add(memberName);
  }

  let callerPerson: (Pick<IPerson, "name" | "email" | "publicKeys"> & { _id: mongoose.Types.ObjectId }) | null = null;
  let callerDeviceEntries: KeyEntry[] = [];
  if (caller?.personId) {
    callerPerson = await Person.findById(caller.personId)
      .select("name email publicKeys")
      .lean();
    if (!callerPerson) {
      throw new NotFoundError("Authenticated account not found.");
    }
    callerDeviceEntries = await resolveCallerDirectDeviceEntries(
      caller.personId.toString(),
      Array.isArray(callerPerson.publicKeys) ? callerPerson.publicKeys : [],
      caller.kid ? { kid: caller.kid } : undefined
    );
  }

  const resolvedMembers = await Promise.all(
    members.map((member) => findOrCreatePerson(member))
  );

  const callerIdStr = callerPerson?._id?.toString();
  const memberDocs =
    callerPerson &&
    callerIdStr &&
    !resolvedMembers.some((doc) => doc._id!.toString() === callerIdStr)
      ? [callerPerson as IPerson, ...resolvedMembers]
      : resolvedMembers;

  // Also check resolved Person.name collisions in case existing accounts share a display name
  const seenResolvedNames = new Set<string>();
  for (const doc of memberDocs) {
    const resolvedLower = doc.name.trim().toLowerCase();
    if (seenResolvedNames.has(resolvedLower)) {
      throw new ConflictError(
        `A member named "${doc.name}" is already in this group. Please use distinct names.`
      );
    }
    seenResolvedNames.add(resolvedLower);
  }

  const memberIds = memberDocs.map((doc) => doc._id);
  const ownerId = callerPerson ? callerPerson._id : memberIds[0];

  const txResult = await runInTransaction(async (session) => {
    const [newGroup] = await Group.create(
      [
        {
          name,
          members: memberIds,
          owner: ownerId,
          category: category as (typeof GROUP_CATEGORIES)[number],
          groupSecretExpiresAt: newGroupInviteExpiry(),
        },
      ],
      { session }
    );

    const claimTokens: Record<string, string> = {};
    const claimTokenExpiresAt = newClaimTokenExpiry();
    const balanceDocs = memberDocs.map((doc) => {
      const docIdStr = doc._id!.toString();
      if (
        callerIdStr &&
        docIdStr === callerIdStr &&
        callerDeviceEntries.length > 0
      ) {
        return {
          person: doc._id,
          group: newGroup._id,
          amount: 0,
          amountPaise: 0,
          claimToken: null,
          claimTokenExpiresAt: null,
          publicKeys: callerDeviceEntries,
        };
      }
      // The authenticated creator is exempt (they prove ownership with their trusted device, so a
      // claimToken for their own slot is no impersonation risk). Any OTHER member who already owns
      // account-level credentials must not get a claimToken handed to the creator: they unlock the
      // group from their own trusted device via POST /users/device-auth/unlock-invited instead.
      const isCreator = Boolean(callerIdStr) && docIdStr === callerIdStr;
      const invitedBy = callerPerson && !isCreator ? callerPerson._id : null;
      if (!isCreator && personHasAccountCredentials(doc)) {
        return {
          person: doc._id,
          group: newGroup._id,
          amount: 0,
          amountPaise: 0,
          claimToken: null,
          claimTokenExpiresAt: null,
          publicKeys: [],
          invitedBy,
        };
      }
      const ct = generateToken();
      claimTokens[docIdStr] = ct;
      return {
        person: doc._id,
        group: newGroup._id,
        amount: 0,
        amountPaise: 0,
        claimToken: ct,
        claimTokenExpiresAt,
        publicKeys: [],
        invitedBy,
      };
    });
    await Balance.insertMany(balanceDocs, { session });

    return {
      group: newGroup,
      groupSecret: newGroup.groupSecret,
      groupSecretExpiresAt: newGroup.groupSecretExpiresAt,
      claimTokens,
      claimTokenExpiresAt,
    };
  });

  emitGroupAndMembersInvalidation(
    memberIds.map((mId) => mId!.toString()),
    null,
    [],
    caller ? { personId: caller.personId, kid: caller.kid } : undefined
  );

  groupLogger.info("group.created", {
    groupId: txResult.group._id?.toString(),
    memberCount: memberIds.length,
    category,
    ...(callerIdStr ? { ownerId: callerIdStr } : {}),
  });

  return txResult;
};

export const getGroupById = async (groupId: string) => {
  // Only expose _id, name, category, owner, members: [{ _id, name, upiId? }], archivedAt, createdAt — never expose email or groupSecret
  const group = await Group.findById(groupId)
    .populate<{ members: MemberDoc[] }>("members", "name upiId email")
    .lean();

  if (!group) return null;

  const safe = formatSafeGroup(group);
  const claimed = await findClaimedMemberIds(
    groupId,
    safe.members.map((m) => m._id.toString())
  );
  return {
    ...safe,
    members: safe.members.map((m) => ({ ...m, claimed: claimed.has(m._id.toString()) })),
  };
};

/**
 * Returns the group's invite secret and its expiry for an already-verified member.
 * An expired (or legacy, unstamped-and-expired) secret is rotated automatically so members
 * always receive a usable link.
 */
export const getGroupInviteSecret = async (
  groupId: string,
  actor?: QueryInvalidationActor
): Promise<{ groupSecret: string; expiresAt: Date }> => {
  const group = await Group.findById(groupId).select("+groupSecret").lean();
  if (!group) throw new NotFoundError("Group not found.");

  const now = Date.now();
  let expiresAt = group.groupSecretExpiresAt ? new Date(group.groupSecretExpiresAt) : null;
  if (!expiresAt) {
    // Legacy group: stamp lazily so existing links keep working for one more TTL.
    expiresAt = newGroupInviteExpiry(now);
    await Group.updateOne(
      { _id: groupId, groupSecretExpiresAt: { $in: [null] } },
      { $set: { groupSecretExpiresAt: expiresAt } }
    );
    return { groupSecret: group.groupSecret, expiresAt };
  }
  if (expiresAt.getTime() > now) return { groupSecret: group.groupSecret, expiresAt };

  const newSecret = randomUUID();
  const newExpiry = newGroupInviteExpiry(now);
  const updated = await Group.findOneAndUpdate(
    { _id: groupId, groupSecret: group.groupSecret },
    { $set: { groupSecret: newSecret, groupSecretExpiresAt: newExpiry } },
    { returnDocument: 'after' }
  )
    .select("+groupSecret members")
    .lean();
  if (!updated) {
    // Lost a rotation race; return whatever is current.
    const fresh = await Group.findById(groupId).select("+groupSecret").lean();
    if (!fresh) throw new NotFoundError("Group not found.");
    return {
      groupSecret: fresh.groupSecret,
      expiresAt: fresh.groupSecretExpiresAt ? new Date(fresh.groupSecretExpiresAt) : newExpiry,
    };
  }
  notifyQueryInvalidation(
    (updated.members || group.members || []).map((m) => m.toString()),
    [["group", groupId, "invite"]],
    actor
  );
  groupLogger.info("group.invite_secret_auto_rotated", { groupId });
  return { groupSecret: newSecret, expiresAt: newExpiry };
};

/** Rotates the group's invite secret (owner-only; invalidates old shared links, Google Drive style). */
export const rotateGroupInviteSecret = async (
  groupId: string,
  ownerPersonId: string,
  actor?: QueryInvalidationActor
): Promise<{ groupSecret: string; expiresAt: Date }> => {
  const group = await Group.findById(groupId).lean();
  if (!group) throw new NotFoundError("Group not found.");

  const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
  if (effectiveOwner !== ownerPersonId) {
    throw new ForbiddenError("Only the group owner can rotate the invite link.");
  }

  const newSecret = randomUUID();
  const newExpiry = newGroupInviteExpiry();
  const updated = await Group.findByIdAndUpdate(
    groupId,
    { groupSecret: newSecret, groupSecretExpiresAt: newExpiry },
    { returnDocument: 'after' }
  )
    .select("+groupSecret members")
    .lean();
  if (!updated) throw new NotFoundError("Group not found.");

  const memberIds = (updated.members || group.members || []).map((m) =>
    m.toString()
  );
  notifyQueryInvalidation(memberIds, [["group", groupId, "invite"]], actor);

  groupLogger.info("group.invite_secret_rotated", {
    groupId,
    ownerPersonId,
  });

  return { groupSecret: updated.groupSecret, expiresAt: newExpiry };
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

    // Sequential: parallel ops on one transaction session fail on Atlas.
    const bal = await Balance.findOne({ group: groupId, person: newOwnerId })
      .select("publicKeys")
      .session(session)
      .lean();
    const targetPerson = await Person.findById(newOwnerId).select("publicKeys").session(session).lean();
    const hasDevice =
      (Array.isArray(bal?.publicKeys) && bal.publicKeys.length > 0) ||
      (Array.isArray(targetPerson?.publicKeys) && targetPerson.publicKeys.length > 0);
    if (!hasDevice) {
      throw new BadRequestError(
        "New owner must claim their device access before taking ownership."
      );
    }

    group.owner = new mongoose.Types.ObjectId(newOwnerId);
    await group.save({ session });

    const populated = await Group.findById(groupId)
      .select("-groupSecret")
      .populate<{ members: MemberDoc[] }>("members", "name _id upiId email")
      .session(session)
      .lean();
    const resolved = populated ?? group;
    return {
      safeGroup: formatSafeGroup(resolved),
      memberIds: (resolved.members ?? []).map((m) => (m._id ?? m).toString()),
    };
  });

  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.ownership_transferred", {
    groupId,
    fromPersonId: ownerPersonId,
    toPersonId: newOwnerId,
  });

  return safeGroup;
};

const mutateNonDirectGroupByOwner = async (
  groupId: string,
  ownerPersonId: string,
  forbiddenMessage: string,
  directMessage: string,
  applyMutation: (group: IGroup) => void,
  actor?: QueryInvalidationActor
) => {
  const { safeGroup, memberIds } = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner !== ownerPersonId) {
      throw new ForbiddenError(forbiddenMessage);
    }

    if (group.directPairKey) {
      throw new BadRequestError(directMessage);
    }

    applyMutation(group);
    await group.save({ session });

    const populated = await Group.findById(groupId)
      .select("-groupSecret")
      .populate<{ members: MemberDoc[] }>("members", "name _id upiId email")
      .session(session)
      .lean();
    const resolved = populated ?? group;
    return {
      safeGroup: formatSafeGroup(resolved),
      memberIds: (resolved.members ?? []).map((m) => (m._id ?? m).toString()),
    };
  });

  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);
  return safeGroup;
};

/**
 * Updates a group's name and/or category (owner-only; disallowed on direct 1-on-1 groups).
 */
export const updateGroup = async (
  groupId: string,
  ownerPersonId: string,
  updates: {
    name?: string;
    category?: (typeof GROUP_CATEGORIES)[number];
    kittyEnabled?: boolean;
    kittyHolder?: string | null;
  },
  actor?: QueryInvalidationActor
) => {
  const safeGroup = await mutateNonDirectGroupByOwner(
    groupId,
    ownerPersonId,
    "Only the group owner can edit this group.",
    "Direct friend groups cannot be edited.",
    (group) => {
      if (group.archivedAt) {
        throw new BadRequestError(
          "This group is archived and read-only. Unarchive it before editing settings."
        );
      }
      if (updates.name !== undefined) {
        group.name = updates.name.trim();
      }
      if (updates.category !== undefined) {
        group.category = updates.category;
      }
      const by = new mongoose.Types.ObjectId(ownerPersonId);
      if (updates.kittyEnabled !== undefined) {
        const next = Boolean(updates.kittyEnabled);
        if (next !== Boolean(group.kittyEnabled)) {
          pushKittyLog(group, {
            type: next ? "enabled" : "disabled",
            holderId: group.kittyHolder ?? null,
            by,
          });
        }
        group.kittyEnabled = next;
      }
      if (updates.kittyHolder !== undefined) {
        const prevHolder = group.kittyHolder?.toString() ?? null;
        if (updates.kittyHolder !== prevHolder) {
          pushKittyLog(group, {
            type: updates.kittyHolder === null ? "holder_cleared" : "holder_changed",
            holderId: updates.kittyHolder ? (new mongoose.Types.ObjectId(updates.kittyHolder)) : null,
            by,
          });
        }
        if (updates.kittyHolder === null) {
          group.kittyHolder = null;
        } else {
          const isMember = group.members.some(
            (m) => m.toString() === updates.kittyHolder
          );
          if (!isMember) {
            throw new BadRequestError("Kitty holder must be a member of this group.");
          }
          group.kittyHolder = new mongoose.Types.ObjectId(updates.kittyHolder);
        }
      }
    },
    actor
  );

  groupLogger.info("group.updated", {
    groupId,
    ownerPersonId,
    updatedFields: Object.keys(updates).filter(
      (k) => (updates as Record<string, unknown>)[k] !== undefined
    ),
  });

  return safeGroup;
};

/**
 * Archives or unarchives a group (owner-only; disallowed on direct 1-on-1 groups).
 */
export const archiveGroup = async (
  groupId: string,
  ownerPersonId: string,
  archived: boolean,
  actor?: QueryInvalidationActor
) => {
  const safeGroup = await mutateNonDirectGroupByOwner(
    groupId,
    ownerPersonId,
    "Only the group owner can archive or unarchive this group.",
    "Direct friend groups cannot be archived.",
    (group) => {
      if (archived) {
        group.archivedAt = group.archivedAt ?? new Date();
        group.archivedBy = new mongoose.Types.ObjectId(ownerPersonId);
      } else {
        group.archivedAt = null;
        group.archivedBy = null;
      }
    },
    actor
  );

  groupLogger.info(archived ? "group.archived" : "group.unarchived", {
    groupId,
    ownerPersonId,
  });

  return safeGroup;
};
