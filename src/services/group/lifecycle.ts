import { randomUUID } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { Person, IPerson } from "@/models/user";
import { generateToken } from "@/utils/crypto";
import { runInTransaction } from "@/utils/db";
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";
import {
  emitGroupAndMembersInvalidation,
  findOrCreatePerson,
  formatSafeGroup,
  groupLogger,
} from "./shared";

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
      throw new ConflictError(
        `A member named "${m.name.trim()}" is duplicated in this group. Please use distinct names.`
      );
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
      throw new ConflictError(
        `A member named "${doc.name}" is already in this group. Please use distinct names.`
      );
    }
    seenResolvedNames.add(resolvedLower);
  }

  const memberIds = memberDocs.map((doc) => doc._id);

  const txResult = await runInTransaction(async (session) => {
    const [newGroup] = await Group.create(
      [
        {
          name,
          members: memberIds,
          owner: memberIds[0],
          category,
        },
      ],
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

  emitGroupAndMembersInvalidation(
    memberIds.map((mId) => mId!.toString()),
    null
  );

  groupLogger.info("group.created", {
    groupId: txResult.group._id?.toString(),
    memberCount: memberIds.length,
    category,
  });

  return txResult;
};

export const getGroupById = async (groupId: string) => {
  // Only expose _id, name, category, owner, members: [{ _id, name }], createdAt — never expose email or groupSecret
  const group = await Group.findById(groupId)
    .populate("members", "name")
    .lean();

  if (!group) return null;

  return formatSafeGroup(group);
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

  const memberIds = (updated.members || group.members || []).map((m: any) =>
    m.toString()
  );
  notifyQueryInvalidation(memberIds, [["group", groupId, "invite"]], actor);

  groupLogger.info("group.invite_secret_rotated", {
    groupId,
    ownerPersonId,
  });

  return updated.groupSecret;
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
      Balance.findOne({ group: groupId, person: newOwnerId })
        .select("publicKeys")
        .session(session)
        .lean(),
      Person.findById(newOwnerId).select("publicKeys").session(session).lean(),
    ]);
    const hasDevice =
      (Array.isArray(bal?.publicKeys) && bal.publicKeys.length > 0) ||
      (Array.isArray(targetPerson?.publicKeys) && targetPerson.publicKeys.length > 0);
    if (!hasDevice) {
      throw new BadRequestError(
        "New owner must claim their device access before taking ownership."
      );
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

  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.ownership_transferred", {
    groupId,
    fromPersonId: ownerPersonId,
    toPersonId: newOwnerId,
  });

  return safeGroup;
};
