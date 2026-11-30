import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Person, IPerson } from "@/models/user";
import { generateToken, hashToken } from "@/utils/crypto";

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
    // Already claimed or already has a pending claimToken — do NOT leak/re-issue
    return existing.personTokenHash ? null : existing.claimToken ?? null;
  }
  const claimToken = generateToken();
  await Balance.create({
    person: personId,
    group: groupId,
    amount: 0,
    claimToken,
    personTokenHash: null,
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
  const person = await findOrCreatePerson(memberDetails);

  const existingGroup = await Group.findById(groupId).lean();
  if (!existingGroup) {
    throw new Error("Group not found.");
  }

  const alreadyMember = existingGroup.members.some(
    (id) => id.toString() === person._id!.toString()
  );

  if (alreadyMember) {
    throw new Error("Person is already a member of this group.");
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
 * Exchanges a one-time public claimToken for a private rotating personToken.
 * The claimToken is atomically invalidated so it can never be reused.
 */
export const claimMemberToken = async (
  groupId: string,
  claimToken: string
): Promise<{ personId: string; personToken: string }> => {
  const personToken = generateToken();
  const personTokenHash = hashToken(personToken);

  const claimed = await Balance.findOneAndUpdate(
    { group: groupId, claimToken },
    { $set: { claimToken: null, personTokenHash } },
    { new: true }
  );

  if (!claimed) {
    throw new Error("Invalid or already-claimed invite token.");
  }

  return {
    personId: claimed.person.toString(),
    personToken,
  };
};
