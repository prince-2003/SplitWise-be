import { Group } from "@/models/group";
import { Person, IPerson } from "@/models/user";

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

  return newGroup;
};

export const addMember = async (groupId: string, memberDetails: IPerson) => {
  const person = await findOrCreatePerson(memberDetails);

  const updatedGroup = await Group.findByIdAndUpdate(
    groupId,
    { $addToSet: { members: person._id } },
    { new: true }
  ).populate("members");

  if (!updatedGroup) {
    throw new Error("Group not found.");
  }

  return updatedGroup;
};
