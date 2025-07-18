import { Group } from '@/models/group';
import { Person, IPerson } from '@/models/user';



const findOrCreatePerson = async (personDetails: IPerson ): Promise<IPerson> => {

  const person = await Person.findOneAndUpdate(
    { email: personDetails.email.toLowerCase() },
    { $set: { name: personDetails.name } },
    { new: true, upsert: true }
  );
  return person;
};


export const createGroup = async (name: string, members: IPerson[]) => {

  const memberDocs = await Promise.all(members.map(member => findOrCreatePerson(member)));
  
  const memberIds = memberDocs.map(doc => doc._id);

  const newGroup = await Group.create({
    name,
    members: memberIds,
  });

  return newGroup;
};


export const addMember = async (groupId: string, memberDetails: IPerson) => {
    const person = await findOrCreatePerson(memberDetails);


    const updatedGroup = await Group.findByIdAndUpdate(
        groupId,
        { $addToSet: { members: person._id } },
        { new: true } 
    ).populate('members'); 

    if (!updatedGroup) {
        throw new Error('Group not found.');
    }

    return updatedGroup;
}

export const getGroupByPatientId = async (patientID: string) => {
  const group = await Group.findOne({ members: patientID }).populate('members');
  if (!group) {
    return null;
  }
  return group;
};