import { Balance } from '@/models/balance';
import { Group } from '@/models/group';
import { Person, IPerson } from '@/models/user';



export const getAllPeople = async (): Promise<any[]> => {
  return Person.aggregate([
    {
      $lookup: {
        from: 'groups',
        localField: '_id',
        foreignField: 'members',
        as: 'groups'
      }
    },
   
    {
      $project: {
        _id: 1,
        name: 1,
        email: 1,
        createdAt: 1,
        updatedAt: 1,
        groups: {
          $map: {
            input: '$groups',
            as: 'group',
            in: {
              _id: '$$group._id',
              name: '$$group.name'
            }
          }
        }
      }
    }
  ]);
};

export const getPersonById = async (personId: string): Promise<any | null> => {
  const person = await Person.findById(personId).lean();
  if (!person) {
    return null;
  }

  const balances = await Balance.find({ person: personId })
    .populate('group', 'name'); 

  const balanceDetails = balances.map(b => ({
    group: b.group, 
    amount: b.amount
  }));

  return { ...person, balances: balanceDetails };
};

export const createPerson = async (personData: IPerson): Promise<IPerson> => {
  const existingPerson = await Person.findOne({ email: personData.email });
  if (existingPerson) {
    Object.assign(existingPerson, personData);
    return existingPerson.save();
  }
  const person = new Person(personData);
  return person.save();
};

export const getGroupByPatientId = async (patientID: string) => {
  const groups = await Group.find({ members: patientID }).populate('members', 'name _id');
  if (!groups || groups.length === 0) {
    return null;
  }
  return groups;
};