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
  const email = personData.email.trim().toLowerCase();
  const name = personData.name.trim();
  try {
    const person = await Person.findOneAndUpdate(
      { email },
      { $setOnInsert: { name, email } },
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

export const updatePersonName = async (
  personId: string,
  name: string,
  groupId?: string
): Promise<IPerson | null> => {
  const trimmed = name.trim();
  const lower = trimmed.toLowerCase();

  // Prevent duplicate display names across all groups the user belongs to (Person.name is global)
  const groups = await Group.find({ members: personId }).populate('members', 'name').lean();
  for (const g of groups) {
    const conflict = (g.members as any[]).some(
      (m) => m._id.toString() !== personId && m.name?.trim().toLowerCase() === lower
    );
    if (conflict) {
      throw new Error(`Another member in "${g.name}" already uses the name "${trimmed}".`);
    }
  }

  return Person.findByIdAndUpdate(personId, { name: trimmed }, { new: true });
};

export const getGroupByPatientId = async (patientID: string) => {
  const groups = await Group.find({ members: patientID })
    .select('-groupSecret')
    .populate('members', 'name _id')
    .lean();
  return groups || [];
};