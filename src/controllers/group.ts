import { Request, Response } from 'express';
import { createGroup, addMember, getGroupByPatientId } from '@/services/group';

export const createGroupHandler = async (req: Request, res: Response) => {
  try {
    const { name, members } = req.body;

    if (!name || !members) {
      return res.status(400).json({ message: 'Group name and members are required.' });
    }

    
    const group = await createGroup(name, members);

    return res.status(201).json(group);
  } catch (error) {
    
    if (error instanceof Error) {
      return res.status(500).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};


export const addMemberToGroupHandler = async (req: Request, res: Response) => {
    try {
        const { groupId } = req.params;
        const {member} = req.body; 
        console.log('Adding member:', member);

        if (!member || !member.email) {
            return res.status(400).json({ message: 'Member details are required.' });
        }

        const updatedGroup = await addMember(groupId, member);
        
        return res.status(200).json(updatedGroup);

    } catch (error) {
        if (error instanceof Error) {
            return res.status(500).json({ message: error.message });
        }
        return res.status(500).json({ message: 'An unknown error occurred.' });
    }
};

export const getGroupByPatientIdHandler = async (req: Request, res: Response) => {
  try {
    const { patientID } = req.params;
    if (!patientID) {
      return res.status(400).json({ message: 'Patient ID is required.' });
    } 

    const group = await getGroupByPatientId(patientID);
    
    
    return res.status(200).json(group);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(500).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
}