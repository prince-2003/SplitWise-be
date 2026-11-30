import { Request, Response } from 'express';
import { createGroup, addMember, getGroupById, claimMemberToken } from '@/services/group';

export const createGroupHandler = async (req: Request, res: Response) => {
  try {
    const { name, members, category } = req.body;

    if (!name || !members || !category) {
      return res.status(400).json({ message: 'Group name, members, and category are required.' });
    }
    if (!Array.isArray(members) || members.length === 0) {
      return res.status(400).json({ message: 'At least one member is required.' });
    }

    const result = await createGroup(name, members, category);

    return res.status(201).json({
      group: result.group,
      groupSecret: result.groupSecret,
      claimTokens: result.claimTokens,
      message: 'Share each member\'s one-time claimToken with them so they can claim their private rotating token.',
    });
  } catch (error) {
    if (error instanceof Error) {
      return res.status(500).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const getGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const group = await getGroupById(groupId);
    if (!group) {
      return res.status(404).json({ message: 'Group not found.' });
    }
    return res.status(200).json(group);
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
    const { member } = req.body;

    if (!member || !member.email || !member.name) {
      return res.status(400).json({ message: 'Member name and email are required.' });
    }

    const result = await addMember(groupId, member);

    return res.status(200).json({
      group: result.group,
      claimToken: result.claimToken,
      message: 'Share this one-time claimToken with the new member.',
    });
  } catch (error) {
    if (error instanceof Error) {
      const status = error.message.includes('already a member') ? 409 : 500;
      return res.status(status).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const claimMemberTokenHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { claimToken } = req.body;

    if (!claimToken) {
      return res.status(400).json({ message: 'claimToken is required.' });
    }

    const result = await claimMemberToken(groupId, claimToken);
    return res.status(200).json(result);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(403).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};
