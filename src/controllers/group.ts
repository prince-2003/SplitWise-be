import { Request, Response } from 'express';
import {
  createGroup,
  addMember,
  getGroupById,
  claimMemberToken,
  getGroupInviteSecret,
  rotateGroupInviteSecret,
  createDeviceLinkToken,
  completeDeviceLink,
  listMyDevices,
  revokeMyDevice,
  createMemberRecoveryToken,
  kickMember,
} from '@/services/group';
import { saveIdempotencyResult } from '@/middleware/auth';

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
      const msg = error.message;
      const status =
        msg.toLowerCase().includes('duplicate') || msg.includes('already') ? 409 : 400;
      return res.status(status).json({ message: msg });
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
      const msg = error.message;
      const status =
        msg.toLowerCase().includes('duplicate') || msg.includes('already') ? 409 : 400;
      return res.status(status).json({ message: msg });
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
      const status =
        error.message.includes('already a member') ||
        error.message.includes('already in this group')
          ? 409
          : 500;
      return res.status(status).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const claimMemberTokenHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { claimToken, publicKeyJwk, deviceLabel } = req.body;

    if (!claimToken || !publicKeyJwk) {
      return res.status(400).json({ message: 'claimToken and publicKeyJwk are required.' });
    }

    const result = await claimMemberToken(groupId, claimToken, publicKeyJwk, deviceLabel);
    return res.status(200).json(result);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(403).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const getInviteSecretHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const groupSecret = await getGroupInviteSecret(groupId);
    const body = { groupSecret };
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 200, body, res.locals.idempotencyMeta);
    return res.status(200).json(body);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(404).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const rotateInviteSecretHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const groupSecret = await rotateGroupInviteSecret(groupId, verifiedPersonId);
    const body = { groupSecret };
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 200, body, res.locals.idempotencyMeta);
    return res.status(200).json(body);
  } catch (error) {
    if (error instanceof Error) {
      const status = error.message.includes('Only the group owner') ? 403 : 404;
      return res.status(status).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const createDeviceLinkHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await createDeviceLinkToken(
      groupId,
      verifiedPersonId,
      Boolean(res.locals.verifiedKeyTrusted)
    );
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 200, result, res.locals.idempotencyMeta);
    return res.status(200).json(result);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(404).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const completeDeviceLinkHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { linkToken, publicKeyJwk, deviceLabel } = req.body;
    const result = await completeDeviceLink(groupId, linkToken, publicKeyJwk, deviceLabel);
    return res.status(200).json(result);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(403).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const listMyDevicesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const devices = await listMyDevices(groupId, verifiedPersonId);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 200, devices, res.locals.idempotencyMeta);
    return res.status(200).json(devices);
  } catch (error) {
    if (error instanceof Error) {
      return res.status(404).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const revokeMyDeviceHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, kid } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await revokeMyDevice(groupId, verifiedPersonId, kid);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 204, null, res.locals.idempotencyMeta);
    return res.status(204).send();
  } catch (error) {
    if (error instanceof Error) {
      return res.status(404).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const recoverMemberDeviceHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, personId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await createMemberRecoveryToken(groupId, verifiedPersonId, personId);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 200, result, res.locals.idempotencyMeta);
    return res.status(200).json(result);
  } catch (error) {
    if (error instanceof Error) {
      const status = error.message.includes('Only the group owner') ? 403 : 400;
      return res.status(status).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const kickMemberHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, personId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await kickMember(groupId, verifiedPersonId, personId);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 204, null, res.locals.idempotencyMeta);
    return res.status(204).send();
  } catch (error) {
    if (error instanceof Error) {
      const status = error.message.includes('Only the group owner') ? 403 : 400;
      return res.status(status).json({ message: error.message });
    }
    return res.status(500).json({ message: 'An unknown error occurred.' });
  }
};
