import { Request, Response } from 'express';
import {
  createGroup,
  ensureDirectGroup,
  addMember,
  joinGroup,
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
  transferOwnership,
} from '@/services/group';
import { saveIdempotencyResult } from '@/middleware/auth';
import { NotFoundError, sendErrorResponse } from '@/utils/errors';

const persistIdempotency = async (
  groupId: string | null,
  personId: string,
  res: Response,
  statusCode: number,
  body: unknown
) => {
  if (!res.locals.idempotencyManaged) {
    await saveIdempotencyResult(
      groupId,
      personId,
      res.locals.idempotencyKey,
      statusCode,
      body,
      res.locals.idempotencyMeta
    );
  }
};

export const createGroupHandler = async (req: Request, res: Response) => {
  try {
    const { name, members, category } = req.body;
    const result = await createGroup(name, members, category);

    return res.status(201).json({
      group: result.group,
      groupSecret: result.groupSecret,
      claimTokens: result.claimTokens,
      message: "Share each member's one-time claimToken with them so they can claim their private rotating token.",
    });
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const ensureDirectGroupHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const { friendId } = req.body;

    const result = await ensureDirectGroup(
      verifiedPersonId,
      friendId,
      verifiedKid ? { kid: verifiedKid } : undefined
    );
    const statusCode = result.created ? 201 : 200;
    await persistIdempotency(null, verifiedPersonId, res, statusCode, result);
    return res.status(statusCode).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const getGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const group = await getGroupById(groupId);
    if (!group) {
      throw new NotFoundError('Group not found.');
    }
    return res.status(200).json(group);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const joinGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { name, email, publicKeyJwk, deviceLabel } = req.body;
    const result = await joinGroup(groupId, { name, email, publicKeyJwk, deviceLabel });
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const addMemberToGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { member } = req.body;
    const verifiedPersonId: string | undefined = res.locals.verifiedPersonId;
    const actor = verifiedPersonId
      ? { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
      : undefined;
    const result = await addMember(groupId, member, actor);
    const body = {
      group: result.group,
      claimToken: result.claimToken,
      message: 'Share this one-time claimToken with the new member.',
    };
    if (verifiedPersonId) {
      await persistIdempotency(groupId, verifiedPersonId, res, 200, body);
    }
    return res.status(200).json(body);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const claimMemberTokenHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { claimToken, publicKeyJwk, deviceLabel } = req.body;
    const result = await claimMemberToken(groupId, claimToken, publicKeyJwk, deviceLabel);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const getInviteSecretHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const groupSecret = await getGroupInviteSecret(groupId);
    return res.status(200).json({ groupSecret });
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const rotateInviteSecretHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const groupSecret = await rotateGroupInviteSecret(groupId, verifiedPersonId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    const body = { groupSecret };
    await persistIdempotency(groupId, verifiedPersonId, res, 200, body);
    return res.status(200).json(body);
  } catch (error) {
    return sendErrorResponse(res, error);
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
    await persistIdempotency(groupId, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const completeDeviceLinkHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { linkToken, publicKeyJwk, deviceLabel } = req.body;
    const result = await completeDeviceLink(groupId, linkToken, publicKeyJwk, deviceLabel);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const listMyDevicesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const devices = await listMyDevices(groupId, verifiedPersonId);
    return res.status(200).json(devices);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const revokeMyDeviceHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, kid } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await revokeMyDevice(groupId, verifiedPersonId, kid, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 204, null);
    return res.status(204).send();
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const recoverMemberDeviceHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, personId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await createMemberRecoveryToken(groupId, verifiedPersonId, personId);
    await persistIdempotency(groupId, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const kickMemberHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, personId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await kickMember(groupId, verifiedPersonId, personId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 204, null);
    return res.status(204).send();
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const transferOwnershipHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { newOwnerId } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const updatedGroup = await transferOwnership(groupId, verifiedPersonId, newOwnerId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updatedGroup);
    return res.status(200).json(updatedGroup);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};
