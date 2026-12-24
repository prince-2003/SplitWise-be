import { Request, Response } from 'express';
import {
  archiveGroup,
  createGroup,
  ensureDirectGroup,
  addMember,
  joinGroup,
  getGroupById,
  claimMemberToken,
  previewClaimToken,
  inviteMember,
  getGroupInviteSecret,
  rotateGroupInviteSecret,
  createDeviceLinkToken,
  completeDeviceLink,
  listMyDevices,
  revokeMyDevice,
  createMemberRecoveryToken,
  kickMember,
  leaveGroup,
  transferOwnership,
  updateGroup,
  listGroupTemplates,
  createGroupTemplate,
  updateGroupTemplate,
  deleteGroupTemplate,
} from '@/services/group';
import { createNudge } from '@/services/nudges';
import { persistIdempotency } from '@/controllers/helpers';
import { deviceChoiceOf } from '@/middleware/validate';
import { NotFoundError, sendErrorResponse } from '@/utils/errors';
import { stripMemberUpiIds } from '@/services/group/shared';

/** The signing trusted account device, when optionalTrustedAccountDevice verified one. */
const signerOf = (res: Response): { personId: string; kid: string } | undefined =>
  res.locals.verifiedPersonId && res.locals.verifiedKeyKid
    ? { personId: String(res.locals.verifiedPersonId), kid: String(res.locals.verifiedKeyKid) }
    : undefined;

export const createGroupHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string | undefined =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKeyKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const { name, members, category } = req.body;
    const caller = verifiedPersonId
      ? { personId: verifiedPersonId, kid: verifiedKeyKid }
      : undefined;
    const result = await createGroup(name, members, category, caller);

    const body = {
      group: result.group,
      groupSecret: result.groupSecret,
      groupSecretExpiresAt: result.groupSecretExpiresAt,
      claimTokens: result.claimTokens,
      claimTokenExpiresAt: result.claimTokenExpiresAt,
      message: "Share each member's one-time claimToken with them so they can claim their private rotating token.",
    };
    if (verifiedPersonId) {
      await persistIdempotency(null, verifiedPersonId, res, 201, body);
    }
    return res.status(201).json(body);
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
    const { friendId, friendEmail } = req.body;

    const result = await ensureDirectGroup(
      verifiedPersonId,
      friendId,
      verifiedKid ? { kid: verifiedKid } : undefined,
      friendEmail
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
    // Anonymous invite-link preview: never expose members' payment handles (UPI IDs).
    return res.status(200).json(res.locals.inviteSecretVerified ? stripMemberUpiIds(group) : group);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const joinGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { name, email, publicKeyJwk, deviceLabel } = req.body;
    const result = await joinGroup(
      groupId,
      { name, email, publicKeyJwk, deviceLabel },
      signerOf(res)
    );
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
      claimTokenExpiresAt: result.claimTokenExpiresAt,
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
    const { claimToken, publicKeyJwk, deviceLabel, emailProofToken, replaceExistingDevices } =
      req.body;
    const result = await claimMemberToken(groupId, claimToken, publicKeyJwk, deviceLabel, {
      signer: signerOf(res),
      emailProofToken,
      replaceExistingDevices,
      limit: deviceChoiceOf(req.body),
    });
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

/** POST /groups/:groupId/claim/preview (invite secret): who the seat is for, email masked. */
export const previewClaimHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    return res.status(200).json(await previewClaimToken(groupId, req.body.claimToken));
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const getInviteSecretHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string | undefined = res.locals.verifiedPersonId;
    const { groupSecret, expiresAt } = await getGroupInviteSecret(
      groupId,
      verifiedPersonId
        ? { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
        : undefined
    );
    return res.status(200).json({ groupSecret, expiresAt });
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const rotateInviteSecretHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const { groupSecret, expiresAt } = await rotateGroupInviteSecret(groupId, verifiedPersonId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    const body = { groupSecret, expiresAt };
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
      Boolean(res.locals.verifiedKeyTrusted),
      res.locals.verifiedKeyKid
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
    const { linkToken, publicKeyJwk, deviceLabel, emailProofToken } = req.body;
    const result = await completeDeviceLink(
      groupId,
      linkToken,
      publicKeyJwk,
      deviceLabel,
      deviceChoiceOf(req.body),
      emailProofToken
    );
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
    const callerTrusted = Boolean(
      res.locals.auth?.trustedForAccount ?? res.locals.verifiedKeyTrusted
    );
    await revokeMyDevice(
      groupId,
      verifiedPersonId,
      kid,
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid },
      { callerTrusted }
    );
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

export const inviteMemberHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, personId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const body = await inviteMember(groupId, personId, verifiedPersonId);
    await persistIdempotency(groupId, verifiedPersonId, res, 200, body);
    return res.status(200).json(body);
  } catch (error) {
    const retry = (error as { details?: { retryAfterSeconds?: unknown } } | null)?.details?.retryAfterSeconds;
    if (retry) {
      res.setHeader('Retry-After', String(retry));
    }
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

export const updateGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { name, category, kittyEnabled, kittyHolder } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const updatedGroup = await updateGroup(
      groupId,
      verifiedPersonId,
      { name, category, kittyEnabled, kittyHolder },
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
    );
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updatedGroup);
    return res.status(200).json(updatedGroup);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const leaveGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await leaveGroup(groupId, verifiedPersonId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 204, null);
    return res.status(204).send();
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const archiveGroupHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { archived } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const updatedGroup = await archiveGroup(
      groupId,
      verifiedPersonId,
      archived,
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
    );
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updatedGroup);
    return res.status(200).json(updatedGroup);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const createNudgeHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { to, message } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const nudge = await createNudge(groupId, verifiedPersonId, to, message, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 201, nudge);
    return res.status(201).json(nudge);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const listTemplatesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const result = await listGroupTemplates(groupId);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const createTemplateHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const template = await createGroupTemplate(groupId, verifiedPersonId, req.body, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 201, template);
    return res.status(201).json(template);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const updateTemplateHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, templateId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const updated = await updateGroupTemplate(
      groupId,
      templateId,
      verifiedPersonId,
      req.body,
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
    );
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updated);
    return res.status(200).json(updated);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const deleteTemplateHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, templateId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await deleteGroupTemplate(groupId, templateId, verifiedPersonId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 204, null);
    return res.status(204).send();
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};
