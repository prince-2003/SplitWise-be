import {
  createPerson,
  deleteMyAccount,
  exportMyData,
  getMyGroups,
  updatePersonName,
  updatePersonUpi,
} from '@/services/user';
import {
  listMyNudges,
  markNudgeRead,
  subscribePush,
  unsubscribePush,
} from '@/services/nudges';
import { getPublicVapidInfo } from '@/utils/webPush';
import { persistIdempotency } from '@/controllers/helpers';
import { computeKid } from '@/utils/crypto';
import { sendErrorResponse } from '@/utils/errors';
import { Request, Response } from 'express';

export const createPersonHandler = async (req: Request, res: Response) => {
  try {
    const newPerson = await createPerson(req.body);
    const reqJwk = req.body?.publicKeyJwk;
    const reqKid = reqJwk?.x && reqJwk?.y ? computeKid(reqJwk) : null;
    const keyRegistered = Boolean(
      reqKid &&
        Array.isArray(newPerson.publicKeys) &&
        newPerson.publicKeys.some((k: any) => k?.kid === reqKid)
    );
    return res.status(201).json({
      _id: newPerson._id,
      name: newPerson.name,
      email: newPerson.email,
      keyRegistered,
    });
  } catch (error: any) {
    if (error?.name === 'ValidationError') {
      return res.status(400).json({ message: error.message });
    }
    return sendErrorResponse(res, error);
  }
};

export const getMyGroupsHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const rawLimit = typeof req.query?.limit === 'string' ? Number(req.query.limit) : undefined;
    const before = typeof req.query?.before === 'string' ? req.query.before.trim() : undefined;
    const paginated = req.query?.paginated === '1' || req.query?.paginated === 'true';
    const result = await getMyGroups(verifiedPersonId, {
      paginated,
      limit: rawLimit !== undefined && Number.isFinite(rawLimit) ? rawLimit : undefined,
      before,
    });
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const updateMyNameHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const { name } = req.body;

    const updated = await updatePersonName(verifiedPersonId, name, groupId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    if (!updated) {
      return res.status(404).json({ message: 'Person not found.' });
    }
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updated);
    return res.status(200).json(updated);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const updateMyUpiHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKeyKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const { upiId } = req.body;

    const updated = await updatePersonUpi(verifiedPersonId, upiId, {
      personId: verifiedPersonId,
      kid: verifiedKeyKid,
    });
    if (!updated) {
      return res.status(404).json({ message: 'Person not found.' });
    }
    await persistIdempotency(null, verifiedPersonId, res, 200, updated);
    return res.status(200).json(updated);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const listMyNudgesHandler = async (_req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const result = await listMyNudges(verifiedPersonId);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const markNudgeReadHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKeyKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const { nudgeId } = req.params;
    const updated = await markNudgeRead(verifiedPersonId, nudgeId, {
      personId: verifiedPersonId,
      kid: verifiedKeyKid,
    });
    await persistIdempotency(null, verifiedPersonId, res, 200, updated);
    return res.status(200).json(updated);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const getVapidKeyHandler = (_req: Request, res: Response) => {
  return res.status(200).json(getPublicVapidInfo());
};

export const subscribePushHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKeyKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const result = await subscribePush(
      verifiedPersonId,
      req.body,
      verifiedKeyKid,
      { personId: verifiedPersonId, kid: verifiedKeyKid }
    );
    await persistIdempotency(null, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const unsubscribePushHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKeyKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const { endpoint } = req.body;
    const result = await unsubscribePush(verifiedPersonId, endpoint, {
      personId: verifiedPersonId,
      kid: verifiedKeyKid,
    });
    await persistIdempotency(null, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const exportMyDataHandler = async (_req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const data = await exportMyData(verifiedPersonId);
    return res.status(200).json(data);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const deleteMyAccountHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const verifiedKeyKid: string | undefined =
      res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const result = await deleteMyAccount(verifiedPersonId, req.body, {
      personId: verifiedPersonId,
      kid: verifiedKeyKid,
    });
    await persistIdempotency(null, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};
