import { createPerson, getMyGroups, updatePersonName } from '@/services/user';
import { saveIdempotencyResult } from '@/middleware/auth';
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
    const before = typeof req.query?.before === 'string' ? req.query.before : undefined;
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
    if (!res.locals.idempotencyManaged) {
      await saveIdempotencyResult(
        groupId,
        verifiedPersonId,
        res.locals.idempotencyKey,
        200,
        updated,
        res.locals.idempotencyMeta
      );
    }
    return res.status(200).json(updated);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};
