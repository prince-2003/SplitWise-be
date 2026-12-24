import {
  createPerson,
  deleteMyAccount,
  exportMyData,
  getMyGroups,
  recordTermsAcceptance,
  signInWithEmailProof,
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
import { deviceChoiceOf } from '@/middleware/validate';
import { computeKid } from '@/utils/crypto';
import { sendErrorResponse } from '@/utils/errors';
import { Request, Response } from 'express';

export const createPersonHandler = async (req: Request, res: Response) => {
  try {
    if (req.body?.emailProofToken && req.body?.publicKeyJwk) {
      // The caller proved control of the inbox: create the account or bind this device to it.
      const result = await signInWithEmailProof(req.body, deviceChoiceOf(req.body));
      if (result.status === 'one_more_step') {
        // `requiresDeviceApproval` is all that older apps know: it takes them to their approval screen.
        return res
          .status(201)
          .json({ keyRegistered: false, requiresDeviceApproval: true, oneMoreStep: result.oneMoreStep });
      }
      const acceptedVersion = req.body?.acceptedTermsVersion;
      if (!result.created && typeof acceptedVersion === 'string' && acceptedVersion) {
        // Device now bound to an existing account by its proven owner; a new account stored it already.
        await recordTermsAcceptance(String(result.person._id), acceptedVersion).catch(() => undefined);
      }
      return res.status(201).json({
        _id: result.person._id,
        name: result.person.name,
        email: result.person.email,
        upiId: result.person.upiId,
        keyRegistered: true,
        emailVerified: true,
        created: result.created,
        replacedDevices: result.replacedDevices,
        removedDevice: result.removedDevice,
        groups: result.groups,
      });
    }

    const newPerson = await createPerson(req.body, { createIfMissing: false });
    const reqJwk = req.body?.publicKeyJwk;
    const reqKid = reqJwk?.x && reqJwk?.y ? computeKid(reqJwk) : null;
    const keyRegistered = Boolean(
      reqKid &&
        Array.isArray(newPerson.publicKeys) &&
        newPerson.publicKeys.some((k) => k?.kid === reqKid)
    );
    if (!keyRegistered) {
      // New email, existing account, or keyless request: one identical answer, never the stored
      // _id/name/email, so this unauthenticated endpoint is not an email -> account oracle. A new
      // account needs an emailProofToken (POST /users/email-code/*); an existing one continues with
      // POST /users/device-auth/request (or passkey / recovery code / email proof).
      return res.status(201).json({ keyRegistered: false });
    }
    // Same condition that gates the echo below: this device's key is registered on the account, so
    // the request comes from the account holder. Failures here must not change the response.
    const acceptedTermsVersion = req.body?.acceptedTermsVersion;
    if (typeof acceptedTermsVersion === 'string' && acceptedTermsVersion) {
      try {
        await recordTermsAcceptance(String(newPerson._id), acceptedTermsVersion);
      } catch {
        /* best-effort; acceptance is re-sent on the next sign-in */
      }
    }
    return res.status(201).json({
      _id: newPerson._id,
      name: newPerson.name,
      email: newPerson.email,
      keyRegistered,
      emailVerified: Boolean(newPerson.emailVerifiedAt),
    });
  } catch (error) {
    if ((error as { name?: string } | null)?.name === 'ValidationError') {
      return res.status(400).json({ message: 'Invalid input.' });
    }
    return sendErrorResponse(res, error);
  }
};

/**
 * Authenticated contact resolution used by "Add friend": finds (or creates a placeholder for) the
 * person behind an email and returns their id with the caller-supplied name/email echoed back —
 * never stored PII. Requires a trusted account device, so it is not an anonymous oracle.
 */
export const resolveContactHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string =
      res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const name = String(req.body?.name ?? '').trim();
    const email = String(req.body?.email ?? '').trim().toLowerCase();
    const person = await createPerson({ name, email });
    const body = { _id: person._id, name, email };
    await persistIdempotency(null, verifiedPersonId, res, 200, body);
    return res.status(200).json(body);
  } catch (error) {
    if ((error as { name?: string } | null)?.name === 'ValidationError') {
      return res.status(400).json({ message: 'Invalid input.' });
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
