import { Request, Response } from 'express';
import { persistIdempotency } from '@/controllers/helpers';
import {
  getMyEmailVerification,
  requestEmailCode,
  verifyEmailCode,
  verifyMyEmail,
} from '@/services/emailVerification';
import { sendErrorResponse } from '@/utils/errors';

/** Error response that also tells rate-limited clients when to retry. */
export const sendCodeErrorResponse = (res: Response, error: unknown) => {
  const retry = (error as { details?: { retryAfterSeconds?: unknown } } | null)?.details?.retryAfterSeconds;
  if (retry) {
    res.setHeader('Retry-After', String(retry));
  }
  return sendErrorResponse(res, error);
};

/** POST /users/email-code/request (unauthenticated). Same 202 for known, unknown and deleted emails. */
export const requestEmailCodeHandler = async (req: Request, res: Response) => {
  try {
    const result = await requestEmailCode({
      email: req.body.email,
      purpose: req.body.purpose,
      ip: req.ip,
    });
    return res.status(202).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/email-code/verify (unauthenticated): code -> single-use emailProofToken. */
export const verifyEmailCodeHandler = async (req: Request, res: Response) => {
  try {
    const result = await verifyEmailCode({
      email: req.body.email,
      purpose: req.body.purpose,
      code: req.body.code,
      ip: req.ip,
    });
    return res.status(200).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** GET /users/me/email-verification (signed, account device). */
export const getMyEmailVerificationHandler = async (_req: Request, res: Response) => {
  try {
    const personId: string = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    return res.status(200).json(await getMyEmailVerification(personId));
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

/** POST /users/me/email-verification (signed, trusted device): proof (purpose verify_email) -> verified. */
export const verifyMyEmailHandler = async (req: Request, res: Response) => {
  try {
    const personId: string = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const kid: string | undefined = res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
    const result = await verifyMyEmail(personId, req.body.emailProofToken, { personId, kid });
    await persistIdempotency(null, personId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};
