import { Request, Response } from 'express';
import { sendCodeErrorResponse } from '@/controllers/emailVerification';
import { persistIdempotency } from '@/controllers/helpers';
import { deviceChoiceOf } from '@/middleware/validate';
import { getAuthenticatedActor, getAuthenticatedPersonId } from '@/routers/helpers';
import {
  confirmRecoveryEmail,
  getRecoveryEmail,
  removeRecoveryEmail,
  requestChangeCode,
  requestRecoveryEmailChange,
  requestRecoverySignIn,
  signInWithRecoveryEmail,
  verifyChangeCode,
  verifyRecoverySignIn,
} from '@/services/recoveryEmail';

/** GET /users/me/recovery-email (signed, trusted device): masked address or null. */
export const getRecoveryEmailHandler = async (_req: Request, res: Response) => {
  try {
    return res.status(200).json(await getRecoveryEmail(getAuthenticatedPersonId(res)));
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/me/recovery-email/code (signed, trusted device): code to the new address. */
export const requestRecoveryEmailHandler = async (req: Request, res: Response) => {
  try {
    const personId = getAuthenticatedPersonId(res);
    const result = await requestRecoveryEmailChange(
      personId,
      req.body.email,
      req.ip,
      req.body.emailProofToken
    );
    await persistIdempotency(null, personId, res, 202, result);
    return res.status(202).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** PUT /users/me/recovery-email (signed, trusted device): code -> address stored. */
export const confirmRecoveryEmailHandler = async (req: Request, res: Response) => {
  try {
    const personId = getAuthenticatedPersonId(res);
    const result = await confirmRecoveryEmail(personId, req.body, getAuthenticatedActor(res), req.ip);
    await persistIdempotency(null, personId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** DELETE /users/me/recovery-email (signed, trusted device). */
export const removeRecoveryEmailHandler = async (req: Request, res: Response) => {
  try {
    const personId = getAuthenticatedPersonId(res);
    const result = await removeRecoveryEmail(personId, req.body?.emailProofToken, getAuthenticatedActor(res));
    await persistIdempotency(null, personId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/me/change-code (signed, trusted device): code to the account's main or recovery inbox. */
export const requestChangeCodeHandler = async (req: Request, res: Response) => {
  try {
    const personId = getAuthenticatedPersonId(res);
    const result = await requestChangeCode(personId, req.body, req.ip);
    await persistIdempotency(null, personId, res, 202, result);
    return res.status(202).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/me/change-code/verify (signed, trusted device): code -> single-use emailProofToken. */
export const verifyChangeCodeHandler = async (req: Request, res: Response) => {
  try {
    const personId = getAuthenticatedPersonId(res);
    const result = await verifyChangeCode(personId, req.body, req.ip);
    await persistIdempotency(null, personId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/recovery-email/request: the same 202 whether or not the address matches. */
export const requestRecoverySignInHandler = async (req: Request, res: Response) => {
  try {
    return res.status(202).json(await requestRecoverySignIn(req.body, req.ip));
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/recovery-email/verify: code -> recoveryProofToken. */
export const verifyRecoverySignInHandler = async (req: Request, res: Response) => {
  try {
    return res.status(200).json(await verifyRecoverySignIn(req.body, req.ip));
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};

/** POST /users/recovery-email/sign-in: recovery proof -> this device is signed in. */
export const signInWithRecoveryEmailHandler = async (req: Request, res: Response) => {
  try {
    return res.status(200).json(await signInWithRecoveryEmail(req.body, deviceChoiceOf(req.body)));
  } catch (error) {
    return sendCodeErrorResponse(res, error);
  }
};
