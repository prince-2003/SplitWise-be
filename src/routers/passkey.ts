import { Router, Request, Response } from 'express';
import { z } from 'zod';
import {
  authenticateAccountDevice,
  enforceIdempotency,
  requireTrustedDevice,
} from '@/middleware/auth';
import { validateBody } from '@/middleware/validate';
import {
  createPasskeyLoginOptions,
  createPasskeyRegistrationOptions,
  listPasskeys,
  removePasskey,
  verifyPasskeyLogin,
  verifyPasskeyRegistration,
} from '@/services/passkey';
import { sendErrorResponse, UnauthorizedError } from '@/utils/errors';

const passkeyRegisterVerifySchema = z.object({
  challengeId: z.string().trim().min(1, 'challengeId is required.'),
  response: z
    .object({
      id: z.string().min(1),
      rawId: z.string().min(1),
      response: z
        .object({
          clientDataJSON: z.string().min(1),
          attestationObject: z.string().min(1),
        })
        .passthrough(),
      type: z.string().min(1),
    })
    .passthrough(),
  label: z.string().trim().max(60).optional(),
});

const passkeyLoginOptionsSchema = z.object({
  email: z
    .string()
    .trim()
    .toLowerCase()
    .email('Valid email is required.')
    .optional()
    .or(z.literal('')),
});

const passkeyLoginVerifySchema = z.object({
  challengeId: z.string().trim().min(1, 'challengeId is required.'),
  assertion: z
    .object({
      id: z.string().min(1),
      rawId: z.string().min(1),
      response: z
        .object({
          clientDataJSON: z.string().min(1),
          authenticatorData: z.string().min(1),
          signature: z.string().min(1),
        })
        .passthrough(),
      type: z.string().min(1),
    })
    .passthrough(),
  publicKeyJwk: z
    .any()
    .refine((val) => val !== undefined, { message: 'publicKeyJwk is required.' }),
  deviceLabel: z.string().trim().max(80).optional(),
});

function getAuthenticatedPersonId(res: Response): string {
  const personId: string | undefined =
    res.locals.auth?.personId ?? res.locals.verifiedPersonId;
  if (!personId) {
    throw new UnauthorizedError('Authentication required.');
  }
  return personId;
}

function getAuthenticatedActor(res: Response) {
  return {
    personId: res.locals.auth?.personId ?? res.locals.verifiedPersonId,
    kid: res.locals.auth?.kid ?? res.locals.verifiedKeyKid,
  };
}

const passkeyRouter = Router();

passkeyRouter.get(
  '/',
  authenticateAccountDevice,
  requireTrustedDevice,
  async (_req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const result = await listPasskeys(personId);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

passkeyRouter.post(
  '/register/options',
  authenticateAccountDevice,
  requireTrustedDevice,
  async (req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const result = await createPasskeyRegistrationOptions(personId, originHeader);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

passkeyRouter.post(
  '/register/verify',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(passkeyRegisterVerifySchema),
  enforceIdempotency,
  async (req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const result = await verifyPasskeyRegistration(
        personId,
        req.body,
        originHeader,
        getAuthenticatedActor(res)
      );
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

passkeyRouter.delete(
  '/:credentialId',
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  async (req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const result = await removePasskey(
        personId,
        req.params.credentialId,
        getAuthenticatedActor(res)
      );
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

passkeyRouter.post(
  '/login/options',
  validateBody(passkeyLoginOptionsSchema),
  async (req: Request, res: Response) => {
    try {
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const result = await createPasskeyLoginOptions(req.body.email, originHeader);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

passkeyRouter.post(
  '/login/verify',
  validateBody(passkeyLoginVerifySchema),
  async (req: Request, res: Response) => {
    try {
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const result = await verifyPasskeyLogin(req.body, originHeader);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

export default passkeyRouter;
