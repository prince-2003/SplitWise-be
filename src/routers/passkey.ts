import { Router, Request, Response } from 'express';
import { z } from 'zod';
import {
  authenticateAccountDevice,
  enforceIdempotency,
  requireTrustedDevice,
} from '@/middleware/auth';
import {
  deviceChoiceOf,
  deviceChoiceShape,
  ownerProofSchema,
  passkeyAssertionSchema,
  validateBody,
} from '@/middleware/validate';
import { approveNewWayIn } from '@/services/newWayIn';
import {
  createPasskeyConfirmOptions,
  createPasskeyLoginOptions,
  createPasskeyRegistrationOptions,
  listPasskeys,
  removePasskey,
  verifyPasskeyLogin,
  verifyPasskeyRegistration,
} from '@/services/passkey';
import { persistIdempotency } from '@/controllers/helpers';
import { getAuthenticatedActor, getAuthenticatedPersonId } from '@/routers/helpers';
import { sendErrorResponse } from '@/utils/errors';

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

export const passkeyLoginVerifySchema = z.object({
  ...deviceChoiceShape,
  challengeId: z.string().trim().min(1, 'challengeId is required.'),
  assertion: passkeyAssertionSchema,
  publicKeyJwk: z
    .any()
    .refine((val) => val !== undefined, { message: 'publicKeyJwk is required.' }),
  deviceLabel: z.string().trim().max(80).optional(),
});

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
  validateBody(ownerProofSchema),
  enforceIdempotency,
  async (req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      // Checked here only: the challenge this issues is what /register/verify needs.
      await approveNewWayIn(personId, 'add_passkey', req.body, originHeader);
      const result = await createPasskeyRegistrationOptions(personId, originHeader);
      await persistIdempotency(null, personId, res, 200, result);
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
      await persistIdempotency(null, personId, res, 200, result);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

// A passkey the account already has, as proof for adding another way in (see services/newWayIn.ts).
passkeyRouter.post(
  '/confirm/options',
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  async (req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const result = await createPasskeyConfirmOptions(personId, originHeader);
      await persistIdempotency(null, personId, res, 200, result);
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
      await persistIdempotency(null, personId, res, 200, result);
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
      const result = await verifyPasskeyLogin(req.body, originHeader, deviceChoiceOf(req.body));
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

export default passkeyRouter;
