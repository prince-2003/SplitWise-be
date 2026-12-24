import { Router, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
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
  validateBody,
} from '@/middleware/validate';
import { approveNewWayIn } from '@/services/newWayIn';
import {
  generateRecoveryCodesForPerson,
  getRecoveryCodesStatus,
  recoverWithCode,
} from '@/services/recoveryCodes';
import { persistIdempotency } from '@/controllers/helpers';
import { getAuthenticatedActor, getAuthenticatedPersonId } from '@/routers/helpers';
import { sendErrorResponse, TooManyRequestsError } from '@/utils/errors';
import { createCoordinationRateLimitStore, overEmailLimit } from '@/utils/rateLimitStore';

const recoveryAttemptLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  store: createCoordinationRateLimitStore('recovery-attempt'),
  message: { message: 'Too many recovery attempts, please try again later.' },
});

export const recoverWithCodeSchema = z.object({
  ...deviceChoiceShape,
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  code: z.string().trim().min(1, 'Recovery code is required.').max(64),
  publicKeyJwk: z
    .any()
    .refine((val) => val !== undefined, { message: 'publicKeyJwk is required.' }),
  deviceLabel: z.string().trim().max(80).optional(),
});

const recoveryCodesRouter = Router();

recoveryCodesRouter.get(
  '/status',
  authenticateAccountDevice,
  requireTrustedDevice,
  async (_req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const status = await getRecoveryCodesStatus(personId);
      return res.status(200).json(status);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

recoveryCodesRouter.post(
  '/generate',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(ownerProofSchema),
  enforceIdempotency,
  async (req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const originHeader =
        typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      await approveNewWayIn(personId, 'new_backup_codes', req.body, originHeader);
      const result = await generateRecoveryCodesForPerson(
        personId,
        getAuthenticatedActor(res)
      );
      await persistIdempotency(null, personId, res, 200, result);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

recoveryCodesRouter.post(
  '/recover',
  recoveryAttemptLimiter,
  validateBody(recoverWithCodeSchema),
  async (req: Request, res: Response) => {
    try {
      if (await overEmailLimit('recovery:email', req.body.email, req.ip, 8, 15 * 60 * 1000)) {
        throw new TooManyRequestsError(
          'Too many recovery attempts for this account, please try again later.'
        );
      }
      const result = await recoverWithCode(req.body, deviceChoiceOf(req.body));
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

export default recoveryCodesRouter;
