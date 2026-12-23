import { Router, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import {
  authenticateAccountDevice,
  enforceIdempotency,
  requireTrustedDevice,
} from '@/middleware/auth';
import { deviceChoiceOf, deviceChoiceShape, validateBody } from '@/middleware/validate';
import {
  generateRecoveryCodesForPerson,
  getRecoveryCodesStatus,
  recoverWithCode,
} from '@/services/recoveryCodes';
import { persistIdempotency } from '@/controllers/helpers';
import { getAuthenticatedActor, getAuthenticatedPersonId } from '@/routers/helpers';
import { getCoordinationAdapter } from '@/utils/coordination';
import { sendErrorResponse, TooManyRequestsError } from '@/utils/errors';
import { createCoordinationRateLimitStore } from '@/utils/rateLimitStore';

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
  enforceIdempotency,
  async (_req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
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
      const normalizedEmail = req.body.email.trim().toLowerCase();
      const emailAttempts = await getCoordinationAdapter().incrementWindow(
        `recovery:email:${normalizedEmail}`,
        15 * 60 * 1000
      );
      if (emailAttempts > 8) {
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
