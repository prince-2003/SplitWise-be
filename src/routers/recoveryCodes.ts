import { Router, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import {
  authenticateAccountDevice,
  requireTrustedDevice,
} from '@/middleware/auth';
import { validateBody } from '@/middleware/validate';
import {
  generateRecoveryCodesForPerson,
  getRecoveryCodesStatus,
  recoverWithCode,
} from '@/services/recoveryCodes';
import { sendErrorResponse, UnauthorizedError } from '@/utils/errors';

const recoveryAttemptLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { message: 'Too many recovery attempts, please try again later.' },
});

const recoverWithCodeSchema = z.object({
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  code: z.string().trim().min(1, 'Recovery code is required.').max(64),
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
  async (_req: Request, res: Response) => {
    try {
      const personId = getAuthenticatedPersonId(res);
      const result = await generateRecoveryCodesForPerson(
        personId,
        getAuthenticatedActor(res)
      );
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
      const result = await recoverWithCode(req.body);
      return res.status(200).json(result);
    } catch (error) {
      return sendErrorResponse(res, error);
    }
  }
);

export default recoveryCodesRouter;
