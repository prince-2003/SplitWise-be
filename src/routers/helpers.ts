import { Response } from 'express';
import { UnauthorizedError } from '@/utils/errors';
import { QueryInvalidationActor } from '@/ws/deviceAuthWs';

/** Returns the verified personId from `res.locals` or throws `UnauthorizedError`. */
export function getAuthenticatedPersonId(res: Response): string {
  const personId: string | undefined =
    res.locals.auth?.personId ?? res.locals.verifiedPersonId;
  if (!personId) {
    throw new UnauthorizedError('Authentication required.');
  }
  return personId;
}

/** Builds the WS query-invalidation actor metadata from `res.locals`. */
export function getAuthenticatedActor(res: Response): QueryInvalidationActor {
  return {
    personId: res.locals.auth?.personId ?? res.locals.verifiedPersonId,
    kid: res.locals.auth?.kid ?? res.locals.verifiedKeyKid,
  };
}
