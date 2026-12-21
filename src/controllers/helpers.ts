import { Response } from 'express';
import type { ClientSession } from 'mongoose';
import { saveIdempotencyResult } from '@/middleware/auth';

/**
 * Persists an idempotency record synchronously before the response is sent,
 * marking `res.locals.idempotencyPersisted = true` on success.
 * With a `session` the write joins the caller's transaction (it commits atomically with the
 * ledger write, errors abort it) and the flag is left for the response interceptor.
 */
export const persistIdempotency = async (
  groupId: string | null,
  personId: string,
  res: Response,
  statusCode: number,
  body: unknown,
  session?: ClientSession
): Promise<void> => {
  const ok = await saveIdempotencyResult(
    groupId,
    personId,
    res.locals.idempotencyKey,
    statusCode,
    body,
    res.locals.idempotencyMeta,
    session
  );
  if (ok && !session) {
    res.locals.idempotencyPersisted = true;
  }
};
