import { Response } from 'express';
import { saveIdempotencyResult } from '@/middleware/auth';

/**
 * Persists an idempotency record synchronously before the response is sent,
 * marking `res.locals.idempotencyPersisted = true` on success.
 */
export const persistIdempotency = async (
  groupId: string | null,
  personId: string,
  res: Response,
  statusCode: number,
  body: unknown
): Promise<void> => {
  const ok = await saveIdempotencyResult(
    groupId,
    personId,
    res.locals.idempotencyKey,
    statusCode,
    body,
    res.locals.idempotencyMeta
  );
  if (ok) {
    res.locals.idempotencyPersisted = true;
  }
};
