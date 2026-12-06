import { Response } from 'express';
import { saveIdempotencyResult } from '@/middleware/auth';

/**
 * Persists an idempotency record when the response was not already handled
 * by middleware interception (`res.locals.idempotencyManaged`).
 */
export const persistIdempotency = async (
  groupId: string | null,
  personId: string,
  res: Response,
  statusCode: number,
  body: unknown
): Promise<void> => {
  if (!res.locals.idempotencyManaged) {
    await saveIdempotencyResult(
      groupId,
      personId,
      res.locals.idempotencyKey,
      statusCode,
      body,
      res.locals.idempotencyMeta
    );
  }
};
