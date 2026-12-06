import { Request, Response, NextFunction } from 'express';
import { IdempotencyRecord } from '@/models/idempotency';
import { sha256Hex } from '@/utils/crypto';
import { logger, serializeError } from '@/utils/logger';
import { buildSignedApiPath } from './deviceSignature';

const authLogger = logger.child({ component: 'auth' });
export const STALE_IDEMPOTENCY_LOCK_MS = 30_000;

function readHeaderValue(val: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(val) ? val[0] : val;
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed || undefined;
}

function isStalePendingLock(rec: any): boolean {
  if (!rec || rec.statusCode !== 0 || !rec.createdAt) return false;
  const createdMs = new Date(rec.createdAt).getTime();
  return Number.isFinite(createdMs) && Date.now() - createdMs > STALE_IDEMPOTENCY_LOCK_MS;
}

/**
 * Enforces atomic request idempotency after AuthN+AuthZ.
 * Supports both group-scoped routes (`groupId = req.params.groupId`) and account-scoped routes (`groupId = null`).
 */
export const enforceIdempotency = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    const groupId: string | null = req.params.groupId || null;
    const meta = res.locals.signatureMeta;
    const nonce: string | undefined =
      meta?.nonce ??
      res.locals.idempotencyKey ??
      readHeaderValue(req.headers['x-nonce']) ??
      readHeaderValue(req.headers['idempotency-key']);

    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    if (!nonce) {
      res.status(400).json({ message: 'x-nonce or Idempotency-Key is required for idempotency.' });
      return;
    }

    const method: string =
      meta?.method ?? res.locals.idempotencyMeta?.method ?? req.method.toUpperCase();
    const apiPath: string =
      meta?.path ??
      res.locals.idempotencyMeta?.path ??
      buildSignedApiPath(req);
    const bodyHash: string =
      meta?.bodyHash ??
      res.locals.idempotencyMeta?.bodyHash ??
      sha256Hex((req as any).rawBody ?? Buffer.from(''));

    const handleExistingIdempotency = (existing: any): boolean => {
      if (existing.statusCode === 0) {
        authLogger.warn('auth.idempotency.lock_contention', {
          groupId,
          personId,
          nonce,
          method,
          path: apiPath,
        });
        res.status(409).json({
          message: 'A request with this x-nonce is already in progress. Please retry shortly.',
        });
        return true;
      }
      if (
        (existing.method && existing.method !== method) ||
        (existing.path && existing.path !== apiPath) ||
        (existing.bodyHash && existing.bodyHash !== bodyHash)
      ) {
        authLogger.warn('auth.idempotency.payload_mismatch', {
          groupId,
          personId,
          nonce,
          method,
          path: apiPath,
        });
        res.status(409).json({
          message:
            'Idempotency key (x-nonce) reused with a different request method, path, or payload.',
        });
        return true;
      }
      authLogger.info('auth.idempotency.replayed', {
        groupId,
        personId,
        nonce,
        statusCode: existing.statusCode,
      });
      if (existing.statusCode === 204) {
        res.status(204).send();
        return true;
      }
      res.status(existing.statusCode).json(existing.responseBody);
      return true;
    };

    const cleanupStaleLock = async (): Promise<void> => {
      authLogger.warn('auth.idempotency.stale_lock_cleaned', {
        groupId,
        personId,
        nonce,
      });
      await IdempotencyRecord.deleteOne({
        key: nonce,
        group: groupId,
        person: personId,
        statusCode: 0,
        createdAt: { $lt: new Date(Date.now() - STALE_IDEMPOTENCY_LOCK_MS) },
      });
    };

    const existing = await IdempotencyRecord.findOne({
      key: nonce,
      group: groupId,
      person: personId,
    }).lean();

    if (existing) {
      if (isStalePendingLock(existing)) {
        await cleanupStaleLock();
      } else {
        handleExistingIdempotency(existing);
        return;
      }
    }

    const lockDoc = {
      key: nonce,
      group: groupId,
      person: personId,
      method,
      path: apiPath,
      bodyHash,
      statusCode: 0,
      responseBody: null,
    };

    try {
      await IdempotencyRecord.create(lockDoc);
    } catch (err: any) {
      if (err?.code === 11000) {
        const concurrent = await IdempotencyRecord.findOne({
          key: nonce,
          group: groupId,
          person: personId,
        }).lean();
        if (concurrent) {
          if (isStalePendingLock(concurrent)) {
            await cleanupStaleLock();
          } else {
            handleExistingIdempotency(concurrent);
            return;
          }
        }
        try {
          await IdempotencyRecord.create(lockDoc);
        } catch (retryErr: any) {
          if (retryErr?.code === 11000) {
            const retriedConcurrent = await IdempotencyRecord.findOne({
              key: nonce,
              group: groupId,
              person: personId,
            }).lean();
            if (retriedConcurrent) {
              handleExistingIdempotency(retriedConcurrent);
              return;
            }
            authLogger.warn('auth.idempotency.lock_contention', {
              groupId,
              personId,
              nonce,
              method,
              path: apiPath,
            });
            res.status(409).json({
              message:
                'A request with this x-nonce is already in progress. Please retry shortly.',
            });
            return;
          }
          throw retryErr;
        }
      } else {
        throw err;
      }
    }

    let lockReleased = false;
    let responseIntercepted = false;
    let pendingSave: Promise<boolean> | null = null;

    const releasePendingLock = async (): Promise<void> => {
      if (res.locals.idempotencyPersisted || lockReleased) return;
      lockReleased = true;
      try {
        await IdempotencyRecord.deleteOne({
          key: nonce,
          group: groupId,
          person: personId,
          statusCode: 0,
        });
      } catch (err: unknown) {
        authLogger.warn('auth.idempotency.release_lock_failed', {
          groupId,
          personId,
          nonce,
          error: serializeError(err),
        });
      }
    };

    const enqueueSave = (statusCode: number, responseBody: any): void => {
      const run = async (): Promise<boolean> => {
        const ok = await saveIdempotencyResult(
          groupId,
          personId,
          nonce,
          statusCode,
          responseBody,
          { method, path: apiPath, bodyHash }
        );
        if (ok) {
          res.locals.idempotencyPersisted = true;
        } else {
          await releasePendingLock();
        }
        return ok;
      };
      pendingSave = pendingSave ? pendingSave.then(run, run) : run();
    };

    res.locals.idempotencyKey = nonce;
    res.locals.idempotencyMeta = { method, path: apiPath, bodyHash };
    res.locals.idempotencyManaged = true;
    res.locals.idempotencyPersisted = false;
    res.locals.releaseIdempotencyLock = releasePendingLock;

    const originalJson = res.json.bind(res);
    const originalSend = res.send.bind(res);

    res.json = ((body?: any) => {
      if (!responseIntercepted) {
        responseIntercepted = true;
        if (!res.locals.idempotencyPersisted && res.statusCode < 400) {
          enqueueSave(res.statusCode, body ?? null);
        }
      }
      return originalJson(body);
    }) as typeof res.json;

    res.send = ((body?: any) => {
      if (!responseIntercepted) {
        responseIntercepted = true;
        if (!res.locals.idempotencyPersisted && res.statusCode < 400) {
          const responseBody = res.statusCode === 204 ? null : (body ?? null);
          enqueueSave(res.statusCode, responseBody);
        }
      }
      return originalSend(body);
    }) as typeof res.send;

    res.once('finish', () => {
      if (res.locals.idempotencyPersisted) {
        return;
      }
      if (pendingSave) {
        void pendingSave.catch((err) => {
          authLogger.error('auth.idempotency.finish_save_failed', {
            groupId,
            personId,
            nonce,
            error: serializeError(err),
          });
        });
        return;
      }
      if (res.statusCode >= 400 || !res.locals.idempotencyPersisted) {
        void releasePendingLock();
      }
    });

    next();
  } catch (err) {
    authLogger.error('auth.idempotency.error', {
      groupId: req.params.groupId || null,
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying device signature.' });
  }
};

/**
 * Persists the response of a verified mutation under its nonce (Idempotency-Key)
 * so retries after network drops return the cached result instead of duplicating or failing.
 */
export const saveIdempotencyResult = async (
  groupId: string | null,
  personId: string,
  nonce: string | undefined,
  statusCode: number,
  responseBody: any,
  meta?: { method?: string; path?: string; bodyHash?: string }
): Promise<boolean> => {
  if (!nonce) return true;
  try {
    await IdempotencyRecord.updateOne(
      { key: nonce, group: groupId ?? null, person: personId },
      {
        $set: {
          method: meta?.method,
          path: meta?.path,
          bodyHash: meta?.bodyHash,
          statusCode,
          responseBody,
        },
      },
      { upsert: true }
    );
    return true;
  } catch (err) {
    authLogger.error('auth.idempotency.save_failed', {
      groupId: groupId ?? null,
      personId,
      nonce,
      statusCode,
      error: serializeError(err),
    });
    return false;
  }
};
