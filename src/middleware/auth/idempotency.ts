import type { ClientSession } from 'mongoose';
import { Request, Response, NextFunction } from 'express';
import { IdempotencyRecord } from '@/models/idempotency';
import { sha256Hex } from '@/utils/crypto';
import { logger, serializeError } from '@/utils/logger';
import { REPLAY_UNAVAILABLE_MESSAGE, REPLAY_UNAVAILABLE_REASON } from '@contract/index';
import { buildSignedApiPath } from './deviceSignature';

const authLogger = logger.child({ component: 'auth' });
export const STALE_IDEMPOTENCY_LOCK_MS = 30_000;

function readHeaderValue(val: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(val) ? val[0] : val;
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed || undefined;
}

/**
 * Response keys whose values are live secrets (plaintext recovery codes, one-time link/claim
 * tokens, group invite secrets, poll tokens). Bodies containing any of them are NEVER persisted
 * in the 7-day idempotency cache; only a redacted marker + status/fingerprint is stored.
 */
const SENSITIVE_RESPONSE_KEYS = new Set(
  [
    'codes',
    'recoveryCodes',
    'recoveryCode',
    'accountLinkToken',
    'linkToken',
    'deviceLinkToken',
    'claimToken',
    'claimTokens',
    'groupSecret',
    'inviteSecret',
    'pollToken',
  ].map((k) => k.toLowerCase())
);
/** Defence in depth: any key ending in "secret"/"token(s)" is treated as sensitive too. */
const SENSITIVE_KEY_SUFFIX = /(secret|token|tokens)$/i;
const MAX_SCAN_DEPTH = 32;

/** Stored in place of a sensitive response body. */
export const REDACTED_RESPONSE_MARKER = Object.freeze({ __idempotencyRedacted: true });

export const REPLAY_UNAVAILABLE_BODY = Object.freeze({
  message: REPLAY_UNAVAILABLE_MESSAGE,
  reason: REPLAY_UNAVAILABLE_REASON,
});

function normalizeBodyForScan(body: unknown): unknown {
  if (body == null) return body;
  if (Buffer.isBuffer(body)) body = body.toString('utf8');
  if (typeof body === 'string') {
    const trimmed = body.trim();
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return body;
    try {
      return JSON.parse(trimmed);
    } catch {
      return body;
    }
  }
  if (typeof body === 'object') {
    // Mirror what is actually serialized/stored (mongoose docs, ObjectIds, Dates, toJSON()).
    return JSON.parse(JSON.stringify(body));
  }
  return body;
}

function scanForSensitiveKeys(value: unknown, depth: number): boolean {
  if (value == null || typeof value !== 'object') return false;
  if (depth > MAX_SCAN_DEPTH) return true; // fail closed on pathological nesting
  if (Array.isArray(value)) {
    return value.some((v) => scanForSensitiveKeys(v, depth + 1));
  }
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_RESPONSE_KEYS.has(key.toLowerCase()) && v != null && v !== '') return true;
    // Suffix rule only for string values (avoids flagging e.g. `hasPushToken: true`).
    if (SENSITIVE_KEY_SUFFIX.test(key) && typeof v === 'string' && v !== '') return true;
    if (scanForSensitiveKeys(v, depth + 1)) return true;
  }
  return false;
}

/**
 * True when a response body carries live secrets and must not be cached for replay.
 * Fails closed (treated as sensitive) if the body cannot be inspected.
 */
export function containsSensitiveResponseData(body: unknown): boolean {
  try {
    return scanForSensitiveKeys(normalizeBodyForScan(body), 0);
  } catch {
    return true;
  }
}

/** A completed record whose body must not be replayed (redacted, or a pre-fix record holding secrets). */
/** The stored fields these checks read. */
type StoredRecord = {
  statusCode: number;
  responseRedacted?: boolean;
  responseBody?: unknown;
  createdAt?: Date | string;
  method?: string;
  path?: string;
  bodyHash?: string;
};

function isUnreplayableRecord(rec: StoredRecord | null | undefined): boolean {
  if (!rec) return false;
  if (rec.responseRedacted === true) return true;
  const body = rec.responseBody;
  if (body && typeof body === 'object' && (body as { __idempotencyRedacted?: unknown }).__idempotencyRedacted === true) return true;
  return containsSensitiveResponseData(body);
}

function isStalePendingLock(rec: StoredRecord | null | undefined): boolean {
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
      sha256Hex((req as Request & { rawBody?: Buffer }).rawBody ?? Buffer.from(''));

    const handleExistingIdempotency = (existing: StoredRecord): boolean => {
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
      if (isUnreplayableRecord(existing)) {
        // The original response carried secrets that are intentionally not persisted;
        // never replay a redacted/secret-bearing body. The client retries with a new nonce.
        authLogger.info('auth.idempotency.replay_unavailable', {
          groupId,
          personId,
          nonce,
          statusCode: existing.statusCode,
        });
        res.status(409).json({ ...REPLAY_UNAVAILABLE_BODY });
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
    } catch (err) {
      if ((err as { code?: number } | null)?.code === 11000) {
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
        } catch (retryErr) {
          if ((retryErr as { code?: number } | null)?.code === 11000) {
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

    const enqueueSave = (statusCode: number, responseBody: unknown): void => {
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

    res.json = ((body?: unknown) => {
      if (!responseIntercepted) {
        responseIntercepted = true;
        if (!res.locals.idempotencyPersisted && res.statusCode < 400) {
          enqueueSave(res.statusCode, body ?? null);
        }
      }
      return originalJson(body);
    }) as typeof res.json;

    res.send = ((body?: unknown) => {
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
  responseBody: unknown,
  meta?: { method?: string; path?: string; bodyHash?: string },
  session?: ClientSession
): Promise<boolean> => {
  if (!nonce) return true;
  // Never persist live secrets (recovery codes, link/claim tokens, group secrets) in the
  // replay cache: keep status + request fingerprint, store a redacted marker instead.
  const redacted = containsSensitiveResponseData(responseBody);
  try {
    await IdempotencyRecord.updateOne(
      { key: nonce, group: groupId ?? null, person: personId },
      {
        $set: {
          method: meta?.method,
          path: meta?.path,
          bodyHash: meta?.bodyHash,
          statusCode,
          responseBody: redacted ? { ...REDACTED_RESPONSE_MARKER } : responseBody,
          responseRedacted: redacted,
        },
      },
      { upsert: true, session }
    );
    return true;
  } catch (err) {
    if (session) throw err; // inside a transaction: fail the ledger write too, never commit it unrecorded
    authLogger.error('auth.idempotency.save_failed', {
      groupId: groupId ?? null,
      personId,
      nonce,
      statusCode,
      redacted,
      error: serializeError(err),
    });
    return false;
  }
};
