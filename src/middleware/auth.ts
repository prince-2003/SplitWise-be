import { Request, Response, NextFunction } from 'express';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { IdempotencyRecord } from '@/models/idempotency';
import { safeStringEqual, sha256Hex, verifyEcdsaSignature } from '@/utils/crypto';

/**
 * Verifies the x-group-secret header matches the group's stored secret.
 */
export const verifyGroupSecret = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const groupId = req.params.groupId;
    if (!groupId) {
      res.status(400).json({ message: 'Group ID is required.' });
      return;
    }

    const secret = req.headers['x-group-secret'] as string | undefined;
    if (!secret) {
      res.status(401).json({
        message: 'Missing x-group-secret header. Use your group invite link to get the secret.',
      });
      return;
    }

    const group = await Group.findById(groupId).select('+groupSecret').lean();
    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    if (!safeStringEqual(group.groupSecret, secret)) {
      res.status(403).json({
        message: 'Invalid group secret. Make sure you are using the correct invite link.',
      });
      return;
    }

    next();
  } catch {
    res.status(500).json({ message: 'Error verifying group access.' });
  }
};

/**
 * Verifies a stateless ECDSA P-256 device signature + unique nonce (Idempotency-Key).
 *
 * Headers required:
 *   x-person-id: Member's ObjectId
 *   x-nonce: Unique UUID per mutation (acts as replay guard + idempotency key)
 *   x-signature: Base64 ECDSA P-256 SHA-256 signature of `${METHOD}:${baseUrl}${path}:${nonce}:${sha256(rawBody)}`
 */
export const verifyDeviceSignature = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const groupId = req.params.groupId;
    const personId = req.headers['x-person-id'] as string | undefined;
    const nonce = req.headers['x-nonce'] as string | undefined;
    const signature = req.headers['x-signature'] as string | undefined;

    if (!personId || !nonce || !signature) {
      res.status(401).json({
        message: 'Missing device auth headers (x-person-id, x-nonce, x-signature).',
      });
      return;
    }

    if (!/^[a-fA-F0-9]{24}$/.test(personId)) {
      res.status(401).json({ message: 'Invalid x-person-id format.' });
      return;
    }

    // 1. Load member's registered ECDSA public keys (supports { kid, jwk, trustedForAccount } and legacy raw JWK)
    const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
    const rawEntries: any[] = [
      ...(Array.isArray(balance?.publicKeys) ? balance.publicKeys : []),
      ...(balance?.publicKeyJwk ? [{ jwk: balance.publicKeyJwk, trustedForAccount: true }] : []),
    ];

    if (!balance || rawEntries.length === 0) {
      res.status(403).json({
        message: 'Device public key not registered for this member. Claim your invite first.',
      });
      return;
    }

    // 2. Reconstruct canonical payload and verify ECDSA signature BEFORE checking idempotency cache
    const method = req.method.toUpperCase();
    const apiPath = `${req.baseUrl}${req.path}`.replace(/\/+$/, '') || '/';
    const rawBody: Buffer = (req as any).rawBody ?? Buffer.from('');
    const bodyHash = sha256Hex(rawBody);
    const canonical = `${method}:${apiPath}:${nonce}:${bodyHash}`;

    const matchedEntry = rawEntries.find((entry: any) => {
      const k = entry && entry.jwk ? entry.jwk : entry;
      return verifyEcdsaSignature(k, canonical, signature);
    });
    if (!matchedEntry) {
      res.status(403).json({ message: 'Invalid ECDSA device signature.' });
      return;
    }
    const matchedKey = matchedEntry && matchedEntry.jwk ? matchedEntry.jwk : matchedEntry;

    // 3. Check or acquire idempotency record atomically to prevent concurrent duplicate execution
    const handleExistingIdempotency = (existing: any): boolean => {
      if (existing.statusCode === 0) {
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
        res.status(409).json({
          message: 'Idempotency key (x-nonce) reused with a different request method, path, or payload.',
        });
        return true;
      }
      if (existing.statusCode === 204) {
        res.status(204).send();
        return true;
      }
      res.status(existing.statusCode).json(existing.responseBody);
      return true;
    };

    const existing = await IdempotencyRecord.findOne({
      key: nonce,
      group: groupId,
      person: personId,
    }).lean();

    if (existing) {
      handleExistingIdempotency(existing);
      return;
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
          handleExistingIdempotency(concurrent);
          return;
        }
        // First request released its failed lock between create and findOne; retry acquiring once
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
            res.status(409).json({
              message: 'A request with this x-nonce is already in progress. Please retry shortly.',
            });
            return;
          }
          throw retryErr;
        }
      } else {
        throw err;
      }
    }

    // Release the in-flight lock if the handler exits without calling saveIdempotencyResult (e.g., 4xx/5xx)
    const releasePendingLock = () => {
      IdempotencyRecord.deleteOne({
        key: nonce,
        group: groupId,
        person: personId,
        statusCode: 0,
      }).catch(() => {});
    };
    res.once('finish', releasePendingLock);
    res.once('close', () => {
      if (!res.writableEnded) releasePendingLock();
    });

    res.locals.verifiedPersonId = personId;
    res.locals.verifiedKeyTrusted = matchedEntry?.trustedForAccount !== false;
    res.locals.verifiedKeyKid =
      matchedKey?.x && matchedKey?.y
        ? sha256Hex(`${matchedKey.x}:${matchedKey.y}`).slice(0, 16)
        : undefined;
    res.locals.idempotencyKey = nonce;
    res.locals.idempotencyMeta = { method, path: apiPath, bodyHash };
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying device signature.' });
  }
};

/**
 * Ensures the verified ECDSA device key is trusted for account-wide operations
 * (prevents group-only or owner-recovered keys from unlocking/managing other groups).
 */
export const requireTrustedDevice = (
  _req: Request,
  res: Response,
  next: NextFunction
): void => {
  if (!res.locals.verifiedKeyTrusted) {
    res.status(403).json({
      message: 'Verify this device from an existing trusted device before managing account-wide access.',
    });
    return;
  }
  next();
};

/**
 * Persists the response of a verified mutation under its nonce (Idempotency-Key)
 * so retries after network drops return the cached result instead of duplicating or failing.
 */
export const saveIdempotencyResult = async (
  groupId: string,
  personId: string,
  nonce: string | undefined,
  statusCode: number,
  responseBody: any,
  meta?: { method?: string; path?: string; bodyHash?: string }
): Promise<void> => {
  if (!nonce) return;
  try {
    await IdempotencyRecord.findOneAndUpdate(
      { key: nonce, group: groupId, person: personId },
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
  } catch {
    // Ignore duplicate key race if concurrent retry arrived simultaneously
  }
};
