import { Request, Response, NextFunction } from 'express';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { Person } from '@/models/user';
import { IdempotencyRecord } from '@/models/idempotency';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { getCoordinationAdapter } from '@/utils/coordination';
import { safeStringEqual, sha256Hex } from '@/utils/crypto';
import { extractKidInfo, findMatchingKeyEntry } from '@/utils/deviceKeys';

export const TIMESTAMP_WINDOW_MS = 5 * 60 * 1000;

interface ParsedDeviceHeaders {
  personId: string;
  nonce: string;
  timestamp: string;
  signature: string;
  method: string;
  apiPath: string;
  bodyHash: string;
  canonical: string;
}

function buildSignedApiPath(req: Request): string {
  if (typeof req.originalUrl === 'string' && req.originalUrl) {
    const qIdx = req.originalUrl.indexOf('?');
    const rawPath = qIdx >= 0 ? req.originalUrl.slice(0, qIdx) : req.originalUrl;
    const rawQuery = qIdx >= 0 ? req.originalUrl.slice(qIdx) : '';
    const normalizedPath = rawPath.replace(/\/+$/, '') || '/';
    return `${normalizedPath}${rawQuery}`;
  }
  const normalizedPath = `${req.baseUrl}${req.path}`.replace(/\/+$/, '') || '/';
  const entries = Object.entries(req.query || {}).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return normalizedPath;
  const qs = new URLSearchParams(entries.map(([k, v]) => [k, String(v)])).toString();
  return qs ? `${normalizedPath}?${qs}` : normalizedPath;
}

function parseDeviceHeaders(req: Request, res: Response): ParsedDeviceHeaders | null {
  const personId = req.headers['x-person-id'] as string | undefined;
  const nonce = req.headers['x-nonce'] as string | undefined;
  const timestamp = req.headers['x-timestamp'] as string | undefined;
  const signature = req.headers['x-signature'] as string | undefined;

  if (!personId || !nonce || !timestamp || !signature) {
    res.status(401).json({
      message: 'Missing device auth headers (x-person-id, x-nonce, x-timestamp, x-signature).',
    });
    return null;
  }

  if (!/^[a-fA-F0-9]{24}$/.test(personId)) {
    res.status(401).json({ message: 'Invalid x-person-id format.' });
    return null;
  }

  if (!/^\d{10,16}$/.test(timestamp)) {
    res.status(401).json({ message: 'Invalid x-timestamp format.' });
    return null;
  }
  const tsMs = Number(timestamp);
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > TIMESTAMP_WINDOW_MS) {
    res.status(401).json({ message: 'Request timestamp expired or outside replay window.' });
    return null;
  }

  const method = req.method.toUpperCase();
  const apiPath = buildSignedApiPath(req);
  const rawBody: Buffer = (req as any).rawBody ?? Buffer.from('');
  const bodyHash = sha256Hex(rawBody);
  const canonical = `${method}:${apiPath}:${timestamp}:${nonce}:${bodyHash}`;

  return { personId, nonce, timestamp, signature, method, apiPath, bodyHash, canonical };
}

async function consumeReadNonceIfNeeded(parsed: ParsedDeviceHeaders, res: Response): Promise<boolean> {
  if (parsed.method !== 'GET' && parsed.method !== 'HEAD') {
    return true;
  }
  const accepted = await getCoordinationAdapter().consumeNonce(
    `http-read:${parsed.personId}:${parsed.nonce}`,
    TIMESTAMP_WINDOW_MS
  );
  if (!accepted) {
    res.status(401).json({ message: 'Duplicate request nonce within replay window.' });
    return false;
  }
  return true;
}

function applyVerifiedDeviceLocals(
  res: Response,
  parsed: ParsedDeviceHeaders,
  matchedEntry: any,
  scope: 'group' | 'account',
  trustedForAccount: boolean
) {
  const { canonicalKid, legacyKid } = extractKidInfo(matchedEntry);

  res.locals.auth = {
    personId: parsed.personId,
    kid: canonicalKid,
    legacyKid,
    trustedForAccount,
    scope,
  };
  res.locals.signatureMeta = {
    nonce: parsed.nonce,
    method: parsed.method,
    path: parsed.apiPath,
    bodyHash: parsed.bodyHash,
  };

  res.locals.verifiedPersonId = parsed.personId;
  res.locals.verifiedKeyTrusted = trustedForAccount;
  res.locals.verifiedKeyKid = canonicalKid;
  res.locals.idempotencyKey = parsed.nonce;
  res.locals.idempotencyMeta = {
    method: parsed.method,
    path: parsed.apiPath,
    bodyHash: parsed.bodyHash,
  };
}

/**
 * Verifies the x-group-secret header matches the group's stored secret.
 * Attaches sanitized `res.locals.group` (without `groupSecret`) and `res.locals.inviteSecretVerified = true`.
 */
export const verifyInviteSecret = async (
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

    if (!group.groupSecret || !safeStringEqual(group.groupSecret, secret)) {
      res.status(403).json({
        message: 'Invalid group secret. Make sure you are using the correct invite link.',
      });
      return;
    }

    const { groupSecret: _stripped, ...sanitizedGroup } = group as Record<string, any>;
    res.locals.group = sanitizedGroup;
    res.locals.inviteSecretVerified = true;
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying group access.' });
  }
};

/**
 * Pure AuthN middleware: verifies stateless ECDSA P-256 device signature + canonical request payload
 * against `Balance.publicKeys[]` for `req.params.groupId`.
 */
export const authenticateGroupDevice = async (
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

    const parsed = parseDeviceHeaders(req, res);
    if (!parsed) return;

    const balance = await Balance.findOne({ group: groupId, person: parsed.personId }).lean();
    const rawEntries: any[] = Array.isArray(balance?.publicKeys) ? balance.publicKeys : [];

    if (!balance || rawEntries.length === 0) {
      res.status(403).json({
        message: 'Device public key not registered for this member. Claim your invite first.',
      });
      return;
    }

    const matchedEntry = findMatchingKeyEntry(rawEntries, parsed.canonical, parsed.signature);
    if (!matchedEntry) {
      res.status(403).json({ message: 'Invalid ECDSA device signature.' });
      return;
    }

    if (!(await consumeReadNonceIfNeeded(parsed, res))) return;

    const trustedForAccount = matchedEntry?.trustedForAccount !== false;
    applyVerifiedDeviceLocals(res, parsed, matchedEntry, 'group', trustedForAccount);
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying device signature.' });
  }
};

/**
 * Account-level AuthN middleware: verifies stateless ECDSA P-256 device signature
 * against `Person.publicKeys[]` (and falls back to any `Balance` where `person` is in
 * `Group.members` and the key entry has `trustedForAccount !== false`).
 */
export const authenticateAccountDevice = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const parsed = parseDeviceHeaders(req, res);
    if (!parsed) return;

    const person = await Person.findById(parsed.personId).select('publicKeys').lean();
    const personEntries: any[] = Array.isArray(person?.publicKeys) ? person.publicKeys : [];

    let matchedEntry = findMatchingKeyEntry(personEntries, parsed.canonical, parsed.signature);
    let hasCandidateKeys = personEntries.length > 0;

    if (!matchedEntry) {
      const groups = await Group.find({ members: parsed.personId }).select('_id').lean();
      const groupIds = groups.map((g: any) => g._id);
      const balances =
        groupIds.length > 0
          ? await Balance.find({ person: parsed.personId, group: { $in: groupIds } })
              .select('publicKeys')
              .lean()
          : [];

      const balanceTrustedEntries: any[] = [];
      for (const b of balances) {
        if (!Array.isArray(b?.publicKeys)) continue;
        for (const entry of b.publicKeys) {
          if (entry && entry.trustedForAccount !== false) {
            balanceTrustedEntries.push(entry);
          }
        }
      }

      if (balanceTrustedEntries.length > 0) {
        hasCandidateKeys = true;
        matchedEntry = findMatchingKeyEntry(
          balanceTrustedEntries,
          parsed.canonical,
          parsed.signature
        );
      }
    }

    if (!hasCandidateKeys) {
      res.status(403).json({
        message: 'No trusted device public key registered for this account.',
      });
      return;
    }

    if (!matchedEntry) {
      res.status(403).json({ message: 'Invalid ECDSA device signature.' });
      return;
    }

    if (!(await consumeReadNonceIfNeeded(parsed, res))) return;

    applyVerifiedDeviceLocals(res, parsed, matchedEntry, 'account', true);
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying account device signature.' });
  }
};

/**
 * Ensures the authenticated person is a current member of the target group.
 * Uses `res.locals.group` if already loaded, otherwise fetches from DB.
 */
export const requireGroupMember = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    let group = res.locals.group;
    if (!group) {
      const groupId = req.params.groupId;
      if (!groupId) {
        res.status(400).json({ message: 'Group ID is required.' });
        return;
      }
      group = await Group.findById(groupId).lean();
    }

    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    const isMember =
      Array.isArray(group.members) &&
      group.members.some((m: any) => m.toString() === personId);
    if (!isMember) {
      res.status(403).json({ message: 'You are not a member of this group.' });
      return;
    }

    res.locals.group = group;
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying group membership.' });
  }
};

/**
 * Ensures the authenticated group member is the group owner (or legacy first member).
 * Must run after `requireGroupMember`.
 */
export const requireGroupOwner = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    const group =
      res.locals.group ??
      (req.params.groupId ? await Group.findById(req.params.groupId).lean() : null);
    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    const effectiveOwner = group.owner?.toString() || group.members?.[0]?.toString();
    if (!effectiveOwner || effectiveOwner !== personId) {
      res.status(403).json({ message: 'Only the group owner can perform this action.' });
      return;
    }

    next();
  } catch {
    res.status(500).json({ message: 'Error verifying group ownership.' });
  }
};

/**
 * Middleware factory ensuring that if `req.body?.[fieldName]` is provided, it matches the authenticated personId.
 */
export const requireSelfBodyField = (fieldName: string) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    const fieldValue = req.body?.[fieldName];
    if (fieldValue !== undefined && String(fieldValue) !== personId) {
      res.status(403).json({
        message: `You can only set ${fieldName} to your own person ID.`,
      });
      return;
    }

    next();
  };
};

/**
 * Used ONLY on `GET /groups/:groupId`: allows either a pre-claim invite preview (`x-group-secret`)
 * OR an authenticated group member (`authenticateGroupDevice` + `requireGroupMember`).
 */
export const allowMemberOrInviteSecret = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  const hasDeviceHeaders = Boolean(
    req.headers['x-person-id'] !== undefined ||
      req.headers['x-nonce'] !== undefined ||
      req.headers['x-signature'] !== undefined
  );

  if (!hasDeviceHeaders) {
    await verifyInviteSecret(req, res, next);
    return;
  }

  let authSucceeded = false;
  await authenticateGroupDevice(req, res, () => {
    authSucceeded = true;
  });
  if (!authSucceeded) return;

  await requireGroupMember(req, res, next);
};

/**
 * Validates `x-poll-token` / `req.query.pollToken` for active `approval` DeviceAuthRequests.
 */
export const verifyPollToken = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const doc = await DeviceAuthRequest.findById(req.params.requestId).lean();
    if (
      doc &&
      doc.kind === 'approval' &&
      new Date(doc.expiresAt) >= new Date() &&
      doc.pollTokenHash
    ) {
      const headerToken =
        typeof req.headers['x-poll-token'] === 'string'
          ? req.headers['x-poll-token']
          : undefined;
      const trimmed = headerToken?.trim();
      const providedHash = trimmed ? sha256Hex(trimmed) : '';
      const matchesCurrent =
        Boolean(trimmed) && safeStringEqual(providedHash, doc.pollTokenHash);
      const matchesPrevious =
        Boolean(trimmed) &&
        Boolean(doc.previousPollTokenHash) &&
        safeStringEqual(providedHash, doc.previousPollTokenHash as string);

      if (!matchesCurrent && !matchesPrevious) {
        res.status(403).json({ message: 'Unauthorized device approval poll.' });
        return;
      }
    }

    res.locals.deviceAuthRequest = doc;
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying poll token.' });
  }
};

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
      (req.headers['x-nonce'] as string | undefined);

    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    if (!nonce) {
      res.status(400).json({ message: 'x-nonce is required for idempotency.' });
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
          message:
            'Idempotency key (x-nonce) reused with a different request method, path, or payload.',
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

    let idempotencySaved = false;
    let responseIntercepted = false;

    const releasePendingLock = () => {
      if (idempotencySaved) return;
      IdempotencyRecord.deleteOne({
        key: nonce,
        group: groupId,
        person: personId,
        statusCode: 0,
      }).catch(() => {});
    };

    res.locals.idempotencyManaged = true;

    const originalJson = res.json.bind(res);
    const originalSend = res.send.bind(res);

    res.json = ((body?: any) => {
      if (!responseIntercepted) {
        responseIntercepted = true;
        if (res.statusCode < 400) {
          idempotencySaved = true;
          void saveIdempotencyResult(
            groupId,
            personId,
            nonce,
            res.statusCode,
            body ?? null,
            { method, path: apiPath, bodyHash }
          );
        }
      }
      return originalJson(body);
    }) as typeof res.json;

    res.send = ((body?: any) => {
      if (!responseIntercepted) {
        responseIntercepted = true;
        if (res.statusCode < 400) {
          idempotencySaved = true;
          const responseBody = res.statusCode === 204 ? null : (body ?? null);
          void saveIdempotencyResult(
            groupId,
            personId,
            nonce,
            res.statusCode,
            responseBody,
            { method, path: apiPath, bodyHash }
          );
        }
      }
      return originalSend(body);
    }) as typeof res.send;

    res.once('finish', releasePendingLock);
    res.once('close', () => {
      if (!res.writableEnded) releasePendingLock();
    });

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
  const trusted = res.locals.auth?.trustedForAccount ?? res.locals.verifiedKeyTrusted;
  if (!trusted) {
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
  groupId: string | null,
  personId: string,
  nonce: string | undefined,
  statusCode: number,
  responseBody: any,
  meta?: { method?: string; path?: string; bodyHash?: string }
): Promise<void> => {
  if (!nonce) return;
  try {
    await IdempotencyRecord.findOneAndUpdate(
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
  } catch {
    // Ignore duplicate key race if concurrent retry arrived simultaneously
  }
};
