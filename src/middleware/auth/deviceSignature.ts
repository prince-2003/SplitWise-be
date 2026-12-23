import { Request, Response, NextFunction } from 'express';
import { Balance } from '@/models/balance';
import { Group } from '@/models/group';
import { Person } from '@/models/user';
import { getCoordinationAdapter } from '@/utils/coordination';
import { sha256Hex } from '@/utils/crypto';
import {
  DeviceKeyVerifier,
  extractKidInfo,
  findRevocationReason,
  isValidKeyId,
  isKeyOnAnyBalance,
  loadTrustedBalanceKeyEntries,
  touchDeviceLastUsed,
} from '@/utils/deviceKeys';
import { logger, serializeError, updateTraceContext } from '@/utils/logger';
import {
  recordSignatureFailure,
  signatureBlockRemainingMs,
} from '@/utils/signatureFailureLimiter';
import {
  HEADER_KEY_ID,
  HEADER_NONCE,
  HEADER_PERSON_ID,
  HEADER_SIGNATURE,
  HEADER_TIMESTAMP,
  TIMESTAMP_WINDOW_MS as CONTRACT_TIMESTAMP_WINDOW_MS,
  buildCanonicalRequest,
  normalizeSignedPath,
} from '@contract/index';
import type { KeyEntry } from '@/utils/deviceKeys';

export const TIMESTAMP_WINDOW_MS = CONTRACT_TIMESTAMP_WINDOW_MS;

const authLogger = logger.child({ component: 'auth' });

export interface ParsedDeviceHeaders {
  personId: string;
  nonce: string;
  timestamp: string;
  signature: string;
  /** Canonical kid from `x-key-id` (lookup hint only; absent for legacy clients). */
  keyId?: string;
  method: string;
  apiPath: string;
  bodyHash: string;
  canonical: string;
}

export function buildSignedApiPath(req: Request): string {
  if (typeof req.originalUrl === 'string' && req.originalUrl) {
    return normalizeSignedPath(req.originalUrl);
  }
  const normalizedPath = `${req.baseUrl}${req.path}`.replace(/\/+$/, '') || '/';
  const entries = Object.entries(req.query || {}).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return normalizedPath;
  const qs = new URLSearchParams(entries.map(([k, v]) => [k, String(v)])).toString();
  return qs ? `${normalizedPath}?${qs}` : normalizedPath;
}

export function parseDeviceHeaders(req: Request, res: Response): ParsedDeviceHeaders | null {
  const personId = req.headers[HEADER_PERSON_ID] as string | undefined;
  const nonce = req.headers[HEADER_NONCE] as string | undefined;
  const timestamp = req.headers[HEADER_TIMESTAMP] as string | undefined;
  const signature = req.headers[HEADER_SIGNATURE] as string | undefined;

  if (!personId || !nonce || !timestamp || !signature) {
    authLogger.warn('auth.device_headers.missing', {
      hasPersonId: Boolean(personId),
      hasNonce: Boolean(nonce),
      hasTimestamp: Boolean(timestamp),
      hasSignature: Boolean(signature),
    });
    res.status(401).json({
      message: 'Missing device auth headers (x-person-id, x-nonce, x-timestamp, x-signature).',
    });
    return null;
  }

  if (!/^[a-fA-F0-9]{24}$/.test(personId)) {
    authLogger.warn('auth.device_headers.invalid_person_id');
    res.status(401).json({ message: 'Invalid x-person-id format.' });
    return null;
  }

  if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonce)) {
    authLogger.warn('auth.device_headers.invalid_nonce');
    res.status(400).json({ message: 'Invalid x-nonce format.' });
    return null;
  }

  updateTraceContext({ personId });

  const remainingBlockMs = signatureBlockRemainingMs(personId, req.ip);
  if (remainingBlockMs > 0) {
    authLogger.warn('auth.device_signature.rate_limited', { personId });
    res.setHeader('Retry-After', String(Math.ceil(remainingBlockMs / 1000)));
    res.status(429).json({ message: 'Too many failed signature attempts. Try again shortly.' });
    return null;
  }

  // x-key-id is a lookup hint only (never part of the signed canonical string).
  // TODO: make x-key-id mandatory once old cached PWA clients have expired.
  const rawKeyId = req.headers[HEADER_KEY_ID];
  let keyId: string | undefined;
  if (rawKeyId !== undefined) {
    if (!isValidKeyId(rawKeyId)) {
      authLogger.warn('auth.device_headers.invalid_key_id', { personId });
      res.status(401).json({ message: 'Invalid x-key-id format.' });
      return null;
    }
    keyId = rawKeyId;
  }

  if (!/^\d{10,16}$/.test(timestamp)) {
    authLogger.warn('auth.device_headers.invalid_timestamp', { personId });
    res.status(401).json({ message: 'Invalid x-timestamp format.' });
    return null;
  }
  const tsMs = Number(timestamp);
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > TIMESTAMP_WINDOW_MS) {
    authLogger.warn('auth.device_headers.timestamp_expired', { personId });
    res.status(401).json({ message: 'Request timestamp expired or outside replay window.' });
    return null;
  }

  const method = req.method.toUpperCase();
  const apiPath = buildSignedApiPath(req);
  const rawBody: Buffer = (req as Request & { rawBody?: Buffer }).rawBody ?? Buffer.from('');
  const bodyHash = sha256Hex(rawBody);
  const canonical = buildCanonicalRequest({ method, apiPath, timestamp, nonce, bodyHash });

  return { personId, nonce, timestamp, signature, keyId, method, apiPath, bodyHash, canonical };
}

export async function consumeReadNonceIfNeeded(
  parsed: ParsedDeviceHeaders,
  res: Response
): Promise<boolean> {
  if (parsed.method !== 'GET' && parsed.method !== 'HEAD') {
    return true;
  }
  const accepted = await getCoordinationAdapter().consumeNonce(
    `http-read:${parsed.personId}:${parsed.nonce}`,
    TIMESTAMP_WINDOW_MS
  );
  if (!accepted) {
    authLogger.warn('auth.device_signature.nonce_replay', {
      personId: parsed.personId,
      method: parsed.method,
      path: parsed.apiPath,
      nonce: parsed.nonce,
    });
    res.status(401).json({ message: 'Duplicate request nonce within replay window.' });
    return false;
  }
  return true;
}

export function applyVerifiedDeviceLocals(
  res: Response,
  parsed: ParsedDeviceHeaders,
  matchedEntry: KeyEntry,
  scope: 'group' | 'account',
  trustedForAccount: boolean,
  groupId?: string
): void {
  const { canonicalKid, legacyKid } = extractKidInfo(matchedEntry);

  updateTraceContext({
    personId: parsed.personId,
    ...(canonicalKid ? { kid: canonicalKid } : {}),
    ...(groupId ? { groupId } : {}),
  });

  if (trustedForAccount && canonicalKid) {
    void touchDeviceLastUsed(parsed.personId, canonicalKid, legacyKid);
  }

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
 * Pure AuthN middleware: verifies stateless ECDSA P-256 device signature + canonical request payload
 * against `Balance.publicKeys[]` for `req.params.groupId`.
 */
const groupDeviceAuth = (preloadGroup: boolean) => async (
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

    updateTraceContext({ groupId });

    const parsed = parseDeviceHeaders(req, res);
    if (!parsed) return;

    // A failed group read resolves to undefined: requireGroupMember then reads it again and reports it.
    const [balance, group] = await Promise.all([
      Balance.findOne({ group: groupId, person: parsed.personId }).lean(),
      preloadGroup
        ? Group.findById(groupId).lean().then((g) => g, () => undefined)
        : undefined,
    ]);
    const rawEntries: KeyEntry[] = Array.isArray(balance?.publicKeys) ? balance.publicKeys : [];

    if (!balance || rawEntries.length === 0) {
      authLogger.warn('auth.group_device.no_keys_registered', {
        groupId,
        personId: parsed.personId,
      });
      res.status(403).json({
        message: 'Device public key not registered for this member. Claim your invite first.',
        code: 'DEVICE_REVOKED',
        reason: await findRevocationReason(parsed.personId, parsed.keyId),
      });
      return;
    }

    const verifier = new DeviceKeyVerifier(parsed.canonical, parsed.signature, parsed.keyId);
    const matchedEntry = verifier.find(rawEntries);
    if (!matchedEntry) {
      recordSignatureFailure(parsed.personId, req.ip);
      authLogger.warn('auth.group_device.invalid_signature', {
        groupId,
        personId: parsed.personId,
        method: parsed.method,
        path: parsed.apiPath,
      });
      res.status(403).json({
        message: 'Invalid ECDSA device signature.',
        code: 'INVALID_SIGNATURE',
        reason: await findRevocationReason(parsed.personId, parsed.keyId),
      });
      return;
    }

    if (!(await consumeReadNonceIfNeeded(parsed, res))) return;

    const trustedForAccount = matchedEntry?.trustedForAccount !== false;
    applyVerifiedDeviceLocals(res, parsed, matchedEntry, 'group', trustedForAccount, groupId);
    // Only after signature and nonce pass; requireGroupMember still checks membership.
    if (group) res.locals.group = group;
    next();
  } catch (err) {
    authLogger.error('auth.group_device.error', {
      groupId: req.params.groupId,
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying device signature.' });
  }
};

export const authenticateGroupDevice = groupDeviceAuth(false);

/** Same checks, but loads the group alongside the key. Use only before `requireGroupMember`. */
export const authenticateGroupDeviceWithGroup = groupDeviceAuth(true);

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
    const personEntries: KeyEntry[] = Array.isArray(person?.publicKeys) ? person.publicKeys : [];

    const verifier = new DeviceKeyVerifier(parsed.canonical, parsed.signature, parsed.keyId);
    // Person keys first (they are always account-trusted), then Balance keys.
    let matchedEntry = verifier.find(personEntries);
    let hasCandidateKeys = personEntries.length > 0;

    // With a kid, a key already verified (and failed) above can't succeed from a Balance either,
    // so skip the Balance lookup entirely.
    if (!matchedEntry && !(parsed.keyId && verifier.hasTriedKeys)) {
      const balanceTrustedEntries = await loadTrustedBalanceKeyEntries(
        parsed.personId,
        parsed.keyId
      );
      if (balanceTrustedEntries.length > 0) {
        hasCandidateKeys = true;
        matchedEntry = verifier.find(balanceTrustedEntries);
      }
    }

    if (!hasCandidateKeys) {
      // Counts toward the failure limiter: with a kid this is an unknown-key probe that cost a lookup.
      recordSignatureFailure(parsed.personId, req.ip);
      authLogger.warn('auth.account_device.no_keys_registered', {
        personId: parsed.personId,
      });
      res.status(403).json({
        message: 'No trusted device public key registered for this account.',
        code: 'DEVICE_REVOKED',
        reason: await findRevocationReason(parsed.personId, parsed.keyId),
      });
      return;
    }

    // No key with this kid anywhere on the account: the device was removed and can never succeed,
    // so tell it to sign out. A wrong signature from a known key stays INVALID_SIGNATURE.
    if (
      !matchedEntry &&
      parsed.keyId &&
      !verifier.hasTriedKeys &&
      !(await isKeyOnAnyBalance(parsed.personId, parsed.keyId))
    ) {
      recordSignatureFailure(parsed.personId, req.ip);
      authLogger.warn('auth.account_device.key_not_registered', {
        personId: parsed.personId,
      });
      res.status(403).json({
        message: 'This device is no longer registered for this account.',
        code: 'DEVICE_REVOKED',
        reason: await findRevocationReason(parsed.personId, parsed.keyId),
      });
      return;
    }

    if (!matchedEntry) {
      recordSignatureFailure(parsed.personId, req.ip);
      authLogger.warn('auth.account_device.invalid_signature', {
        personId: parsed.personId,
        method: parsed.method,
        path: parsed.apiPath,
      });
      res.status(403).json({ message: 'Invalid ECDSA device signature.', code: 'INVALID_SIGNATURE' });
      return;
    }

    if (!(await consumeReadNonceIfNeeded(parsed, res))) return;

    applyVerifiedDeviceLocals(res, parsed, matchedEntry, 'account', true);
    next();
  } catch (err) {
    authLogger.error('auth.account_device.error', {
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying account device signature.' });
  }
};
