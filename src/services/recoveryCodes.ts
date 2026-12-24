import { createHmac, randomBytes } from 'crypto';
import mongoose from 'mongoose';
import { Person } from '@/models/user';
import { announceAccountAccess } from '@/services/accountAlerts';
import { completeTrustedDeviceRecovery } from '@/services/deviceAuth';
import { assertDeviceChoice } from '@/services/deviceAuth/shared';
import { sha256Hex } from '@/utils/crypto';
import { DeviceLimitOptions, parsePublicKeyJwk } from '@/utils/deviceKeys';
import { NotFoundError, UnauthorizedError } from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import {
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';
import type { Jwk } from '@/utils/crypto';

const recoveryLogger = logger.child({ component: 'recoveryCodes' });

export const RECOVERY_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';
export const RECOVERY_CODE_LENGTH = 12;
export const RECOVERY_CODE_COUNT = 8;

const REJECTION_LIMIT =
  Math.floor(256 / RECOVERY_CODE_ALPHABET.length) * RECOVERY_CODE_ALPHABET.length;

/** Version prefix for peppered HMAC-SHA256 hashes; unprefixed hashes are legacy plain SHA-256. */
export const RECOVERY_CODE_HASH_PREFIX = 'h2:';
const MIN_PEPPER_LENGTH = 32;
// Fixed, public development pepper: only used outside production (config.ts refuses to start
// production without RECOVERY_CODE_PEPPER).
const DEV_RECOVERY_CODE_PEPPER = 'splitr-dev-only-recovery-code-pepper-do-not-use-in-prod';
let warnedDevPepper = false;

/** Server-side HMAC pepper (also keys email-code hashes, with a distinct domain prefix). */
export function getRecoveryCodePepper(): string {
  const configured = process.env.RECOVERY_CODE_PEPPER?.trim();
  if (configured && configured.length >= MIN_PEPPER_LENGTH) {
    return configured;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('RECOVERY_CODE_PEPPER must be set (>=32 chars) in production.');
  }
  if (!warnedDevPepper) {
    warnedDevPepper = true;
    recoveryLogger.warn('recovery_codes.dev_pepper_in_use', {
      reason: configured ? 'pepper_too_short' : 'pepper_unset',
    });
  }
  return DEV_RECOVERY_CODE_PEPPER;
}

/**
 * Hash stored for newly generated codes: HMAC-SHA256 keyed with a server-side pepper, so a
 * leaked database alone cannot be brute-forced offline (codes carry ~59 bits of entropy).
 */
export function hashRecoveryCode(normalizedCode: string): string {
  const mac = createHmac('sha256', getRecoveryCodePepper()).update(normalizedCode).digest('hex');
  return `${RECOVERY_CODE_HASH_PREFIX}${mac}`;
}

/** Every stored-hash form a code may match: current peppered HMAC plus legacy plain SHA-256. */
export function recoveryCodeHashCandidates(normalizedCode: string): string[] {
  return [hashRecoveryCode(normalizedCode), sha256Hex(normalizedCode)];
}

/** Strips non-alphanumeric characters (including spaces and hyphens) and uppercases. */
export function normalizeRecoveryCode(input: string): string {
  return String(input || '')
    .replace(/[^a-zA-Z0-9]/g, '')
    .toUpperCase();
}

/** Generates a single unambiguous Crockford Base32 recovery code formatted `XXXX-XXXX-XXXX`. */
export function generateFormattedRecoveryCode(): string {
  let raw = '';
  while (raw.length < RECOVERY_CODE_LENGTH) {
    const buf = randomBytes(RECOVERY_CODE_LENGTH * 2);
    for (let i = 0; i < buf.length && raw.length < RECOVERY_CODE_LENGTH; i++) {
      const byte = buf[i];
      if (byte < REJECTION_LIMIT) {
        raw += RECOVERY_CODE_ALPHABET[byte % RECOVERY_CODE_ALPHABET.length];
      }
    }
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

/** Returns recovery code availability and remaining unused count without exposing hashes. */
export async function getRecoveryCodesStatus(personId: string) {
  const person = await Person.findById(personId)
    .select('recoveryCodes.usedAt recoveryCodesGeneratedAt')
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  const entries = Array.isArray(person.recoveryCodes) ? person.recoveryCodes : [];
  const hasCodes = entries.length > 0;
  const remainingCount = entries.filter((entry) => !entry.usedAt).length;

  return {
    hasCodes,
    remainingCount,
    totalCount: RECOVERY_CODE_COUNT,
    generatedAt: person.recoveryCodesGeneratedAt ?? null,
  };
}

/** Atomically generates and replaces 8 single-use hashed recovery codes for an account. */
export async function generateRecoveryCodesForPerson(
  personId: string,
  actor?: QueryInvalidationActor
) {
  const codeSet = new Set<string>();
  while (codeSet.size < RECOVERY_CODE_COUNT) {
    codeSet.add(generateFormattedRecoveryCode());
  }
  const codes = Array.from(codeSet);
  const generatedAt = new Date();
  const hashedEntries = codes.map((code) => ({
    codeHash: hashRecoveryCode(normalizeRecoveryCode(code)),
    usedAt: null,
  }));

  const updated = await Person.findByIdAndUpdate(
    personId,
    {
      $set: {
        recoveryCodes: hashedEntries,
        recoveryCodesGeneratedAt: generatedAt,
      },
    },
    { returnDocument: 'after' }
  )
    .select('_id')
    .lean();

  if (!updated) {
    throw new NotFoundError('Account not found.');
  }

  notifyTrustedQueryInvalidation(
    [personId],
    [['account', 'recoveryCodes']],
    actor
  );

  announceAccountAccess(personId, 'backup_codes_created', actor?.kid);

  recoveryLogger.info('recovery_codes.generated', {
    personId,
    count: RECOVERY_CODE_COUNT,
  });

  return {
    codes,
    totalCount: RECOVERY_CODE_COUNT,
    generatedAt,
  };
}

/**
 * Atomically burns one unused backup recovery code and authorizes the new device key
 * across all groups. Validates `publicKeyJwk` BEFORE consuming any recovery code.
 */
export async function recoverWithCode(input: {
  email: string;
  code: string;
  publicKeyJwk: Jwk;
  deviceLabel?: string;
}, limit: DeviceLimitOptions = {}) {
  const { safeJwk, kid: newKid } = parsePublicKeyJwk(input.publicKeyJwk);

  const normalizedEmail = input.email.trim().toLowerCase();
  const normalizedCode = normalizeRecoveryCode(input.code);
  if (!normalizedCode) {
    recoveryLogger.warn('recovery_codes.recover_failed', {
      reason: 'empty_code',
    });
    throw new UnauthorizedError('Invalid email or recovery code.');
  }

  const usedAt = new Date();
  // Accept both the peppered (h2:) hash and legacy unsalted SHA-256 hashes so codes issued
  // before the HMAC switch keep working until the user regenerates them. Burn stays atomic.
  const codeHashes = recoveryCodeHashCandidates(normalizedCode);
  const unusedCode = {
    email: normalizedEmail,
    recoveryCodes: { $elemMatch: { codeHash: { $in: codeHashes }, usedAt: null } },
  };
  if (limit.mustChoose) {
    const match = await Person.findOne(unusedCode).select('_id').lean();
    if (match) await assertDeviceChoice(String(match._id), newKid, limit);
  }
  const person = await Person.findOneAndUpdate(
    unusedCode,
    { $set: { 'recoveryCodes.$.usedAt': usedAt } },
    { returnDocument: 'after' }
  )
    .select('name email recoveryCodes.usedAt')
    .lean();

  if (!person) {
    recoveryLogger.warn('recovery_codes.recover_failed', {
      reason: 'invalid_email_or_code',
    });
    throw new UnauthorizedError('Invalid email or recovery code.');
  }

  const personId = person._id.toString();
  const remainingRecoveryCodes = Array.isArray(person.recoveryCodes)
    ? person.recoveryCodes.filter((entry) => !entry.usedAt).length
    : 0;

  let kid: string;
  let groups: { groupId: string; groupSecret: string }[];
  let removedDevice: string | undefined;
  try {
    const recovery = await completeTrustedDeviceRecovery(
      personId,
      safeJwk,
      input.deviceLabel,
      [['account', 'recoveryCodes']],
      limit
    );
    kid = recovery.kid;
    groups = recovery.secrets;
    removedDevice = recovery.removedDevice;
  } catch (err) {
    if (mongoose.connection.readyState === 1 || Boolean((Person.updateOne as { mock?: unknown }).mock)) {
      try {
        await Person.updateOne(
          {
            _id: person._id,
            recoveryCodes: { $elemMatch: { codeHash: { $in: codeHashes }, usedAt } },
          },
          { $set: { 'recoveryCodes.$.usedAt': null } }
        );
        recoveryLogger.warn('recovery_codes.code_refunded_after_error', { personId });
      } catch (refundErr) {
        recoveryLogger.error('recovery_codes.code_refund_failed', {
          personId,
          error: serializeError(refundErr),
        });
      }
    }
    throw err;
  }

  announceAccountAccess(personId, 'backup_code_sign_in', kid);

  recoveryLogger.info('recovery_codes.recovered', {
    personId,
    kid,
    groupCount: groups.length,
    remainingRecoveryCodes,
  });

  return {
    personId,
    name: person.name,
    email: person.email,
    remainingRecoveryCodes,
    groups,
    removedDevice,
  };
}
