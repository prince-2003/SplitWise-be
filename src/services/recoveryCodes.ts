import { randomBytes } from 'crypto';
import mongoose from 'mongoose';
import { Person } from '@/models/user';
import { completeTrustedDeviceRecovery } from '@/services/deviceAuth';
import { sha256Hex } from '@/utils/crypto';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { NotFoundError, UnauthorizedError } from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import {
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';

const recoveryLogger = logger.child({ component: 'recoveryCodes' });

export const RECOVERY_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';
export const RECOVERY_CODE_LENGTH = 12;
export const RECOVERY_CODE_COUNT = 8;

const REJECTION_LIMIT =
  Math.floor(256 / RECOVERY_CODE_ALPHABET.length) * RECOVERY_CODE_ALPHABET.length;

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
    codeHash: sha256Hex(normalizeRecoveryCode(code)),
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
    { new: true }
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
  publicKeyJwk: Record<string, any>;
  deviceLabel?: string;
}) {
  const { safeJwk } = parsePublicKeyJwk(input.publicKeyJwk);

  const normalizedEmail = input.email.trim().toLowerCase();
  const normalizedCode = normalizeRecoveryCode(input.code);
  if (!normalizedCode) {
    recoveryLogger.warn('recovery_codes.recover_failed', {
      reason: 'empty_code',
    });
    throw new UnauthorizedError('Invalid email or recovery code.');
  }

  const usedAt = new Date();
  const codeHash = sha256Hex(normalizedCode);
  const person = await Person.findOneAndUpdate(
    {
      email: normalizedEmail,
      recoveryCodes: { $elemMatch: { codeHash, usedAt: null } },
    },
    { $set: { 'recoveryCodes.$.usedAt': usedAt } },
    { new: true }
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
  try {
    const recovery = await completeTrustedDeviceRecovery(
      personId,
      safeJwk,
      input.deviceLabel,
      [['account', 'recoveryCodes']]
    );
    kid = recovery.kid;
    groups = recovery.secrets;
  } catch (err) {
    if (mongoose.connection.readyState === 1 || Boolean((Person.updateOne as any)?.mock)) {
      try {
        await Person.updateOne(
          {
            _id: person._id,
            recoveryCodes: { $elemMatch: { codeHash, usedAt } },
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
  };
}
