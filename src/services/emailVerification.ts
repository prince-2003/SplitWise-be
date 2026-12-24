import { createHmac, randomBytes } from 'crypto';
import mongoose from 'mongoose';
import {
  EmailVerification,
  EmailVerificationPurpose,
} from '@/models/emailVerification';
import { Person } from '@/models/user';
import { getRecoveryCodePepper } from '@/services/recoveryCodes';
import { isDeletedAccountEmail } from '@/utils/accountConstants';
import { getCoordinationAdapter } from '@/utils/coordination';
import { hashIp, safeStringEqual, sha256Hex } from '@/utils/crypto';
import { emailDelivery, EmailUnavailableError, isEmailDeliveryAvailable } from '@/utils/email';
import { CODE_TTL_MINUTES } from '@/utils/email/template';
import { AppError, BadRequestError, NotFoundError, TooManyRequestsError } from '@/utils/errors';
import { logger } from '@/utils/logger';
import { emitAccountInvalidation } from '@/services/deviceAuth/shared';
import { QueryInvalidationActor } from '@/ws/deviceAuthWs';

const verificationLogger = logger.child({ component: 'emailVerification' });

export const EMAIL_CODE_TTL_MS = CODE_TTL_MINUTES * 60 * 1000;
export const EMAIL_PROOF_TTL_MS = 15 * 60 * 1000;
export const MAX_EMAIL_CODE_ATTEMPTS = 5;
export const EMAIL_CODE_RESEND_COOLDOWN_MS = 60 * 1000;
export const EMAIL_CODE_SEND_WINDOW_MS = 60 * 60 * 1000;
export const MAX_EMAIL_CODE_SENDS_PER_EMAIL = 3;
export const MAX_EMAIL_CODE_SENDS_PER_IP = 10;
export const EMAIL_CODE_VERIFY_WINDOW_MS = 24 * 60 * 60 * 1000;
/** Guesses (right or wrong) against live codes per address per day: caps guessing across codes. */
export const MAX_EMAIL_CODE_VERIFIES_PER_EMAIL = 30;

/** `code` values in error responses (the client branches on these). */
export const EMAIL_CODE_ERRORS = {
  UNAVAILABLE: 'EMAIL_UNAVAILABLE',
  SEND_FAILED: 'EMAIL_SEND_FAILED',
  RATE_LIMITED: 'EMAIL_CODE_RATE_LIMITED',
  COOLDOWN: 'EMAIL_CODE_COOLDOWN',
  INVALID: 'EMAIL_CODE_INVALID',
  EXPIRED: 'EMAIL_CODE_EXPIRED',
  ATTEMPTS_EXCEEDED: 'EMAIL_CODE_ATTEMPTS_EXCEEDED',
  PROOF_INVALID: 'EMAIL_PROOF_INVALID',
} as const;

class ServiceUnavailableError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 503, details);
  }
}

export const normalizeEmail = (email: string): string => String(email || '').trim().toLowerCase();

/** Peppered HMAC of the normalized address: the only form in which an email is stored or logged here. */
export function hashEmailForVerification(email: string): string {
  return createHmac('sha256', getRecoveryCodePepper())
    .update(`splitr:email:v1:${normalizeEmail(email)}`)
    .digest('hex');
}

function hashCode(emailHash: string, purpose: EmailVerificationPurpose, code: string): string {
  return createHmac('sha256', getRecoveryCodePepper())
    .update(`splitr:email-code:v1:${emailHash}:${purpose}:${code}`)
    .digest('hex');
}

/** SHA-256 of a proof token (tokens are 256-bit random, so no pepper is needed). */
export const hashEmailProofToken = (token: string): string =>
  sha256Hex(`splitr:email-proof:v1:${token}`);
const hashProofToken = hashEmailProofToken;

/** The 6-digit code is derived from a stored random salt, so a resend can re-send it without storing it. */
function deriveCode(emailHash: string, purpose: EmailVerificationPurpose, salt: string): string {
  const n = createHmac('sha256', getRecoveryCodePepper())
    .update(`splitr:email-code-derive:v1:${emailHash}:${purpose}:${salt}`)
    .digest()
    .readUInt32BE(0);
  return String(n % 1_000_000).padStart(6, '0');
}

export const logHash = (emailHash: string) => emailHash.slice(0, 12);

export function rateLimited(code: string, message: string, retryAfterMs: number): TooManyRequestsError {
  return new TooManyRequestsError(message, {
    code,
    retryAfterSeconds: Math.max(1, Math.ceil(retryAfterMs / 1000)),
  });
}

/** The answer to every accepted code request, whoever asked and whether or not anything was sent. */
export const EMAIL_CODE_SENT = {
  sent: true as const,
  expiresInSeconds: Math.round(EMAIL_CODE_TTL_MS / 1000),
  resendAfterSeconds: Math.round(EMAIL_CODE_RESEND_COOLDOWN_MS / 1000),
};

/**
 * Applies the send limits and makes sure there is a live code for `email` + `purpose`: a fresh one,
 * or the still-valid earlier one again (a new request never replaces a live code, so it cannot be
 * used to reset its attempt budget). Sends nothing and looks nothing up. `email` may be any key that
 * ties the code to what it proves (see `recoverySubject`).
 */
export async function issueEmailCode(input: {
  email: string;
  purpose: EmailVerificationPurpose;
  ip?: string;
}): Promise<{ code: string; emailHashPrefix: string; discard: () => Promise<void> }> {
  if (!isEmailDeliveryAvailable()) {
    verificationLogger.error('email_code.delivery_unconfigured');
    throw new ServiceUnavailableError(
      'Email codes are temporarily unavailable. Please try again later.',
      { code: EMAIL_CODE_ERRORS.UNAVAILABLE }
    );
  }

  const email = normalizeEmail(input.email);
  const purpose = input.purpose;
  const emailHash = hashEmailForVerification(email);
  const adapter = getCoordinationAdapter();

  const ipCount = await adapter.incrementWindow(
    `email-code-ip:${hashIp(input.ip)}`,
    EMAIL_CODE_SEND_WINDOW_MS
  );
  if (ipCount > MAX_EMAIL_CODE_SENDS_PER_IP) {
    verificationLogger.warn('email_code.ip_rate_limited', { ipCount });
    throw rateLimited(
      EMAIL_CODE_ERRORS.RATE_LIMITED,
      'Too many code requests. Please wait a while and try again.',
      EMAIL_CODE_SEND_WINDOW_MS
    );
  }

  const cooldownCount = await adapter.incrementWindow(
    `email-code-cooldown:${emailHash}`,
    EMAIL_CODE_RESEND_COOLDOWN_MS
  );
  if (cooldownCount > 1) {
    throw rateLimited(
      EMAIL_CODE_ERRORS.COOLDOWN,
      'Please wait a minute before requesting another code.',
      EMAIL_CODE_RESEND_COOLDOWN_MS
    );
  }

  // Per-email hourly send cap lives in Mongo (atomic $inc) so a restart does not reset it.
  const now = Date.now();
  const key = { emailHash, purpose };
  await EmailVerification.updateOne(
    { ...key, sendWindowStart: { $lte: new Date(now - EMAIL_CODE_SEND_WINDOW_MS) } },
    { $set: { sendWindowStart: new Date(now), sendCount: 0 } }
  );
  const bump = async () => {
    try {
      return await EmailVerification.findOneAndUpdate(
        key,
        {
          $inc: { sendCount: 1 },
          $setOnInsert: { sendWindowStart: new Date(now), expiresAt: new Date(now + EMAIL_CODE_TTL_MS) },
        },
        { upsert: true, returnDocument: 'after' }
      ).lean();
    } catch (err) {
      if ((err as { code?: number } | null)?.code !== 11000) throw err;
      return EmailVerification.findOneAndUpdate(key, { $inc: { sendCount: 1 } }, { returnDocument: 'after' }).lean();
    }
  };
  let state = await bump();
  if (!state || state.sendCount > MAX_EMAIL_CODE_SENDS_PER_EMAIL) {
    verificationLogger.warn('email_code.email_rate_limited', {
      emailHash: logHash(emailHash),
      sendCount: state?.sendCount,
    });
    throw rateLimited(
      EMAIL_CODE_ERRORS.RATE_LIMITED,
      'Too many codes were requested for this email. Please wait a while and try again.',
      EMAIL_CODE_SEND_WINDOW_MS
    );
  }

  const isLive = (d: typeof state) =>
    Boolean(d?.codeHash && d.codeSalt && d.codeExpiresAt && d.codeExpiresAt.getTime() > now);
  let issued = false;
  if (!isLive(state)) {
    const salt = randomBytes(16).toString('hex');
    const codeExpiresAt = new Date(now + EMAIL_CODE_TTL_MS);
    const windowEnd = (state.sendWindowStart?.getTime() ?? now) + EMAIL_CODE_SEND_WINDOW_MS;
    // Only replaces a dead code: a concurrent request that won the race keeps its code.
    const won = await EmailVerification.findOneAndUpdate(
      { ...key, $or: [{ codeHash: null }, { codeExpiresAt: null }, { codeExpiresAt: { $lte: new Date(now) } }] },
      {
        $set: {
          codeHash: hashCode(emailHash, purpose, deriveCode(emailHash, purpose, salt)),
          codeSalt: salt,
          codeExpiresAt,
          attempts: 0,
          // A new code also kills any unused proof token for this address + purpose.
          proofTokenHash: null,
          proofExpiresAt: null,
          // Outlive the send window too, or the TTL purge would reset the persisted counters.
          expiresAt: new Date(Math.max(codeExpiresAt.getTime(), windowEnd)),
        },
      },
      { returnDocument: 'after' }
    ).lean();
    if (won) {
      state = won;
      issued = true;
    } else {
      state = await EmailVerification.findOne(key).lean();
    }
  }
  if (!isLive(state)) {
    throw new ServiceUnavailableError("We couldn't send the email. Please try again in a minute.", {
      code: EMAIL_CODE_ERRORS.SEND_FAILED,
    });
  }
  const codeHash = state!.codeHash;
  verificationLogger.info('email_code.issued', { purpose, emailHash: logHash(emailHash) });
  return {
    code: deriveCode(emailHash, purpose, state!.codeSalt!),
    emailHashPrefix: logHash(emailHash),
    // For a code that never reached the user, so it cannot be guessed while unseen.
    discard: async () => {
      if (!issued) return;
      await EmailVerification.updateOne(
        { emailHash, purpose, codeHash },
        { $set: { codeHash: null, codeExpiresAt: null } }
      ).catch(() => undefined);
    },
  };
}

/**
 * Emails a 6-digit code for `email` + `purpose`. Never looks the address up: known, unknown and
 * deleted addresses get the identical response, so this endpoint is not an account-existence oracle.
 * `subject` binds the code to more than the address; `account` (masked) is shown in the email.
 */
export async function requestEmailCode(input: {
  email: string;
  purpose: EmailVerificationPurpose;
  ip?: string;
  subject?: string;
  account?: string;
}): Promise<typeof EMAIL_CODE_SENT> {
  const email = normalizeEmail(input.email);
  const { purpose } = input;
  const issued = await issueEmailCode({ email: input.subject ?? email, purpose, ip: input.ip });

  // Deleted-account placeholders are not real mailboxes: respond identically but never send.
  if (!isDeletedAccountEmail(email)) {
    try {
      await emailDelivery.sendCodeEmail({
        to: email,
        code: issued.code,
        purpose,
        account: input.account,
        emailHashPrefix: issued.emailHashPrefix,
      });
    } catch (err) {
      await issued.discard();
      if (err instanceof EmailUnavailableError) {
        throw new ServiceUnavailableError(
          'Email codes are temporarily unavailable. Please try again later.',
          { code: EMAIL_CODE_ERRORS.UNAVAILABLE }
        );
      }
      throw new ServiceUnavailableError(
        "We couldn't send the email. Please try again in a minute.",
        { code: EMAIL_CODE_ERRORS.SEND_FAILED }
      );
    }
  }

  return EMAIL_CODE_SENT;
}

const expiredCodeError = () =>
  new BadRequestError('This code has expired or was already used. Request a new code.', {
    code: EMAIL_CODE_ERRORS.EXPIRED,
  });

/**
 * Checks a code. Each attempt is reserved atomically BEFORE comparing (so concurrent guesses can
 * never exceed MAX_EMAIL_CODE_ATTEMPTS per code); the 5th wrong guess kills the code. A correct code
 * is single-use and is exchanged for a short-lived, single-use `emailProofToken`.
 */
export async function verifyEmailCode(input: {
  email: string;
  purpose: EmailVerificationPurpose;
  code: string;
  ip?: string;
}): Promise<{ emailProofToken: string; expiresInSeconds: number }> {
  const purpose = input.purpose;
  const emailHash = hashEmailForVerification(input.email);
  const candidate = String(input.code || '').trim();

  const liveCode = {
    emailHash,
    purpose,
    codeHash: { $ne: null },
    codeExpiresAt: { $gt: new Date() },
    attempts: { $lt: MAX_EMAIL_CODE_ATTEMPTS },
  };
  if (!(await EmailVerification.findOne(liveCode).select('_id').lean())) {
    throw expiredCodeError();
  }

  // Daily cap on guesses per address + IP. Counted only for attempts against a live code, so calls
  // for an address with no code cannot burn the owner's budget, and checked before a try is
  // reserved, so refused guesses never use up the code.
  const verifyCount = await getCoordinationAdapter().incrementWindow(
    `email-code-verify:${emailHash}:${hashIp(input.ip)}`,
    EMAIL_CODE_VERIFY_WINDOW_MS
  );
  if (verifyCount > MAX_EMAIL_CODE_VERIFIES_PER_EMAIL) {
    verificationLogger.warn('email_code.verify_rate_limited', {
      emailHash: logHash(emailHash),
      verifyCount,
    });
    throw rateLimited(
      EMAIL_CODE_ERRORS.RATE_LIMITED,
      'Too many attempts for this email today. Please try again later.',
      EMAIL_CODE_VERIFY_WINDOW_MS
    );
  }

  const reserved = await EmailVerification.findOneAndUpdate(
    liveCode,
    { $inc: { attempts: 1 } },
    { returnDocument: 'after' }
  ).lean();
  if (!reserved || !reserved.codeHash) {
    throw expiredCodeError();
  }

  const matches =
    /^\d{6}$/.test(candidate) &&
    safeStringEqual(hashCode(emailHash, purpose, candidate), reserved.codeHash);

  if (!matches) {
    const attempts = Number(reserved.attempts) || MAX_EMAIL_CODE_ATTEMPTS;
    verificationLogger.warn('email_code.mismatch', {
      purpose,
      emailHash: logHash(emailHash),
      attempts,
    });
    if (attempts >= MAX_EMAIL_CODE_ATTEMPTS) {
      await EmailVerification.updateOne(
        { _id: reserved._id, codeHash: reserved.codeHash },
        { $set: { codeHash: null, codeExpiresAt: null } }
      );
      throw new BadRequestError('Too many incorrect codes. Request a new code.', {
        code: EMAIL_CODE_ERRORS.ATTEMPTS_EXCEEDED,
      });
    }
    throw new BadRequestError("That code isn't right. Check the email and try again.", {
      code: EMAIL_CODE_ERRORS.INVALID,
      attemptsRemaining: MAX_EMAIL_CODE_ATTEMPTS - attempts,
    });
  }

  const emailProofToken = randomBytes(32).toString('base64url');
  const proofExpiresAt = new Date(Date.now() + EMAIL_PROOF_TTL_MS);
  // Consume the code only if it is still the one we compared against (not superseded meanwhile).
  const consumed = await EmailVerification.findOneAndUpdate(
    { _id: reserved._id, codeHash: reserved.codeHash },
    {
      $set: {
        codeHash: null,
        codeExpiresAt: null,
        proofTokenHash: hashProofToken(emailProofToken),
        proofExpiresAt,
        expiresAt: new Date(
          Math.max(
            proofExpiresAt.getTime(),
            (reserved.sendWindowStart?.getTime() ?? 0) + EMAIL_CODE_SEND_WINDOW_MS
          )
        ),
      },
    },
    { returnDocument: 'after' }
  ).lean();
  if (!consumed) {
    throw expiredCodeError();
  }

  verificationLogger.info('email_code.verified', { purpose, emailHash: logHash(emailHash) });
  return { emailProofToken, expiresInSeconds: Math.round(EMAIL_PROOF_TTL_MS / 1000) };
}

const proofFilter = (token: string, email: string, purpose: EmailVerificationPurpose) => ({
  proofTokenHash: hashProofToken(String(token || '').trim()),
  emailHash: hashEmailForVerification(email),
  purpose,
  proofExpiresAt: { $gt: new Date() },
});

export const invalidProofError = () =>
  new BadRequestError('Your email verification expired. Request a new code and try again.', {
    code: EMAIL_CODE_ERRORS.PROOF_INVALID,
  });

/** True when `token` is a live proof for exactly this email + purpose (does not consume it). */
export async function isEmailProofValid(
  token: string | undefined,
  email: string,
  purpose: EmailVerificationPurpose
): Promise<boolean> {
  if (!token) return false;
  return Boolean(await EmailVerification.exists(proofFilter(token, email, purpose)));
}

/** Atomically burns a proof token bound to this email + purpose; throws EMAIL_PROOF_INVALID otherwise. */
export async function consumeEmailProof(
  token: string | undefined,
  email: string,
  purpose: EmailVerificationPurpose,
  session?: mongoose.ClientSession
): Promise<void> {
  if (!token) throw invalidProofError();
  const query = EmailVerification.findOneAndUpdate(
    proofFilter(token, email, purpose),
    { $set: { proofTokenHash: null, proofExpiresAt: null } },
    { returnDocument: 'after', ...(session ? { session } : {}) }
  );
  const used = await query.lean();
  if (!used) throw invalidProofError();
}

/** Authenticated "verify my email" for an existing account (signed request from a trusted device). */
export async function verifyMyEmail(
  personId: string,
  emailProofToken: string,
  actor?: QueryInvalidationActor
): Promise<{ emailVerified: true; emailVerifiedAt: Date }> {
  const person = await Person.findById(personId).select('email emailVerifiedAt').lean();
  if (!person || isDeletedAccountEmail(person.email)) {
    throw new NotFoundError('Account not found.');
  }
  if (person.emailVerifiedAt) {
    return { emailVerified: true, emailVerifiedAt: person.emailVerifiedAt };
  }
  await consumeEmailProof(emailProofToken, person.email, 'verify_email');
  const emailVerifiedAt = new Date();
  await Person.updateOne(
    { _id: personId, email: person.email, emailVerifiedAt: null },
    { $set: { emailVerifiedAt } }
  );
  // Groups that invited this email are now unlockable: make clients re-fetch and auto-unlock.
  emitAccountInvalidation(personId, actor);
  verificationLogger.info('email_code.account_email_verified', { personId });
  return { emailVerified: true, emailVerifiedAt };
}

export async function getMyEmailVerification(
  personId: string
): Promise<{ emailVerified: boolean; emailVerifiedAt: Date | null }> {
  const person = await Person.findById(personId).select('emailVerifiedAt').lean();
  if (!person) throw new NotFoundError('Account not found.');
  return {
    emailVerified: Boolean(person.emailVerifiedAt),
    emailVerifiedAt: person.emailVerifiedAt ?? null,
  };
}
