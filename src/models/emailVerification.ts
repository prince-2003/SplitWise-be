import { Schema, model, Document } from 'mongoose';

export const EMAIL_VERIFICATION_PURPOSES = ['sign_in', 'verify_email', 'group_recovery', 'recovery_add', 'recovery_sign_in', 'change_recovery', 'delete_account', 'add_passkey', 'new_backup_codes'] as const;
export type EmailVerificationPurpose = (typeof EMAIL_VERIFICATION_PURPOSES)[number];

/**
 * One document per (email, purpose), or per (account + recovery address, purpose): requesting a code while one is still valid re-sends it, so at most
 * one code (and at most one unexpired proof token) is ever live for an address and purpose.
 * Nothing here is reversible to the address or the code: `emailHash` and `codeHash` are peppered
 * HMACs and `proofTokenHash` is a SHA-256 of a 256-bit random token.
 */
export interface IEmailVerification extends Document {
  emailHash: string;
  purpose: EmailVerificationPurpose;
  /** HMAC of the 6-digit code; null once the code was used, superseded or exhausted. */
  codeHash: string | null;
  codeExpiresAt: Date | null;
  /** Wrong-or-right guesses counted against the current code (max 5). */
  attempts: number;
  /** Random salt the current code is derived from (lets a resend re-send the same code without storing it). */
  codeSalt: string | null;
  /** Sends in the current hourly window (persisted so restarts do not reset the cap). */
  sendCount: number;
  sendWindowStart: Date | null;
  /** SHA-256 of the single-use emailProofToken issued after a correct code; null once used. */
  proofTokenHash: string | null;
  proofExpiresAt: Date | null;
  /** TTL purge time (the later of the code/proof expiry). */
  expiresAt: Date;
}

const emailVerificationSchema = new Schema<IEmailVerification>(
  {
    emailHash: { type: String, required: true },
    purpose: { type: String, enum: EMAIL_VERIFICATION_PURPOSES, required: true },
    codeHash: { type: String, default: null },
    codeExpiresAt: { type: Date, default: null },
    attempts: { type: Number, default: 0 },
    codeSalt: { type: String, default: null },
    sendCount: { type: Number, default: 0 },
    sendWindowStart: { type: Date, default: null },
    proofTokenHash: { type: String, default: null },
    proofExpiresAt: { type: Date, default: null },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true }
);

emailVerificationSchema.index({ emailHash: 1, purpose: 1 }, { unique: true });
emailVerificationSchema.index({ proofTokenHash: 1 }, { sparse: true });
emailVerificationSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const EmailVerification = model<IEmailVerification>(
  'EmailVerification',
  emailVerificationSchema
);
