import { Schema, model, Document } from 'mongoose';
import type { Jwk } from '@/utils/crypto';

export type IPersonPublicKey = {
  kid: string;
  jwk: Jwk;
  label: string;
  addedAt: Date | string;
  /** Written at most once an hour; missing until the device is first seen (then `addedAt` counts). */
  lastUsedAt?: Date;
};

export interface IPersonPasskey {
  credentialId: string;
  publicKey: Buffer;
  counter: number;
  transports: string[];
  backedUp: boolean;
  deviceType: string;
  label: string;
  createdAt: Date;
  lastUsedAt: Date;
}

export interface IPersonRecoveryCode {
  codeHash: string;
  usedAt: Date | null;
}

export interface IPushSubscription {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
  kid?: string | null;
  deviceLabel?: string;
  createdAt: Date;
}

export interface IPerson extends Document {
  createdAt?: Date;
  email: string;
  name: string;
  upiId?: string | null;
  /** Account-trusted ECDSA P-256 public keys (max 5). */
  publicKeys?: IPersonPublicKey[];
  /** Registered WebAuthn passkeys (max 10). */
  passkeys?: IPersonPasskey[];
  /** Hashed one-time backup recovery codes (8 per set). */
  recoveryCodes?: IPersonRecoveryCode[];
  recoveryCodesGeneratedAt?: Date | null;
  /** Terms/Privacy version (YYYY-MM-DD) the account holder last accepted; null if never recorded. */
  termsAcceptedVersion?: string | null;
  termsAcceptedAt?: Date | null;
  /**
   * When the account holder last proved control of `email` with a one-time email code; null for
   * accounts that never did (every account created before email verification existed). Gates
   * auto-unlocking of groups that invited this email (see services/deviceAuth/shared.ts).
   */
  emailVerifiedAt?: Date | null;
  /**
   * Confirmed second address, used together with `email` to sign in after losing every device
   * (see services/recoveryEmail.ts). select: false; it leaves the server only masked.
   */
  recoveryEmail?: string | null;
  recoveryEmailAddedAt?: Date | null;
  /** The real address of an account the operator suspended (see src/scripts/support.ts). */
  suspendedEmail?: string | null;
  /** Privacy-safe Web Push subscriptions (max 5, select: false). */
  pushSubscriptions?: IPushSubscription[];
}

const passkeySchema = new Schema<IPersonPasskey>({
  credentialId: { type: String, required: true },
  publicKey: { type: Buffer, required: true, select: false },
  counter: { type: Number, required: true, default: 0 },
  transports: { type: [String], default: [] },
  backedUp: { type: Boolean, default: false },
  deviceType: { type: String, default: 'singleDevice' },
  label: { type: String, default: 'Passkey' },
  createdAt: { type: Date, default: Date.now },
  lastUsedAt: { type: Date, default: Date.now },
}, { _id: false });

const recoveryCodeSchema = new Schema<IPersonRecoveryCode>({
  codeHash: { type: String, required: true, select: false },
  usedAt: { type: Date, default: null },
}, { _id: false });

const pushSubscriptionSchema = new Schema<IPushSubscription>({
  endpoint: { type: String, required: true },
  keys: {
    p256dh: { type: String, required: true },
    auth: { type: String, required: true },
  },
  kid: { type: String, default: null },
  deviceLabel: { type: String, trim: true, maxlength: 80 },
  createdAt: { type: Date, default: Date.now },
}, { _id: false });

const personSchema = new Schema<IPerson>({
  email: {
    type: String,
    required: [true, 'Email is required.'],
    unique: true,
    trim: true,
    lowercase: true,
    match: [/.+@.+\..+/, 'Please fill a valid email address']
  },
  name: {
    type: String,
    required: [true, 'Name is required.'],
    trim: true
  },
  upiId: {
    type: String,
    trim: true,
    maxlength: 100,
    default: null
  },
  publicKeys: {
    type: [Schema.Types.Mixed],
    default: []
  },
  passkeys: {
    type: [passkeySchema],
    default: []
  },
  recoveryCodes: {
    type: [recoveryCodeSchema],
    default: []
  },
  recoveryCodesGeneratedAt: {
    type: Date,
    default: null
  },
  termsAcceptedVersion: {
    type: String,
    default: null
  },
  termsAcceptedAt: {
    type: Date,
    default: null
  },
  emailVerifiedAt: {
    type: Date,
    default: null
  },
  recoveryEmail: {
    type: String,
    default: null,
    select: false
  },
  recoveryEmailAddedAt: {
    type: Date,
    default: null
  },
  suspendedEmail: {
    type: String,
    default: undefined
  },
  pushSubscriptions: {
    type: [pushSubscriptionSchema],
    default: [],
    select: false
  }
}, {
  timestamps: true
});

personSchema.index({ 'passkeys.credentialId': 1 }, { unique: true, sparse: true });

export const Person = model<IPerson>('Person', personSchema);