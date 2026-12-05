import { Schema, model, Document } from 'mongoose';

export interface IPersonPublicKey {
  kid: string;
  jwk: Record<string, any>;
  label: string;
  addedAt: Date | string;
}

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

export interface IPerson extends Document {
  email: string;
  name: string;
  /** Account-trusted ECDSA P-256 public keys (max 5). */
  publicKeys?: IPersonPublicKey[];
  /** Registered WebAuthn passkeys (max 10). */
  passkeys?: IPersonPasskey[];
  /** Hashed one-time backup recovery codes (8 per set). */
  recoveryCodes?: IPersonRecoveryCode[];
  recoveryCodesGeneratedAt?: Date | null;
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

const personSchema = new Schema<IPerson>({
  email: {
    type: String,
    required: [true, 'Email is required.'],
    unique: true,
    trim: true,
    lowercase: true,
    match: [/.+\@.+\..+/, 'Please fill a valid email address']
  },
  name: {
    type: String,
    required: [true, 'Name is required.'],
    trim: true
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
  }
}, {
  timestamps: true
});

personSchema.index({ 'passkeys.credentialId': 1 }, { unique: true, sparse: true });

export const Person = model<IPerson>('Person', personSchema);