import mongoose, { Schema, model, Document, Types } from 'mongoose';

export const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60 * 1000;

export type WebAuthnChallengePurpose = 'register' | 'login';

export interface IWebAuthnChallenge extends Document {
  challengeId: string;
  challenge: string;
  purpose: WebAuthnChallengePurpose;
  person: Types.ObjectId | null;
  expiresAt: Date;
}

const webauthnChallengeSchema = new Schema<IWebAuthnChallenge>(
  {
    challengeId: {
      type: String,
      required: true,
      unique: true,
    },
    challenge: {
      type: String,
      required: true,
    },
    purpose: {
      type: String,
      enum: ['register', 'login'],
      required: true,
    },
    person: {
      type: Schema.Types.ObjectId,
      ref: 'Person',
      default: null,
    },
    expiresAt: {
      type: Date,
      required: true,
      default: () => new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
    },
  },
  { timestamps: true }
);

webauthnChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const conn = mongoose.connection;
const shouldDeferOpen = conn.readyState === 1 && !conn.db;
const origReadyStateDesc = shouldDeferOpen
  ? Object.getOwnPropertyDescriptor(conn, 'readyState')
  : undefined;

if (shouldDeferOpen) {
  Object.defineProperty(conn, 'readyState', { value: 0, configurable: true });
}

let WebAuthnChallengeModel: mongoose.Model<IWebAuthnChallenge>;
try {
  WebAuthnChallengeModel =
    (mongoose.models.WebAuthnChallenge as mongoose.Model<IWebAuthnChallenge>) ||
    model<IWebAuthnChallenge>('WebAuthnChallenge', webauthnChallengeSchema);
} finally {
  if (shouldDeferOpen && origReadyStateDesc) {
    Object.defineProperty(conn, 'readyState', origReadyStateDesc);
  }
}

export const WebAuthnChallenge = WebAuthnChallengeModel;
