import mongoose, { Schema, model, Document, Types } from 'mongoose';

export const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60 * 1000;

export type WebAuthnChallengePurpose = 'register' | 'login' | 'confirm';

export interface IWebAuthnChallenge extends Document {
  challengeId: string;
  challenge: string;
  purpose: WebAuthnChallengePurpose;
  person: Types.ObjectId | null;
  /** Set once an assertion was accepted but the sign-in did not finish: only that device may retry it. */
  kid?: string | null;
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
      enum: ['register', 'login', 'confirm'],
      required: true,
    },
    person: {
      type: Schema.Types.ObjectId,
      ref: 'Person',
      default: null,
    },
    kid: {
      type: String,
      default: null,
    },
    expiresAt: {
      type: Date,
      required: true,
      default: () => new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
    },
  },
  {
    timestamps: true,
    autoIndex: mongoose.connection.readyState !== 1 || Boolean(mongoose.connection.db),
  }
);

webauthnChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const WebAuthnChallenge =
  (mongoose.models.WebAuthnChallenge as mongoose.Model<IWebAuthnChallenge>) ||
  model<IWebAuthnChallenge>('WebAuthnChallenge', webauthnChallengeSchema);
