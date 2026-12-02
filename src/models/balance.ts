import { Schema, model, Document, Types } from 'mongoose';

export interface IBalance extends Document {
  person: Types.ObjectId;
  group: Types.ObjectId;
  amount: number;
  /** Legacy single ECDSA P-256 Public Key (JWK). Kept for backward compatibility. */
  publicKeyJwk?: Record<string, any> | null;
  /** Multi-device ECDSA P-256 Public Keys (JWK array, max 5 devices). */
  publicKeys?: Record<string, any>[];
  /** One-time public claim token; cleared as soon as the member claims their seat. */
  claimToken?: string | null;
  /** Short-lived one-time token for linking a second device (5-min TTL). */
  deviceLinkToken?: string | null;
  deviceLinkExpiresAt?: Date | null;
  deviceLinkTrusted?: boolean;
}

const balanceSchema = new Schema<IBalance>({
  person: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  group: { type: Schema.Types.ObjectId, ref: 'Group', required: true },
  amount: { type: Number, default: 0 },
  publicKeyJwk: { type: Schema.Types.Mixed, default: null },
  publicKeys: { type: [Schema.Types.Mixed], default: [] },
  claimToken: { type: String, default: null },
  deviceLinkToken: { type: String, default: null },
  deviceLinkExpiresAt: { type: Date, default: null },
  deviceLinkTrusted: { type: Boolean, default: false },
});

balanceSchema.index({ person: 1, group: 1 }, { unique: true });
balanceSchema.index({ group: 1, claimToken: 1 });
balanceSchema.index({ group: 1, deviceLinkToken: 1 });

export const Balance = model<IBalance>('Balance', balanceSchema);
