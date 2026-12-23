import { Schema, model, Document, Types } from 'mongoose';
import type { KeyEntry } from '@/utils/deviceKeys';

export interface IBalance extends Document {
  person: Types.ObjectId;
  group: Types.ObjectId;
  amount: number;
  amountPaise?: number;
  /** Multi-device ECDSA P-256 Public Keys (JWK array, max 5 devices). */
  publicKeys?: KeyEntry[];
  /** One-time public claim token; cleared as soon as the member claims their seat. */
  claimToken?: string | null;
  /** When the claimToken stops being accepted; null on legacy tokens (lazily stamped on first use). */
  claimTokenExpiresAt?: Date | null;
  /** Short-lived one-time token for linking a second device (5-min TTL). */
  deviceLinkToken?: string | null;
  deviceLinkExpiresAt?: Date | null;
  deviceLinkTrusted?: boolean;
  /** The device that made the link: never removed to make room for the one that opens it. */
  deviceLinkKid?: string | null;
  /** Member who added this person to the group (informational); null on legacy rows. */
  invitedBy?: Types.ObjectId | null;
}

const balanceSchema = new Schema<IBalance>({
  person: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  group: { type: Schema.Types.ObjectId, ref: 'Group', required: true },
  amount: { type: Number, default: 0 },
  amountPaise: {
    type: Number,
    validate: {
      validator: Number.isInteger,
      message: 'amountPaise must be an integer.',
    },
  },
  publicKeys: { type: [Schema.Types.Mixed], default: [] },
  claimToken: { type: String, default: null },
  claimTokenExpiresAt: { type: Date, default: null },
  deviceLinkToken: { type: String, default: null },
  deviceLinkExpiresAt: { type: Date, default: null },
  deviceLinkTrusted: { type: Boolean, default: false },
  deviceLinkKid: { type: String, default: null },
  invitedBy: { type: Schema.Types.ObjectId, ref: 'Person', default: null },
});

balanceSchema.index({ person: 1, group: 1 }, { unique: true });
balanceSchema.index({ group: 1, claimToken: 1 });
balanceSchema.index({ group: 1, deviceLinkToken: 1 });

export const Balance = model<IBalance>('Balance', balanceSchema);
