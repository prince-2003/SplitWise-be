import { Schema, model, Document, Types } from 'mongoose';

export interface IBalance extends Document {
  person: Types.ObjectId;
  group: Types.ObjectId;
  amount: number;
  /** SHA-256 hash of the active private rotating token (never stored in plaintext). */
  personTokenHash?: string | null;
  /** One-time public claim token; cleared as soon as the member claims their session. */
  claimToken?: string | null;
}

const balanceSchema = new Schema<IBalance>({
  person: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  group: { type: Schema.Types.ObjectId, ref: 'Group', required: true },
  amount: { type: Number, default: 0 },
  personTokenHash: { type: String, default: null },
  claimToken: { type: String, default: null },
});

balanceSchema.index({ person: 1, group: 1 }, { unique: true });
balanceSchema.index({ group: 1, personTokenHash: 1 });
balanceSchema.index({ group: 1, claimToken: 1 });

export const Balance = model<IBalance>('Balance', balanceSchema);
