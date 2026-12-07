import { Schema, model, Document, Types } from 'mongoose';

/**
 * Settlement lifecycle.
 * - pending:   recorded by the debtor (`from`); balances untouched until the creditor (`to`) confirms.
 * - confirmed: balances applied (creditor confirmed, or the creditor recorded the payment themselves).
 *              Legacy documents without a status are treated as confirmed.
 * - rejected:  creditor rejected a pending settlement; balances untouched.
 * - cancelled: debtor withdrew a pending settlement; balances untouched.
 * - voided:    a confirmed settlement that was reversed; balances were reverted. Kept as a tombstone.
 */
export const SETTLEMENT_STATUSES = ['pending', 'confirmed', 'rejected', 'cancelled', 'voided'] as const;
export type SettlementStatus = (typeof SETTLEMENT_STATUSES)[number];

/** Legacy settlement documents (pre-confirmation flow) have no status and were applied immediately. */
export const readSettlementStatus = (doc: { status?: string | null } | null | undefined): SettlementStatus =>
  (doc?.status as SettlementStatus | undefined) ?? 'confirmed';

export interface ISettlement extends Document {
  group: Types.ObjectId;
  from: Types.ObjectId;  // person who paid
  to: Types.ObjectId;    // person who received
  amount: number;
  amountPaise?: number;
  note?: string;
  settledAt: Date;
  status?: SettlementStatus;
  recordedBy?: Types.ObjectId;
  confirmedAt?: Date | null;
  respondedBy?: Types.ObjectId | null;
  respondedAt?: Date | null;
  rejectionReason?: string | null;
  voidedAt?: Date | null;
  voidedBy?: Types.ObjectId | null;
}

const settlementSchema = new Schema<ISettlement>({
  group: { type: Schema.Types.ObjectId, ref: 'Group', required: true },
  from: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  to: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  amount: { type: Number, required: true, min: 0 },
  amountPaise: {
    type: Number,
    validate: {
      validator: Number.isInteger,
      message: 'amountPaise must be an integer.',
    },
  },
  note: { type: String, trim: true },
  settledAt: { type: Date, default: Date.now },
  status: { type: String, enum: SETTLEMENT_STATUSES, default: 'confirmed' },
  recordedBy: { type: Schema.Types.ObjectId, ref: 'Person' },
  confirmedAt: { type: Date, default: null },
  respondedBy: { type: Schema.Types.ObjectId, ref: 'Person', default: null },
  respondedAt: { type: Date, default: null },
  rejectionReason: { type: String, trim: true, maxlength: 200, default: null },
  voidedAt: { type: Date, default: null },
  voidedBy: { type: Schema.Types.ObjectId, ref: 'Person', default: null },
}, {
  timestamps: true
});

settlementSchema.index({ group: 1, settledAt: -1 });
// Pending-total lookups when validating a new pending settlement (debtor -> creditor).
settlementSchema.index({ group: 1, from: 1, to: 1, status: 1 });

export const Settlement = model<ISettlement>('Settlement', settlementSchema);
