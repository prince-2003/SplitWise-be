import { Schema, model, Document, Types } from 'mongoose';

/** In-app notices about expenses and payments share this collection (inbox, read state, 30-day expiry) with payment reminders. */
export const NOTICE_KINDS = ['expense_added', 'expense_edited', 'expense_deleted', 'payment_voided'] as const;
export type NoticeKind = (typeof NOTICE_KINDS)[number];

export interface INudge extends Document {
  /** Absent on payment reminders. */
  kind?: NoticeKind;
  expenseId?: Types.ObjectId;
  expenseTitle?: string;
  group: Types.ObjectId;
  from: Types.ObjectId;
  to: Types.ObjectId;
  amount: number;
  amountPaise: number;
  message?: string;
  readAt?: Date | null;
  createdAt: Date;
}

const nudgeSchema = new Schema<INudge>({
  kind: {
    type: String,
    enum: NOTICE_KINDS,
  },
  expenseId: {
    type: Schema.Types.ObjectId,
    ref: 'Expense',
  },
  expenseTitle: {
    type: String,
  },
  group: {
    type: Schema.Types.ObjectId,
    ref: 'Group',
    required: true,
  },
  from: {
    type: Schema.Types.ObjectId,
    ref: 'Person',
    required: true,
  },
  to: {
    type: Schema.Types.ObjectId,
    ref: 'Person',
    required: true,
  },
  amount: {
    type: Number,
    required: true,
    min: 0,
  },
  amountPaise: {
    type: Number,
    required: true,
    validate: {
      validator: Number.isInteger,
      message: 'amountPaise must be an integer.',
    },
  },
  message: {
    type: String,
    trim: true,
    maxlength: 200,
  },
  readAt: {
    type: Date,
    default: null,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

nudgeSchema.index({ createdAt: 1 }, { expireAfterSeconds: 2592000 }); // 30-day TTL
nudgeSchema.index({ group: 1, from: 1, to: 1, createdAt: -1 });
nudgeSchema.index({ to: 1, createdAt: -1 });

export const Nudge = model<INudge>('Nudge', nudgeSchema);
