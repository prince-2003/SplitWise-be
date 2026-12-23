import { Schema, model, Document, Types } from 'mongoose';


export const EXPENSE_CATEGORIES = [
  'groceries',
  'utilities',
  'food',
  'transport',
  'stay',
  'entertainment',
  'other',
] as const;

export const EXPENSE_KINDS = [
  'standard',
  'kitty_topup',
  'kitty_refund',
] as const;

export const EXPENSE_SOURCES = ['personal', 'kitty'] as const;

/**
 * Lifecycle of an expense with respect to balances:
 * - active: counts toward balances (legacy docs without a status are active).
 * - pending: names a payer other than the person who wrote it; waits for every named payer to
 *   confirm before it touches balances.
 * - rejected: a named payer declined it; never affects balances (creator may edit or delete it).
 */
export const EXPENSE_STATUSES = ['active', 'pending', 'rejected'] as const;
export type ExpenseStatus = (typeof EXPENSE_STATUSES)[number];

export interface IExpenseDispute {
  person: Types.ObjectId;
  reason?: string;
  createdAt: Date;
}

export interface ISplitDetail {
  id: Types.ObjectId;
  share: number;
  sharePaise?: number;
}


export interface IExpense extends Document {
  createdAt?: Date;
  description: string;
  amount: number;
  amountPaise?: number;
  paid_by: Types.ObjectId;
  created_by?: Types.ObjectId | null;
  last_edited_by?: Types.ObjectId | null;
  last_edited_at?: Date | null;
  category?: (typeof EXPENSE_CATEGORIES)[number];
  kind?: (typeof EXPENSE_KINDS)[number];
  source?: (typeof EXPENSE_SOURCES)[number];
  expenseDate?: Date | null;
  notes?: string;
  disputes?: IExpenseDispute[];
  group: Types.ObjectId;
  split_details: ISplitDetail[];
  version: number;
  deletedAt?: Date | null;
  deletedBy?: Types.ObjectId | null;
  status?: ExpenseStatus;
  pendingPayerIds?: Types.ObjectId[];
  rejectedBy?: Types.ObjectId | null;
  rejectedReason?: string | null;
  rejectedAt?: Date | null;
}

const expenseSchema = new Schema<IExpense>({
 
  group: {
    type: Schema.Types.ObjectId,
    ref: 'Group',
    required: true
  },
    description: {
        type: String,
        required: true,
        trim: true
    },
    amount: {
        type: Number,
        required: true,
        min: 0
    },
    amountPaise: {
        type: Number,
        validate: {
          validator: Number.isInteger,
          message: 'amountPaise must be an integer.'
        }
    },
    paid_by: {
        type: Schema.Types.ObjectId,
        ref: 'Person',
        required: true
    },
    created_by: {
        type: Schema.Types.ObjectId,
        ref: 'Person',
        default: null
    },
    last_edited_by: {
        type: Schema.Types.ObjectId,
        ref: 'Person',
        default: null
    },
    last_edited_at: {
        type: Date,
        default: null
    },
    category: {
        type: String,
        enum: EXPENSE_CATEGORIES,
        default: 'other'
    },
    kind: {
        type: String,
        enum: EXPENSE_KINDS,
        default: 'standard'
    },
    source: {
        type: String,
        enum: EXPENSE_SOURCES,
        default: 'personal'
    },
    expenseDate: {
        type: Date,
        default: null
    },
    notes: {
        type: String,
        trim: true,
        maxlength: 500
    },
    disputes: [{
      _id: false,
      person: {
        type: Schema.Types.ObjectId,
        ref: 'Person',
        required: true
      },
      reason: {
        type: String,
        trim: true,
        maxlength: 200
      },
      createdAt: {
        type: Date,
        default: Date.now
      }
    }],
  split_details: [{
    id: {
      type: Schema.Types.ObjectId,
      ref: 'Person',
      required: true
    },
    share: {
      type: Number,
      required: true
    },
    sharePaise: {
      type: Number,
      validate: {
        validator: Number.isInteger,
        message: 'sharePaise must be an integer.'
      }
    }
  }],
  version: {
    type: Number,
    default: 1
  },
  deletedAt: {
    type: Date,
    default: null
  },
  deletedBy: {
    type: Schema.Types.ObjectId,
    ref: 'Person',
    default: null
  },
  status: {
    type: String,
    enum: EXPENSE_STATUSES,
    default: 'active'
  },
  pendingPayerIds: [{
    type: Schema.Types.ObjectId,
    ref: 'Person'
  }],
  rejectedBy: {
    type: Schema.Types.ObjectId,
    ref: 'Person',
    default: null
  },
  rejectedReason: {
    type: String,
    trim: true,
    maxlength: 200,
    default: null
  },
  rejectedAt: {
    type: Date,
    default: null
  }
}, {
  timestamps: true
});

expenseSchema.index({ group: 1, deletedAt: 1, createdAt: -1 });

export const Expense = model<IExpense>('Expense', expenseSchema);