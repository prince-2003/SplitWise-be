import { Schema, model, Document, Types } from 'mongoose';


export interface ISplitDetail {
  id: Types.ObjectId;
  share: number;
}


export interface IExpense extends Document {
  description: string;
  amount: number;
  paid_by: Types.ObjectId;
  group: Types.ObjectId;
  split_details: ISplitDetail[];
  version: number;
  deletedAt?: Date | null;
  deletedBy?: Types.ObjectId | null;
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
    paid_by: {
        type: Schema.Types.ObjectId,
        ref: 'Person',
        required: true
    },
  split_details: [{
    id: {
      type: Schema.Types.ObjectId,
      ref: 'Person',
      required: true
    },
    share: {
      type: Number,
      required: true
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
  }
}, {
  timestamps: true
});

expenseSchema.index({ group: 1, deletedAt: 1, createdAt: -1 });

export const Expense = model<IExpense>('Expense', expenseSchema);