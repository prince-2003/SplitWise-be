import { Schema, model, Document, Types } from 'mongoose';
import { IPerson } from './user';
import { ref } from 'process';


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
  }]
}, {
  timestamps: true
});

export const Expense = model<IExpense>('Expense', expenseSchema);