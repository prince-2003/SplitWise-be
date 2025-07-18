import { Schema, model, Document, Types } from 'mongoose';
import { IPerson } from './user';


interface ISplitDetail {
  person: Types.ObjectId | IPerson; 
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
  split_details: [{
    person: {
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