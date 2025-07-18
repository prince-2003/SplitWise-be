import { Schema, model, Document, Types } from 'mongoose';

export interface IBalance extends Document {
  person: Types.ObjectId;
  group: Types.ObjectId;
  amount: number; 
}

const balanceSchema = new Schema<IBalance>({
  person: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  group: { type: Schema.Types.ObjectId, ref: 'Group', required: true },
  amount: { type: Number, default: 0 }
});

balanceSchema.index({ person: 1, group: 1 }, { unique: true });

export const Balance = model<IBalance>('Balance', balanceSchema);