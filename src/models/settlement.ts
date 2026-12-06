import { Schema, model, Document, Types } from 'mongoose';

export interface ISettlement extends Document {
  group: Types.ObjectId;
  from: Types.ObjectId;  // person who paid
  to: Types.ObjectId;    // person who received
  amount: number;
  amountPaise?: number;
  note?: string;
  settledAt: Date;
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
  settledAt: { type: Date, default: Date.now }
}, {
  timestamps: true
});

settlementSchema.index({ group: 1, settledAt: -1 });

export const Settlement = model<ISettlement>('Settlement', settlementSchema);
