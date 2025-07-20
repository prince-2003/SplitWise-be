import { Schema, model, Document, Types } from 'mongoose';

export interface IGroup extends Document {
  name: string;
  category: 'trip' | 'travel' | 'vacation' | 'rent' | 'apartment' | 'house' | 'food' | 'restaurant' | 'groceries' | 'shopping' | 'party' | 'entertainment' | 'utilities' | 'office' | 'default';
  members: Types.ObjectId[];
  
}

const groupSchema = new Schema<IGroup>({
  name: {
    type: String,
    required: true,
    trim: true
  },
  members: [{
    type: Schema.Types.ObjectId,
    ref: 'Person'
  }],
  category: {
    type: String,
    enum: ['trip', 'travel', 'vacation', 'rent', 'apartment', 'house', 'food', 'restaurant', 'groceries', 'shopping', 'party', 'entertainment', 'utilities', 'office', 'default'],
    default: 'default'
  }
}, {
  timestamps: true
});

export const Group = model<IGroup>('Group', groupSchema);