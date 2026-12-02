import { Schema, model, Document, Types } from 'mongoose';
import { randomUUID } from 'crypto';

export interface IGroup extends Document {
  name: string;
  category: 'trip' | 'travel' | 'vacation' | 'rent' | 'apartment' | 'house' | 'food' | 'restaurant' | 'groceries' | 'shopping' | 'party' | 'entertainment' | 'utilities' | 'office' | 'default';
  members: Types.ObjectId[];
  owner?: Types.ObjectId;
  groupSecret: string; // shared secret embedded in the invite link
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
  owner: {
    type: Schema.Types.ObjectId,
    ref: 'Person'
  },
  category: {
    type: String,
    enum: ['trip', 'travel', 'vacation', 'rent', 'apartment', 'house', 'food', 'restaurant', 'groceries', 'shopping', 'party', 'entertainment', 'utilities', 'office', 'default'],
    default: 'default'
  },
  groupSecret: {
    type: String,
    required: true,
    select: false,
    default: () => randomUUID(), // auto-generated, never changes unless rotated
  }
}, {
  timestamps: true
});

groupSchema.index({ members: 1 });

export const Group = model<IGroup>('Group', groupSchema);