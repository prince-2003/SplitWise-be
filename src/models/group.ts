import { Schema, model, Document, Types } from 'mongoose';
import { randomUUID } from 'crypto';
import { newGroupInviteExpiry } from '../utils/inviteExpiry';

export const GROUP_CATEGORIES = [
  'trip', 'travel', 'vacation', 'rent', 'apartment', 'house',
  'food', 'restaurant', 'groceries', 'shopping', 'party',
  'entertainment', 'utilities', 'office', 'default',
] as const;

export interface IGroup extends Document {
  name: string;
  category: (typeof GROUP_CATEGORIES)[number];
  members: Types.ObjectId[];
  owner?: Types.ObjectId;
  groupSecret: string; // shared secret embedded in the invite link
  /** When the invite secret stops being accepted; absent on legacy groups (lazily stamped). */
  groupSecretExpiresAt?: Date | null;
  directPairKey?: string;
  /** Set when a 1:1 ledger was converted into a normal group by adding a third person. */
  convertedFromDirectAt?: Date | null;
  archivedAt?: Date | null;
  archivedBy?: Types.ObjectId | null;
  kittyEnabled?: boolean;
  kittyHolder?: Types.ObjectId | null;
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
    enum: GROUP_CATEGORIES,
    default: 'default'
  },
  groupSecret: {
    type: String,
    required: true,
    select: false,
    default: () => randomUUID(), // auto-generated, never changes unless rotated
  },
  groupSecretExpiresAt: {
    type: Date,
    default: () => newGroupInviteExpiry(),
  },
  directPairKey: {
    type: String,
    index: { unique: true, sparse: true },
  },
  convertedFromDirectAt: {
    type: Date,
  },
  archivedAt: {
    type: Date,
    default: null,
  },
  archivedBy: {
    type: Schema.Types.ObjectId,
    ref: 'Person',
    default: null,
  },
  kittyEnabled: {
    type: Boolean,
    default: false,
  },
  kittyHolder: {
    type: Schema.Types.ObjectId,
    ref: 'Person',
    default: null,
  },
}, {
  timestamps: true
});

groupSchema.index({ members: 1 });

export const Group = model<IGroup>('Group', groupSchema);