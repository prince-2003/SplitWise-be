import { Schema, model, Document } from 'mongoose';

export interface IPersonPublicKey {
  kid: string;
  jwk: Record<string, any>;
  label: string;
  addedAt: Date | string;
}

export interface IPerson extends Document {
  email: string;
  name: string;
  /** Account-trusted ECDSA P-256 public keys (max 5). */
  publicKeys?: IPersonPublicKey[];
}

const personSchema = new Schema<IPerson>({
  email: {
    type: String,
    required: [true, 'Email is required.'],
    unique: true,
    trim: true,
    lowercase: true,
    match: [/.+\@.+\..+/, 'Please fill a valid email address']
  },
  name: {
    type: String,
    required: [true, 'Name is required.'],
    trim: true
  },
  publicKeys: {
    type: [Schema.Types.Mixed],
    default: []
  }
}, {
  timestamps: true
});

export const Person = model<IPerson>('Person', personSchema);