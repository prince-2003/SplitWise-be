import { Schema, model, Document } from 'mongoose';

export interface IPerson extends Document {
  email: string;
  name: string;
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
  }
}, {
  timestamps: true
});

export const Person = model<IPerson>('Person', personSchema);