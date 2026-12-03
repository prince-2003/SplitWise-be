import { Schema, model, Document, Types } from 'mongoose';

export interface IIdempotencyRecord extends Document {
  key: string;
  group: Types.ObjectId | null;
  person: Types.ObjectId;
  method?: string;
  path?: string;
  bodyHash?: string;
  statusCode: number;
  responseBody: any;
  createdAt: Date;
}

const idempotencySchema = new Schema<IIdempotencyRecord>({
  key: { type: String, required: true },
  group: { type: Schema.Types.ObjectId, ref: 'Group', required: false, default: null },
  person: { type: Schema.Types.ObjectId, ref: 'Person', required: true },
  method: { type: String },
  path: { type: String },
  bodyHash: { type: String },
  statusCode: { type: Number, required: true },
  responseBody: { type: Schema.Types.Mixed, default: null },
  createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 7 }, // 7-day TTL
});

idempotencySchema.index({ key: 1, group: 1, person: 1 }, { unique: true });

export const IdempotencyRecord = model<IIdempotencyRecord>(
  'IdempotencyRecord',
  idempotencySchema
);
