import { Schema, model, Document, Types } from 'mongoose';
import { EXPENSE_CATEGORIES } from '@/models/expenses';

export const TEMPLATE_SPLIT_METHODS = [
  'equal',
  'exact',
  'percentage',
  'shares',
] as const;

export const TEMPLATE_CADENCES = ['weekly', 'monthly'] as const;

export interface ITemplateSplitDetail {
  id: Types.ObjectId;
  share: number;
  sharePaise?: number;
}

export interface IRecurringTemplate extends Document {
  group: Types.ObjectId;
  createdBy: Types.ObjectId;
  title: string;
  amount: number;
  amountPaise: number;
  category: (typeof EXPENSE_CATEGORIES)[number];
  notes?: string;
  splitMethod: (typeof TEMPLATE_SPLIT_METHODS)[number];
  split_details: ITemplateSplitDetail[];
  cadence: (typeof TEMPLATE_CADENCES)[number];
  dayOfMonth: number;
  nextDueDate: Date;
  paused: boolean;
}

const recurringTemplateSchema = new Schema<IRecurringTemplate>(
  {
    group: {
      type: Schema.Types.ObjectId,
      ref: 'Group',
      required: true,
    },
    createdBy: {
      type: Schema.Types.ObjectId,
      ref: 'Person',
      required: true,
    },
    title: {
      type: String,
      required: true,
      trim: true,
      maxlength: 200,
    },
    amount: {
      type: Number,
      required: true,
      min: 0.01,
    },
    amountPaise: {
      type: Number,
      required: true,
      validate: {
        validator: Number.isInteger,
        message: 'amountPaise must be an integer.',
      },
    },
    category: {
      type: String,
      enum: EXPENSE_CATEGORIES,
      default: 'other',
    },
    notes: {
      type: String,
      trim: true,
      maxlength: 500,
    },
    splitMethod: {
      type: String,
      enum: TEMPLATE_SPLIT_METHODS,
      required: true,
    },
    split_details: [
      {
        _id: false,
        id: {
          type: Schema.Types.ObjectId,
          ref: 'Person',
          required: true,
        },
        share: {
          type: Number,
          required: true,
          min: 0,
        },
        sharePaise: {
          type: Number,
          validate: {
            validator: (v: unknown) => v === undefined || Number.isInteger(v),
            message: 'sharePaise must be an integer.',
          },
        },
      },
    ],
    cadence: {
      type: String,
      enum: TEMPLATE_CADENCES,
      required: true,
    },
    dayOfMonth: {
      type: Number,
      min: 1,
      max: 28,
      default: 1,
      validate: {
        validator: Number.isInteger,
        message: 'dayOfMonth must be an integer between 1 and 28.',
      },
    },
    nextDueDate: {
      type: Date,
      required: true,
    },
    paused: {
      type: Boolean,
      default: false,
    },
  },
  {
    timestamps: true,
  }
);

recurringTemplateSchema.index({ group: 1, nextDueDate: 1 });

export const RecurringTemplate = model<IRecurringTemplate>(
  'RecurringTemplate',
  recurringTemplateSchema
);
