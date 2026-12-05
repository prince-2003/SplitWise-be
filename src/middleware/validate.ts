import { Request, Response, NextFunction } from 'express';
import { z, ZodSchema } from 'zod';
import mongoose from 'mongoose';

const isHexObjectId = (val: string) =>
  /^[a-fA-F0-9]{24}$/.test(val) && mongoose.Types.ObjectId.isValid(val);

const objectIdSchema = z
  .string()
  .refine(isHexObjectId, {
    message: 'Invalid ID format.',
  });

export const validateObjectIdParams = (...paramNames: string[]) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    for (const name of paramNames) {
      const val = req.params[name];
      if (!val || !isHexObjectId(val)) {
        res.status(400).json({ message: `Invalid ${name} format.` });
        return;
      }
    }
    next();
  };
};

export const validateBody = (schema: ZodSchema) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      const path = firstIssue?.path?.join('.') || 'body';
      res.status(400).json({
        message: `${path}: ${firstIssue?.message || 'Invalid request payload.'}`,
      });
      return;
    }
    req.body = parsed.data;
    next();
  };
};

// ── Schemas ───────────────────────────────────────────────────────────────────

const ecPublicKeyJwkSchema = z.object({
  kty: z.literal('EC'),
  crv: z.literal('P-256'),
  x: z.string().min(1).max(256),
  y: z.string().min(1).max(256),
}).passthrough();

export const createUserSchema = z.object({
  name: z.string().trim().min(1, 'Name is required.').max(80),
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  publicKeyJwk: ecPublicKeyJwkSchema.optional(),
  deviceLabel: z.string().trim().max(80).optional(),
});

const GROUP_CATEGORIES = [
  'trip', 'travel', 'vacation', 'rent', 'apartment', 'house',
  'food', 'restaurant', 'groceries', 'shopping', 'party',
  'entertainment', 'utilities', 'office', 'default',
] as const;

export const createGroupSchema = z.object({
  name: z.string().trim().min(1, 'Group name is required.').max(100),
  category: z.enum(GROUP_CATEGORIES).default('default'),
  members: z
    .array(
      z.object({
        name: z.string().trim().min(1).max(80),
        email: z.string().trim().toLowerCase().email(),
      })
    )
    .min(1, 'At least one member is required.')
    .max(50),
});

export const joinGroupSchema = z.object({
  name: z.string().trim().min(1, 'Name is required.').max(80),
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  publicKeyJwk: ecPublicKeyJwkSchema,
  deviceLabel: z.string().trim().max(80).optional(),
});

export const addMemberSchema = z.object({
  member: z.object({
    name: z.string().trim().min(1, 'Member name is required.').max(80),
    email: z.string().trim().toLowerCase().email('Valid member email is required.'),
  }),
});

export const claimTokenSchema = z.object({
  claimToken: z.string().trim().min(16, 'Invalid claimToken.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

const hasAtMostTwoDecimals = (val: number) =>
  Number.isFinite(val) && Math.abs(Math.round(val * 100) - val * 100) < 1e-6;

export const expenseSchema = z.object({
  description: z.string().trim().min(1, 'Description is required.').max(200),
  amount: z
    .number()
    .min(0.01, 'Amount must be at least 0.01.')
    .max(10_000_000)
    .refine(hasAtMostTwoDecimals, { message: 'Amount must have at most 2 decimal places.' }),
  paid_by: objectIdSchema.optional(),
  expectedVersion: z.number().int().positive().optional(),
  split_details: z
    .array(
      z.object({
        id: objectIdSchema,
        share: z
          .number()
          .nonnegative('Share cannot be negative.')
          .max(10_000_000)
          .refine(hasAtMostTwoDecimals, { message: 'Share must have at most 2 decimal places.' }),
      })
    )
    .min(1, 'At least one split participant is required.'),
});

export const settlementSchema = z.object({
  to: objectIdSchema,
  amount: z
    .number()
    .min(0.01, 'Settlement amount must be at least 0.01.')
    .max(10_000_000)
    .refine(hasAtMostTwoDecimals, { message: 'Settlement amount must have at most 2 decimal places.' }),
  note: z.string().trim().max(200).optional(),
});

export const renameMeSchema = z.object({
  name: z.string().trim().min(1, 'Name is required.').max(80),
});

export const completeDeviceLinkSchema = z.object({
  linkToken: z.string().trim().min(16, 'Invalid linkToken.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

export const deviceAuthRequestSchema = z.object({
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

export const accountLinkCompleteSchema = z.object({
  accountLinkToken: z.string().trim().min(16, 'Invalid accountLinkToken.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

export const respondDeviceApprovalSchema = z.object({
  action: z.enum(['approve', 'deny']),
});

export const unlockInvitedSchema = z.object({
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

export const transferOwnerSchema = z.object({
  newOwnerId: objectIdSchema,
});

export const directGroupSchema = z.object({
  friendId: objectIdSchema,
});
