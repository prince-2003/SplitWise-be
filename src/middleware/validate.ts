import { Request, Response, NextFunction } from 'express';
import { z, ZodSchema } from 'zod';
import mongoose from 'mongoose';
import { isValidPushEndpointUrl } from '@/utils/webPush';
import {
  EXPENSE_CATEGORIES,
  EXPENSE_KINDS,
  EXPENSE_SOURCES,
} from '@/models/expenses';
import { GROUP_CATEGORIES } from '@/models/group';
import {
  TEMPLATE_CADENCES,
  TEMPLATE_SPLIT_METHODS,
} from '@/models/recurringTemplate';
import { parseExpenseDate } from '@/utils/dates';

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

const emailProofTokenSchema = z.string().trim().min(20, 'Invalid emailProofToken.').max(200);

const removeKidSchema = z.string().regex(/^[0-9a-f]{16}$/, 'Choose a device to remove.').optional();

/** For sign-ins that may find the account full. Older clients send neither field. */
export const deviceChoiceShape = {
  /** This client can show the list of devices (409) and send `removeKid`. */
  canChooseDevice: z.boolean().optional(),
  removeKid: removeKidSchema,
};

/** Without `canChooseDevice` the least recently used device goes, so older clients still get in. */
export const deviceChoiceOf = (body: { canChooseDevice?: boolean; removeKid?: string }) => ({
  mustChoose: body.canChooseDevice === true,
  removeKid: body.removeKid,
});

export const createUserSchema = z.object({
  ...deviceChoiceShape,
  name: z.string().trim().min(1, 'Name is required.').max(80),
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  publicKeyJwk: ecPublicKeyJwkSchema.optional(),
  deviceLabel: z.string().trim().max(80).optional(),
  acceptedTermsVersion: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, 'acceptedTermsVersion must be YYYY-MM-DD.')
    .optional(),
  /** From POST /users/email-code/verify (purpose sign_in); required to bind a key to an account. */
  emailProofToken: emailProofTokenSchema.optional(),
  /** Consent to sign out every other device of an unverified account (after a 409). */
  replaceExistingDevices: z.boolean().optional(),
});

const emailCodePurposeSchema = z.enum(['sign_in', 'verify_email', 'group_recovery']).default('sign_in');

export const emailCodeRequestSchema = z.object({
  email: z.string().trim().toLowerCase().email('Valid email is required.').max(254),
  purpose: emailCodePurposeSchema,
});

export const emailCodeVerifySchema = z.object({
  email: z.string().trim().toLowerCase().email('Valid email is required.').max(254),
  purpose: emailCodePurposeSchema,
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code from the email.'),
});

export const verifyMyEmailSchema = z.object({
  emailProofToken: emailProofTokenSchema,
});

const emailSchema = z.string().trim().toLowerCase().email('Valid email is required.').max(254);
const emailCodeSchema = z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code from the email.');

export const recoveryEmailSchema = z.object({
  email: emailSchema,
  /** Needed when it replaces a recovery email; older clients do not send it and are told to reload. */
  emailProofToken: emailProofTokenSchema.optional(),
});
export const confirmRecoveryEmailSchema = recoveryEmailSchema.extend({ code: emailCodeSchema });

export const removeRecoveryEmailSchema = z
  .object({ emailProofToken: emailProofTokenSchema.optional() })
  .optional();

export const changeCodeSchema = z.object({
  action: z.enum(['change_recovery', 'delete_account', 'add_passkey', 'new_backup_codes']),
  inbox: z.enum(['main', 'recovery']),
});
export const changeCodeVerifySchema = changeCodeSchema.extend({ code: emailCodeSchema });

export const passkeyAssertionSchema = z
  .object({
    id: z.string().min(1),
    rawId: z.string().min(1),
    response: z
      .object({
        clientDataJSON: z.string().min(1),
        authenticatorData: z.string().min(1),
        signature: z.string().min(1),
      })
      .passthrough(),
    type: z.string().min(1),
  })
  .passthrough();

/** One of the two is needed for another passkey or new backup codes; older clients send no body. */
export const ownerProofSchema = z
  .object({
    emailProofToken: emailProofTokenSchema.optional(),
    passkeyProof: z
      .object({ challengeId: z.string().trim().min(1), assertion: passkeyAssertionSchema })
      .optional(),
  })
  .optional();

/** Signing in with the recovery email; `email` is the main one and only names the account. */
export const recoverySignInRequestSchema = z.object({
  email: emailSchema,
  recoveryEmail: emailSchema,
});
export const recoverySignInVerifySchema = recoverySignInRequestSchema.extend({ code: emailCodeSchema });
export const recoverySignInSchema = recoverySignInRequestSchema.extend({
  ...deviceChoiceShape,
  recoveryProofToken: emailProofTokenSchema,
  publicKeyJwk: ecPublicKeyJwkSchema,
  deviceLabel: z.string().trim().max(80).optional(),
});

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
  ...deviceChoiceShape,
  claimToken: z.string().trim().min(16, 'Invalid claimToken.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
  /** Proof of the invitee's inbox (purpose sign_in); see claimMemberToken. */
  emailProofToken: emailProofTokenSchema.optional(),
  replaceExistingDevices: z.boolean().optional(),
});

export const claimPreviewSchema = z.object({
  claimToken: z.string().trim().min(16, 'Invalid claimToken.').max(200),
});

const hasAtMostTwoDecimals = (val: number) =>
  Number.isFinite(val) && Math.abs(Math.round(val * 100) - val * 100) < 1e-6;

/** Every route that stores splits uses this. A person listed twice is charged twice but shown once. */
const splitDetailsSchema = z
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
  .min(1, 'At least one split participant is required.')
  .max(50)
  .refine((splits) => new Set(splits.map((s) => s.id.toLowerCase())).size === splits.length, {
    message: 'Each person can only be in the split once.',
  });

export const expenseSchema = z.object({
  description: z.string().trim().min(1, 'Description is required.').max(200),
  amount: z
    .number()
    .min(0.01, 'Amount must be at least 0.01.')
    .max(10_000_000)
    .refine(hasAtMostTwoDecimals, { message: 'Amount must have at most 2 decimal places.' }),
  paid_by: objectIdSchema.optional(),
  category: z.enum(EXPENSE_CATEGORIES).optional(),
  kind: z.enum(EXPENSE_KINDS).optional(),
  source: z.enum(EXPENSE_SOURCES).optional(),
  expenseDate: z
    .string()
    .trim()
    .regex(/^\d{4}-\d{2}-\d{2}/, 'Valid date required.')
    .refine((val) => {
      try {
        parseExpenseDate(val);
        return true;
      } catch {
        return false;
      }
    }, 'Expense date must be valid and cannot be more than 2 days in the future.')
    .optional(),
  notes: z.string().trim().max(500, 'Notes cannot exceed 500 characters.').optional(),
  expectedVersion: z.number().int().positive().optional(),
  split_details: splitDetailsSchema,
});

export const disputeExpenseSchema = z.preprocess(
  (val) => val ?? {},
  z.object({
    reason: z.string().trim().max(200, 'Dispute reason cannot exceed 200 characters.').optional(),
  })
);

export const confirmExpenseSchema = z.preprocess(
  (val) => val ?? {},
  z.object({
    expectedVersion: z.number().int().positive().optional(),
  })
);

export const rejectExpenseSchema = z.preprocess(
  (val) => val ?? {},
  z.object({
    reason: z.string().trim().max(200, 'Reason cannot exceed 200 characters.').optional(),
    expectedVersion: z.number().int().positive().optional(),
  })
);

export const updateGroupSchema = z
  .object({
    name: z.string().trim().min(1, 'Group name is required.').max(100).optional(),
    category: z.enum(GROUP_CATEGORIES).optional(),
    kittyEnabled: z.boolean().optional(),
    kittyHolder: objectIdSchema.nullable().optional(),
  })
  .refine(
    (data) =>
      data.name !== undefined ||
      data.category !== undefined ||
      data.kittyEnabled !== undefined ||
      data.kittyHolder !== undefined,
    {
      message: 'At least one field (name, category, kittyEnabled, or kittyHolder) is required.',
    }
  );

export const archiveGroupSchema = z.object({
  archived: z.boolean(),
});

export const updateUpiSchema = z.object({
  upiId: z
    .union([z.string(), z.null()])
    .transform((v) => (v === null ? '' : v.trim()))
    .refine((v) => v.length <= 100, 'UPI ID cannot exceed 100 characters.')
    .refine(
      (v) => v === '' || /^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}$/.test(v),
      'Valid UPI ID required'
    ),
});

export const settlementSchema = z.object({
  to: objectIdSchema,
  amount: z
    .number()
    .min(0.01, 'Settlement amount must be at least 0.01.')
    .max(10_000_000)
    .refine(hasAtMostTwoDecimals, { message: 'Settlement amount must have at most 2 decimal places.' }),
  note: z.string().trim().max(200).optional(),
  // Optional: only valid when the caller is `to` (creditor recording a payment received).
  // Omitted → the caller is the debtor and the settlement is created pending.
  from: objectIdSchema.optional(),
});

export const rejectSettlementSchema = z
  .object({
    reason: z.string().trim().max(200).optional(),
  })
  .default({});

export const renameMeSchema = z.object({
  name: z.string().trim().min(1, 'Name is required.').max(80),
});

export const completeDeviceLinkSchema = z.object({
  ...deviceChoiceShape,
  linkToken: z.string().trim().min(16, 'Invalid linkToken.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
  /** Proof of the member's inbox (purpose group_recovery); only for links the group owner made. */
  emailProofToken: emailProofTokenSchema.optional(),
});

export const deviceAuthRequestSchema = z.object({
  email: z.string().trim().toLowerCase().email('Valid email is required.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

export const accountLinkCompleteSchema = z.object({
  ...deviceChoiceShape,
  accountLinkToken: z.string().trim().min(16, 'Invalid accountLinkToken.'),
  deviceLabel: z.string().trim().max(80).optional(),
  publicKeyJwk: ecPublicKeyJwkSchema,
});

export const respondDeviceApprovalSchema = z
  .object({
    action: z.enum(['approve', 'deny']),
    code: z
      .string()
      .trim()
      .regex(/^\d{6}$/, 'Enter the 6-digit code shown on the new device.')
      .optional(),
    /** The device to remove when the account is full; removed in the same step as the approval. */
    removeKid: removeKidSchema,
  })
  .superRefine((val, ctx) => {
    if (val.action === 'deny' && val.removeKid) {
      ctx.addIssue({
        code: 'custom',
        path: ['removeKid'],
        message: 'A device can only be removed when approving.',
      });
    }
    if (val.action === 'approve' && !val.code) {
      ctx.addIssue({
        code: 'custom',
        path: ['code'],
        message: 'Enter the 6-digit code shown on the new device.',
      });
    }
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
  friendEmail: z.string().trim().toLowerCase().email('Valid email is required.').optional(),
});

export const createNudgeSchema = z.object({
  to: objectIdSchema,
  message: z.string().trim().max(200, 'Message cannot exceed 200 characters.').optional(),
});

export const pushSubscribeSchema = z.object({
  endpoint: z
    .string()
    .trim()
    .url('Valid push endpoint URL is required.')
    .max(2048)
    .refine(
      (val) => isValidPushEndpointUrl(val),
      'Push endpoint must be a valid public HTTPS URL.'
    ),
  keys: z.object({
    p256dh: z.string().trim().min(16, 'Valid p256dh key is required.').max(512),
    auth: z.string().trim().min(8, 'Valid auth key is required.').max(256),
  }),
  deviceLabel: z.string().trim().max(80).optional(),
});

export const pushUnsubscribeSchema = z.object({
  endpoint: z.string().trim().url('Valid push endpoint URL is required.').max(2048),
});

export const createTemplateSchema = z.object({
  title: z.string().trim().min(1, 'Title is required.').max(200),
  amount: z
    .number()
    .min(0.01, 'Amount must be at least 0.01.')
    .max(10_000_000)
    .refine(hasAtMostTwoDecimals, { message: 'Amount must have at most 2 decimal places.' }),
  category: z.enum(EXPENSE_CATEGORIES).optional(),
  notes: z.string().trim().max(500, 'Notes cannot exceed 500 characters.').optional(),
  splitMethod: z.enum(TEMPLATE_SPLIT_METHODS),
  split_details: splitDetailsSchema,
  cadence: z.enum(TEMPLATE_CADENCES),
  dayOfMonth: z.number().int().min(1).max(28).default(1),
  nextDueDate: z.string().trim().min(1).optional(),
});

export const updateTemplateSchema = z.object({
  action: z.enum(['advance', 'pause', 'resume']),
});

export const deleteAccountSchema = z.object({
  confirmEmail: z
    .string()
    .trim()
    .min(1, 'Please enter your exact account email to confirm deletion.'),
  confirmUnsettled: z.boolean().optional(),
  emailProofToken: emailProofTokenSchema.optional(),
});
