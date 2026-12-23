import dns from 'dns';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { Expense } from '@/models/expenses';
import { Settlement } from '@/models/settlement';
import { logger } from '@/utils/logger';
import { toPaise } from '@/utils/money';

const backfillLogger = logger.child({ component: 'backfillPaise' });

export interface BackfillPaiseResult {
  expensesUpdated: number;
  balancesUpdated: number;
  settlementsUpdated: number;
}

/**
 * Idempotently backfills integer `amountPaise` (and `split_details[].sharePaise` on Expenses)
 * for legacy documents where `amountPaise` does not yet exist.
 */
export async function backfillPaise(options?: {
  batchSize?: number;
  dryRun?: boolean;
}): Promise<BackfillPaiseResult> {
  const batchSize = Math.max(1, options?.batchSize ?? 500);
  const dryRun = Boolean(options?.dryRun);

  let expensesUpdated = 0;
  let balancesUpdated = 0;
  let settlementsUpdated = 0;

  // 1. Expenses
  let lastExpenseId: mongoose.Types.ObjectId | null = null;
  while (true) {
    const filter: Record<string, unknown> = { amountPaise: { $exists: false } };
    if (lastExpenseId) {
      filter._id = { $gt: lastExpenseId };
    }
    const docs = await Expense.find(filter)
      .sort({ _id: 1 })
      .limit(batchSize)
      .lean();
    if (!docs || docs.length === 0) break;
    lastExpenseId = docs[docs.length - 1]._id;

    const ops = docs.map((doc) => {
      const amountPaise = toPaise(doc.amount ?? 0);
      const splitDetails = Array.isArray(doc.split_details)
        ? doc.split_details.map((s) => ({
            ...s,
            sharePaise:
              typeof s.sharePaise === 'number' && Number.isInteger(s.sharePaise)
                ? s.sharePaise
                : toPaise(s.share ?? 0),
          }))
        : [];
      return {
        updateOne: {
          filter: { _id: doc._id, amountPaise: { $exists: false } },
          update: {
            $set: {
              amountPaise,
              split_details: splitDetails,
            },
          },
        },
      };
    });

    if (!dryRun && ops.length > 0) {
      await Expense.bulkWrite(ops);
    }
    expensesUpdated += ops.length;
    if (docs.length < batchSize) break;
  }

  // 2. Balances
  let lastBalanceId: mongoose.Types.ObjectId | null = null;
  while (true) {
    const filter: Record<string, unknown> = { amountPaise: { $exists: false } };
    if (lastBalanceId) {
      filter._id = { $gt: lastBalanceId };
    }
    const docs = await Balance.find(filter)
      .sort({ _id: 1 })
      .limit(batchSize)
      .lean();
    if (!docs || docs.length === 0) break;
    lastBalanceId = docs[docs.length - 1]._id;

    const ops = docs.map((doc) => ({
      updateOne: {
        filter: { _id: doc._id, amountPaise: { $exists: false } },
        update: { $set: { amountPaise: toPaise(doc.amount ?? 0) } },
      },
    }));

    if (!dryRun && ops.length > 0) {
      await Balance.bulkWrite(ops);
    }
    balancesUpdated += ops.length;
    if (docs.length < batchSize) break;
  }

  // 3. Settlements
  let lastSettlementId: mongoose.Types.ObjectId | null = null;
  while (true) {
    const filter: Record<string, unknown> = { amountPaise: { $exists: false } };
    if (lastSettlementId) {
      filter._id = { $gt: lastSettlementId };
    }
    const docs = await Settlement.find(filter)
      .sort({ _id: 1 })
      .limit(batchSize)
      .lean();
    if (!docs || docs.length === 0) break;
    lastSettlementId = docs[docs.length - 1]._id;

    const ops = docs.map((doc) => ({
      updateOne: {
        filter: { _id: doc._id, amountPaise: { $exists: false } },
        update: { $set: { amountPaise: toPaise(doc.amount ?? 0) } },
      },
    }));

    if (!dryRun && ops.length > 0) {
      await Settlement.bulkWrite(ops);
    }
    settlementsUpdated += ops.length;
    if (docs.length < batchSize) break;
  }

  backfillLogger.info('money.backfill_paise_completed', {
    dryRun,
    expensesUpdated,
    balancesUpdated,
    settlementsUpdated,
  });

  return { expensesUpdated, balancesUpdated, settlementsUpdated };
}

async function main() {
  dotenv.config();
  const uri = process.env.MONGODB_URI || '';
  if (!uri) {
    throw new Error('MONGODB_URI is required to run backfillPaise.');
  }
  if (process.platform === 'win32' && uri.startsWith('mongodb+srv://')) {
    dns.setServers(['8.8.8.8', '1.1.1.1']);
  }

  const dryRun = process.argv.includes('--dry-run');
  await mongoose.connect(uri);
  try {
    const result = await backfillPaise({ dryRun });
    // eslint-disable-next-line no-console
    console.log(JSON.stringify({ dryRun, ...result }));
  } finally {
    await mongoose.disconnect();
  }
}

if (require.main === module) {
  main().catch((err) => {
    // eslint-disable-next-line no-console
    console.error(err);
    process.exit(1);
  });
}
