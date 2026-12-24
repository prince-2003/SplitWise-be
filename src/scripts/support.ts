/**
 * Operator support commands. Runs on your own machine against MONGODB_URI; there is no endpoint.
 * Every command only PREVIEWS unless you add --apply. See docs/SUPPORT.md.
 */
import dns from 'dns';
import dotenv from 'dotenv';
import { appendFileSync } from 'fs';
import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Expense } from '@/models/expenses';
import { Group } from '@/models/group';
import { Settlement, readSettlementStatus } from '@/models/settlement';
import { Person } from '@/models/user';
import { addDeltaPaise, addExpenseEffect } from '@/services/ledger/balances';
import { deleteExpenseFromGroup } from '@/services/ledger/expenses';
import { readExpenseStatus } from '@/services/ledger/shared';
import { transferOwnership } from '@/services/group/lifecycle';
import { deleteMyAccount } from '@/services/user';
import { isDeletedAccountEmail } from '@/utils/accountConstants';
import { runInTransaction } from '@/utils/db';
import { fromPaise, readPaise } from '@/utils/money';

export const USAGE = `Usage: npm run support -- <command> [--apply]
  show <email>                          account, groups and balances (read-only)
  check-ledger                          stored balances vs. expenses and payments (read-only)
  unlock-email <email>                  let the inbox owner sign in with an email code again
  delete-expense <groupId> <expenseId>  delete an expense on its creator's behalf
  transfer-owner <groupId> <personId>   give a group to another member
  delete-account <email> [--unsettled]  delete an account for its owner
  suspend <email>                       cut off all access
  unsuspend <email>                     give a suspended address back`;

const findPerson = async (email: string) => {
  const person = await Person.findOne({ email: email.trim().toLowerCase() }).lean();
  if (!person) throw new Error(`No account for ${email}.`);
  return person;
};

const findGroup = async (groupId: string) => {
  const group = await Group.findById(groupId).lean();
  if (!group) throw new Error(`No group ${groupId}.`);
  return group;
};

/** Every (group, person) whose stored balance differs from what the ledger rows add up to. */
export const checkLedger = async (): Promise<string[]> => {
  const problems: string[] = [];
  for (const group of await Group.find({}).select('name').lean()) {
    const groupId = String(group._id);
    const expected = new Map<string, number>();
    for (const e of await Expense.find({ group: groupId, deletedAt: null }).lean()) {
      if (readExpenseStatus(e) === 'active') {
        addExpenseEffect(expected, e.paid_by, readPaise(e), e.split_details, 1);
      }
    }
    for (const s of await Settlement.find({ group: groupId }).lean()) {
      if (readSettlementStatus(s) !== 'confirmed') continue;
      addDeltaPaise(expected, s.from, readPaise(s));
      addDeltaPaise(expected, s.to, -readPaise(s));
    }
    const stored = new Map<string, number>();
    for (const b of await Balance.find({ group: groupId }).lean()) {
      stored.set(String(b.person), readPaise(b));
    }
    for (const personId of new Set([...expected.keys(), ...stored.keys()])) {
      const want = expected.get(personId) ?? 0;
      const have = stored.get(personId) ?? 0;
      if (want !== have) {
        problems.push(
          `group ${groupId} person ${personId}: stored ${fromPaise(have)}, ledger says ${fromPaise(want)}`
        );
      }
    }
  }
  return problems;
};

/** Runs one command and returns the lines to print. Nothing is written without --apply. */
export const runSupport = async (argv: string[]): Promise<string[]> => {
  const apply = argv.includes('--apply');
  const [command, a, b] = argv.filter((arg) => !arg.startsWith('--'));
  const out: string[] = [];
  const done = () => out.push(apply ? 'Done.' : 'Preview only. Add --apply to do it.');

  if (command === 'check-ledger') {
    const problems = await checkLedger();
    return problems.length ? problems : ['All stored balances match the ledger.'];
  }
  if (!a) throw new Error(USAGE);

  if (command === 'show') {
    const p = await findPerson(a);
    out.push(`${p._id}  ${p.name}  ${p.email}`);
    out.push(
      `devices ${p.publicKeys?.length ?? 0}, passkeys ${p.passkeys?.length ?? 0}, recovery codes ${p.recoveryCodes?.length ?? 0}, email verified ${p.emailVerifiedAt ? 'yes' : 'no'}`
    );
    for (const g of await Group.find({ members: String(p._id) }).lean()) {
      const bal = await Balance.findOne({ group: g._id, person: p._id }).lean();
      const owner = String(g.owner) === String(p._id) ? ' (owner)' : '';
      out.push(`group ${g._id}  ${g.name}${owner}  balance ${fromPaise(bal ? readPaise(bal) : 0)}`);
    }
    return out;
  }

  if (command === 'unlock-email') {
    const p = await findPerson(a);
    out.push(
      `${p.email}: the next email-code sign-in may replace ALL their devices, passkeys, recovery codes and recovery email.`
    );
    if (apply) await Person.updateOne({ _id: p._id }, { $set: { emailVerifiedAt: null } });
    done();
    return out;
  }

  if (command === 'delete-expense') {
    const expense = b ? await Expense.findOne({ _id: b, group: a }).lean() : null;
    if (!expense || expense.deletedAt) throw new Error(`No live expense ${b} in group ${a}.`);
    out.push(`"${expense.description}" for ${fromPaise(readPaise(expense))}`);
    if (apply) {
      await deleteExpenseFromGroup(a, b, String(expense.created_by ?? expense.paid_by));
    }
    done();
    return out;
  }

  if (command === 'transfer-owner') {
    const group = await findGroup(a);
    const next = b ? await Person.findById(b).select('name').lean() : null;
    if (!next) throw new Error(`No person ${b}.`);
    out.push(`"${group.name}": owner ${group.owner} -> ${b} (${next.name})`);
    if (apply) await transferOwnership(a, String(group.owner ?? group.members[0]), b);
    done();
    return out;
  }

  if (command === 'delete-account') {
    const p = await findPerson(a);
    out.push(`Delete ${p.name} <${p.email}>. This cannot be undone.`);
    if (apply) {
      await deleteMyAccount(
        String(p._id),
        { confirmEmail: p.email, confirmUnsettled: argv.includes('--unsettled') },
        undefined,
        { skipEmailCode: true }
      );
    }
    done();
    return out;
  }

  if (command === 'suspend') {
    const p = await findPerson(a);
    if (isDeletedAccountEmail(p.email) || p.suspendedEmail) {
      throw new Error('That account is already deleted or suspended.');
    }
    out.push(`Suspend ${p.name} <${p.email}>: removes every device, passkey, recovery code and the recovery email.`);
    if (apply) {
      await runInTransaction(async (session) => {
        await Person.updateOne(
          { _id: p._id },
          {
            $set: {
              email: `suspended+${p._id}@suspended.invalid`,
              suspendedEmail: p.email,
              recoveryEmail: null,
              recoveryEmailAddedAt: null,
              publicKeys: [],
              passkeys: [],
              recoveryCodes: [],
              recoveryCodesGeneratedAt: null,
              pushSubscriptions: [],
              emailVerifiedAt: null,
            },
          },
          { session }
        );
        await Balance.updateMany(
          { person: p._id },
          {
            $set: {
              publicKeys: [],
              claimToken: null,
              claimTokenExpiresAt: null,
              deviceLinkToken: null,
              deviceLinkExpiresAt: null,
              deviceLinkTrusted: false,
            },
          },
          { session }
        );
        await DeviceAuthRequest.deleteMany({ person: p._id }, { session });
      });
    }
    done();
    return out;
  }

  if (command === 'unsuspend') {
    const email = a.trim().toLowerCase();
    const p = await Person.findOne({ suspendedEmail: email }).lean();
    if (!p) throw new Error(`No suspended account for ${email}.`);
    if (await Person.exists({ email })) {
      throw new Error(`Another account has used ${email} since the suspension; resolve that first.`);
    }
    out.push(`Restore ${p.name} <${email}>. They sign in again with an email code.`);
    if (apply) {
      await Person.updateOne({ _id: p._id }, { $set: { email }, $unset: { suspendedEmail: 1 } });
    }
    done();
    return out;
  }

  throw new Error(USAGE);
};

async function main() {
  dotenv.config();
  const argv = process.argv.slice(2);
  const uri = process.env.MONGODB_URI || '';
  if (!uri || argv.length === 0) throw new Error(uri ? USAGE : 'MONGODB_URI is required.');
  if (process.platform === 'win32' && uri.startsWith('mongodb+srv://')) {
    dns.setServers(['8.8.8.8', '1.1.1.1']);
  }
  // A support session must not create collections or indexes just by connecting.
  await mongoose.connect(uri, { autoIndex: false, autoCreate: false });
  try {
    // Host and database only, never the credentials: check this before adding --apply.
    console.log(`Database: ${mongoose.connection.host}/${mongoose.connection.name}`);
    const lines = await runSupport(argv);
    console.log(lines.join('\n'));
    if (argv.includes('--apply')) {
      appendFileSync('support-actions.log', `${new Date().toISOString()} ${argv.join(' ')}\n`);
    }
  } finally {
    await mongoose.disconnect();
  }
  // Services may leave push or socket timers running.
  process.exit(0);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
