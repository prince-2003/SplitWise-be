import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import {
  addExpenseToGroup,
  deleteExpenseFromGroup,
  disputeExpense,
  recordSettlement,
} from '@/services/expenses';
import { buildDeletedEmail } from '@/utils/accountConstants';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

describe('deleted accounts are frozen out of ledger writes', () => {
  it('blocks new expenses, edits/deletes/flags of their expenses and payments to them', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
    const groupId = newObjectId();
    const [alice, bob, carol] = [newObjectId(), newObjectId(), newObjectId()];
    for (const [id, name] of [[alice, 'Alice'], [bob, 'Bob'], [carol, 'Carol']]) {
      db.collections.persons.push({ _id: id, name, email: `${name}@del.test`, publicKeys: [] });
    }
    db.collections.groups.push({ _id: groupId, name: 'G', owner: alice, members: [alice, bob, carol], archivedAt: null });

    const add = (actor: string, ids: string[]) =>
      addExpenseToGroup(
        groupId,
        { description: 'x', amount: 30, paid_by: actor, split_details: ids.map((id) => ({ id, share: 30 / ids.length })) } as any,
        { personId: actor }
      );
    await add(bob, [bob, carol]); // carol owes bob 15
    const shared = await add(alice, [alice, bob, carol]);

    // Bob deletes his account but stays in `members` (unsettled), anonymized.
    const bobDoc = db.collections.persons.find((p) => String(p._id) === bob)!;
    bobDoc.name = 'Deleted user';
    bobDoc.email = buildDeletedEmail(bob);

    await assert.rejects(() => add(alice, [alice, bob]), /deleted their account/);
    await assert.doesNotReject(() => add(alice, [alice, carol]));
    const sharedId = String((shared as any)._id);
    await assert.rejects(() => deleteExpenseFromGroup(groupId, sharedId, alice), /deleted their account/);
    await assert.rejects(() => disputeExpense(groupId, sharedId, carol, 'wrong'), /deleted their account/);

    // Carol owes Bob: she can't record a payment he'd never confirm.
    await assert.rejects(() => recordSettlement(groupId, carol, bob, 10, undefined, { personId: carol }), /deleted their account/);
  });
});
