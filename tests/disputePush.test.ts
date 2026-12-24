import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import * as webPushMod from '@/utils/webPush';
import { addExpenseToGroup, disputeExpense } from '@/services/expenses';
import { buildExpenseDisputedPushPayload } from '@/utils/webPush';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

describe('flagging an expense', () => {
  it('pushes a privacy-safe notice to the person who added it', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
    const sent: any[] = [];
    t.mock.method(webPushMod, 'sendPushToPerson', async (personId: string, payload: any) => {
      sent.push({ personId, payload });
      return { enabled: true, sent: 1, pruned: 0 };
    });
    const groupId = newObjectId();
    const [alice, bob] = [newObjectId(), newObjectId()];
    for (const [id, name] of [[alice, 'Alice'], [bob, 'Bob']]) {
      db.collections.persons.push({ _id: id, name, email: `${name}@flag.test`, publicKeys: [] });
    }
    db.collections.groups.push({ _id: groupId, name: 'G', owner: alice, members: [alice, bob], archivedAt: null });
    const exp: any = await addExpenseToGroup(
      groupId,
      { description: 'Dinner', amount: 20, paid_by: alice, split_details: [{ id: alice, share: 10 }, { id: bob, share: 10 }] } as any,
      { personId: alice }
    );

    await new Promise((r) => setTimeout(r, 20));
    sent.length = 0; // Bob's notice about the new expense

    await disputeExpense(groupId, String(exp._id), bob, 'Wrong amount');
    assert.deepEqual(sent, [{ personId: alice, payload: { groupId, kind: 'expense_disputed' } }]);

    const p = buildExpenseDisputedPushPayload(groupId);
    assert.ok(!/Dinner|Wrong|₹|\d{2}/.test(p.body), 'push body carries no title, reason or amount');
  });
});
