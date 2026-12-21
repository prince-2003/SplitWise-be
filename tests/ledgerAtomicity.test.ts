import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import { IdempotencyRecord } from '@/models/idempotency';
import { addExpenseHandler, deleteExpenseHandler, recordSettlementHandler } from '@/controllers/expenses';
import { deleteExpenseFromGroup, updateExpenseInGroup } from '@/services/expenses';
import { deleteMyAccount } from '@/services/user';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { createMockReq, createMockRes, newObjectId } from './helpers/testUtils';

function setup(t: any) {
  const db = new InMemoryMongoStore();
  db.install(t);
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
  const a = newObjectId();
  const b = newObjectId();
  const gone = newObjectId(); // left the group (not in members)
  const groupId = newObjectId();
  db.collections.persons.push(
    { _id: a, name: 'A', email: 'a@atom.test', publicKeys: [] },
    { _id: b, name: 'B', email: 'b@atom.test', publicKeys: [] },
    { _id: gone, name: 'Gone', email: 'g@atom.test', publicKeys: [] }
  );
  db.collections.groups.push({ _id: groupId, name: 'G', owner: a, members: [a, b], groupSecret: 's' });
  const seed = (person: string, paise: number) =>
    db.collections.balances.push({ _id: newObjectId(), person, group: groupId, amount: paise / 100, amountPaise: paise, publicKeys: [], claimToken: null });
  seed(a, 0);
  seed(b, 0);
  const paise = () => db.collections.balances.map((x) => x.amountPaise);
  return { db, a, b, gone, groupId, seed, paise };
}

/** Handler call as the idempotency middleware leaves it: a pending (statusCode 0) lock exists. */
async function callHandler(db: InMemoryMongoStore, handler: any, groupId: string, personId: string, body: any, params: any = {}) {
  db.collections.idempotencyRecords.push({ _id: newObjectId(), key: 'n1', group: groupId, person: personId, statusCode: 0, responseBody: null });
  const res: any = createMockRes();
  res.locals.verifiedPersonId = personId;
  res.locals.idempotencyKey = 'n1';
  res.locals.idempotencyMeta = { method: 'POST', path: '/x', bodyHash: 'h' };
  await handler(createMockReq({ params: { groupId, ...params }, body }), res);
  return res;
}

describe('idempotency record commits atomically with the ledger write', () => {
  it('add expense: record is completed in the same transaction (no stale-lock window)', async (t) => {
    const { db, a, b, groupId } = setup(t);
    const res = await callHandler(db, addExpenseHandler, groupId, a, {
      description: 'Lunch', amount: 10, paid_by: a, split_details: [{ id: a, share: 5 }, { id: b, share: 5 }],
    });
    assert.equal(res.statusCode, 201);
    assert.equal(db.collections.expenses.length, 1);
    const rec = db.collections.idempotencyRecords[0];
    assert.equal(rec.statusCode, 201); // never left at 0 after the expense committed
    assert.equal(String(rec.responseBody._id), String(db.collections.expenses[0]._id));
  });

  it('crash window: if the record cannot be written the expense is rolled back, so a re-run cannot duplicate', async (t) => {
    const { db, a, b, groupId, paise } = setup(t);
    t.mock.method(IdempotencyRecord, 'updateOne', async () => {
      throw new Error('db crashed before commit');
    });
    const res = await callHandler(db, addExpenseHandler, groupId, a, {
      description: 'Lunch', amount: 10, paid_by: a, split_details: [{ id: a, share: 5 }, { id: b, share: 5 }],
    });
    assert.equal(res.statusCode >= 500, true);
    assert.equal(db.collections.expenses.length, 0);
    assert.deepEqual(paise(), [0, 0]);
  });

  it('delete expense and record settlement also persist inside the transaction', async (t) => {
    const { db, a, b, groupId, seed } = setup(t);
    const expId = newObjectId();
    db.collections.expenses.push({ _id: expId, group: groupId, description: 'x', amount: 4, amountPaise: 400, paid_by: a, created_by: a, status: 'active', split_details: [{ id: a, share: 2, sharePaise: 200 }, { id: b, share: 2, sharePaise: 200 }] });
    const del = await callHandler(db, deleteExpenseHandler, groupId, a, {}, { expenseId: expId });
    assert.equal(del.statusCode, 204);
    assert.equal(db.collections.idempotencyRecords[0].statusCode, 204);

    db.collections.idempotencyRecords.length = 0;
    db.collections.balances.find((x) => x.person === b)!.amountPaise = -1000;
    db.collections.balances.find((x) => x.person === a)!.amountPaise = 1000;
    void seed;
    const stl = await callHandler(db, recordSettlementHandler, groupId, b, { to: a, amount: 5 });
    assert.equal(stl.statusCode, 201);
    assert.equal(db.collections.idempotencyRecords[0].statusCode, 201);
  });
});

describe('expenses involving departed members', () => {
  const seedActive = (db: InMemoryMongoStore, groupId: string, a: string, gone: string) => {
    const id = newObjectId();
    db.collections.expenses.push({ _id: id, group: groupId, description: 'x', amount: 4, amountPaise: 400, paid_by: a, created_by: a, status: 'active', split_details: [{ id: a, share: 2, sharePaise: 200 }, { id: gone, share: 2, sharePaise: 200 }] });
    return id;
  };

  it('delete and update of an active expense naming a departed member -> 409, balances unchanged', async (t) => {
    const { db, a, b, gone, groupId, paise } = setup(t);
    const id = seedActive(db, groupId, a, gone);
    await assert.rejects(() => deleteExpenseFromGroup(groupId, id, a), (e: any) => e.statusCode === 409 && /left the group/.test(e.message));
    await assert.rejects(
      () => updateExpenseInGroup(groupId, id, { description: 'y', amount: 4, split_details: [{ id: a, share: 2 }, { id: b, share: 2 }] } as any, a),
      (e: any) => e.statusCode === 409
    );
    assert.deepEqual(paise(), [0, 0]);
    assert.equal(db.collections.expenses[0].deletedAt, undefined);
  });
});

describe('deleteMyAccount closes pending ledger items', () => {
  it('cancels pending settlements and rejects pending expenses naming the deleted user', async (t) => {
    const { db, a, b, groupId } = setup(t);
    const s = newObjectId();
    const e = newObjectId();
    db.collections.settlements.push({ _id: s, group: groupId, from: b, to: a, amount: 5, amountPaise: 500, status: 'pending' });
    db.collections.expenses.push({ _id: e, group: groupId, description: 'x', amount: 4, amountPaise: 400, paid_by: b, created_by: a, status: 'pending', pendingPayerIds: [b], split_details: [{ id: a, share: 4 }] });
    await deleteMyAccount(b, { confirmEmail: 'b@atom.test' });
    assert.equal(db.collections.settlements.find((x) => x._id === s)!.status, 'cancelled');
    assert.equal(db.collections.expenses.find((x) => x._id === e)!.status, 'rejected');
  });
});
