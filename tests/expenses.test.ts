import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import mongoose from 'mongoose';
import * as wsMod from '@/ws/deviceAuthWs';
import {
  addExpenseToGroup,
  ConflictError,
  deleteExpenseFromGroup,
  getBalances,
  getExpensesForGroup,
  getSettlementHistory,
  getSettlements,
  recordSettlement,
  runInTransaction,
  updateExpenseInGroup,
} from '@/services/expenses';
import {
  addExpenseHandler,
  deleteExpenseHandler,
  recordSettlementHandler,
  updateExpenseHandler,
} from '@/controllers/expenses';
import { requireSelfBodyField } from '@/middleware/auth';
import { Expense } from '@/models/expenses';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { Settlement } from '@/models/settlement';
import { IdempotencyRecord } from '@/models/idempotency';
import {
  createMockReq,
  createMockRes,
  createMockSession,
  createQueryMock,
  newObjectId,
} from './helpers/testUtils';

describe('services/expenses & controllers/expenses', () => {
  it('runInTransaction commits on success, retries transient errors, and aborts on failure', async (t) => {
    const sessions: ReturnType<typeof createMockSession>[] = [];
    t.mock.method(mongoose, 'startSession', async () => {
      const s = createMockSession();
      sessions.push(s);
      return s as any;
    });

    let attempts = 0;
    const res = await runInTransaction(async () => {
      attempts += 1;
      if (attempts === 1) {
        const err: any = new Error('Write conflict');
        err.hasErrorLabel = (l: string) => l === 'TransientTransactionError';
        throw err;
      }
      return 'ok';
    });

    assert.equal(res, 'ok');
    assert.equal(attempts, 2);
    assert.equal(sessions[0].aborted, 1);
    assert.equal(sessions[0].ended, 1);
    assert.equal(sessions[1].committed, 1);
    assert.equal(sessions[1].ended, 1);

    await assert.rejects(
      () =>
        runInTransaction(async () => {
          throw new Error('Fatal error');
        }),
      /Fatal error/
    );
    assert.equal(sessions[2].aborted, 1);
  });

  it('addExpenseToGroup handles exact cent math (0.10 + 0.20 = 0.30), validates membership, and writes net deltas', async (t) => {
    const groupId = newObjectId();
    const alice = newObjectId();
    const bob = newObjectId();
    const carol = newObjectId();
    const outsider = newObjectId();

    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);
    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, members: [alice, bob, carol] })
    );

    // Rejects split sum mismatch
    await assert.rejects(
      () =>
        addExpenseToGroup(groupId, {
          description: 'Mismatch',
          amount: 10,
          paid_by: alice as any,
          split_details: [
            { id: alice as any, share: 3.33 },
            { id: bob as any, share: 3.33 },
            { id: carol as any, share: 3.33 },
          ],
        }),
      /sum of splits must equal/
    );

    // Rejects non-member in split_details
    await assert.rejects(
      () =>
        addExpenseToGroup(groupId, {
          description: 'Outsider',
          amount: 0.3,
          paid_by: alice as any,
          split_details: [
            { id: alice as any, share: 0.1 },
            { id: outsider as any, share: 0.2 },
          ],
        }),
      /not a member/
    );

    // Succeeds with IEEE 754 tricky 0.1 + 0.2 = 0.30 and payer in split_details
    const createdExpenses: any[] = [];
    t.mock.method(Expense, 'create', async (docs: any[]) => {
      const doc = { _id: newObjectId(), ...docs[0] };
      createdExpenses.push(doc);
      return [doc];
    });
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { person: alice, amount: 1.5 },
        { person: bob, amount: -0.5 },
      ])
    );
    let bulkOps: any[] = [];
    t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
      bulkOps = ops;
      return {};
    });

    const created = await addExpenseToGroup(groupId, {
      description: 'Snacks',
      amount: 0.3,
      paid_by: alice as any,
      split_details: [
        { id: alice as any, share: 0.1 },
        { id: bob as any, share: 0.1 },
        { id: carol as any, share: 0.1 },
      ],
    });

    assert.equal(created.amount, 0.3);
    assert.equal(bulkOps.length, 3);
    const byPerson = new Map(
      bulkOps.map((op) => [op.updateOne.filter.person, op.updateOne.update.$set.amount])
    );
    // alice: 1.50 + 0.30 - 0.10 = 1.70
    assert.equal(byPerson.get(alice), 1.7);
    // bob: -0.50 - 0.10 = -0.60
    assert.equal(byPerson.get(bob), -0.6);
    // carol (no existing doc): 0 - 0.10 = -0.10
    assert.equal(byPerson.get(carol), -0.1);
  });

  it('getExpensesForGroup queries newest-first and handles null split.id gracefully', async (t) => {
    const groupId = newObjectId();
    const alice = newObjectId();
    let capturedFilter: any;
    let capturedSort: any;

    t.mock.method(Expense, 'find', (filter: any) => {
      capturedFilter = filter;
      const chain: any = {
        sort(s: any) {
          capturedSort = s;
          return chain;
        },
        populate() {
          return chain;
        },
        lean() {
          return Promise.resolve([
            {
              _id: newObjectId(),
              description: 'Dinner',
              amount: 20,
              paid_by: { _id: alice, name: 'Alice' },
              split_details: [
                { id: { _id: alice, name: 'Alice' }, share: 10 },
                { id: null, share: 10 },
              ],
            },
          ]);
        },
      };
      return chain;
    });

    const list = await getExpensesForGroup(groupId);
    assert.deepEqual(capturedFilter, { group: groupId, deletedAt: null });
    assert.deepEqual(capturedSort, { createdAt: -1, _id: -1 });
    assert.equal(list.length, 1);
    assert.deepEqual(list[0].split_details, [
      { id: alice, name: 'Alice', share: 10 },
      { id: null, name: 'Former member', share: 10 },
    ]);
  });

  it('updateExpenseInGroup checks ownership (403) BEFORE deleted/version conflict (409) and applies net bulkWrite delta', async (t) => {
    const groupId = newObjectId();
    const expenseId = newObjectId();
    const alice = newObjectId();
    const bob = newObjectId();

    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);

    // 1. Deleted + wrong version, but requested by Bob (non-owner) -> ownership error first (403 in controller)
    t.mock.method(Expense, 'findOne', () =>
      createQueryMock({
        _id: expenseId,
        group: groupId,
        paid_by: alice,
        amount: 20,
        version: 3,
        deletedAt: new Date(),
        split_details: [
          { id: alice, share: 10 },
          { id: bob, share: 10 },
        ],
      })
    );

    const reqForbidden = createMockReq({
      params: { groupId, expenseId },
      body: {
        description: 'Hack',
        amount: 20,
        expectedVersion: 1,
        split_details: [{ id: alice, share: 20 }],
      },
    });
    const resForbidden = createMockRes();
    resForbidden.locals.verifiedPersonId = bob;
    await updateExpenseHandler(reqForbidden, resForbidden as any);
    assert.equal(resForbidden.statusCode, 403);
    assert.match(resForbidden.body.message, /Only the person/);

    // 2. Owner tries to update deleted expense -> 409 reason: 'deleted'
    const resDeleted = createMockRes();
    resDeleted.locals.verifiedPersonId = alice;
    await updateExpenseHandler(reqForbidden, resDeleted as any);
    assert.equal(resDeleted.statusCode, 409);
    assert.equal(resDeleted.body.reason, 'deleted');

    // 3. Owner tries to update active expense with stale expectedVersion -> 409 reason: 'version_mismatch'
    t.mock.method(Expense, 'findOne', () =>
      createQueryMock({
        _id: expenseId,
        group: groupId,
        paid_by: alice,
        amount: 20,
        version: 3,
        deletedAt: null,
        split_details: [
          { id: alice, share: 10 },
          { id: bob, share: 10 },
        ],
      })
    );
    const resConflict = createMockRes();
    resConflict.locals.verifiedPersonId = alice;
    await updateExpenseHandler(reqForbidden, resConflict as any);
    assert.equal(resConflict.statusCode, 409);
    assert.equal(resConflict.body.reason, 'version_mismatch');
    assert.equal(resConflict.body.currentVersion, 3);

    // 4. Successful update computes combined net delta (old 20 split 10/10 -> new 30 split 10/20)
    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, members: [alice, bob] })
    );
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { person: alice, amount: 10 },
        { person: bob, amount: -10 },
      ])
    );
    let bulkOps: any[] = [];
    t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
      bulkOps = ops;
      return {};
    });
    t.mock.method(Expense, 'findByIdAndUpdate', (_id: string, update: any) =>
      createQueryMock({ _id: expenseId, ...update })
    );
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const reqOk = createMockReq({
      params: { groupId, expenseId },
      body: {
        description: 'Updated Dinner',
        amount: 30,
        expectedVersion: 3,
        split_details: [
          { id: alice, share: 10 },
          { id: bob, share: 20 },
        ],
      },
    });
    const resOk = createMockRes();
    resOk.locals.verifiedPersonId = alice;
    resOk.locals.idempotencyKey = 'n-upd';
    await updateExpenseHandler(reqOk, resOk as any);

    assert.equal(resOk.statusCode, 200);
    assert.equal(resOk.body.version, 4);
    const byPerson = new Map(
      bulkOps.map((op) => [op.updateOne.filter.person, op.updateOne.update.$set.amount])
    );
    // alice: was +10, reversed (-20 + 10) + new (+30 - 10) = +20
    assert.equal(byPerson.get(alice), 20);
    // bob: was -10, reversed (+10) + new (-20) = -20
    assert.equal(byPerson.get(bob), -20);
  });

  it('deleteExpenseFromGroup checks ownership before conflicts, soft-deletes, and reverses balances', async (t) => {
    const groupId = newObjectId();
    const expenseId = newObjectId();
    const alice = newObjectId();
    const bob = newObjectId();

    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);

    // Deleted expense with wrong version, requested by Bob -> 403 ownership first
    t.mock.method(Expense, 'findOne', () =>
      createQueryMock({
        _id: expenseId,
        group: groupId,
        paid_by: alice,
        amount: 12,
        version: 2,
        deletedAt: new Date(),
        split_details: [
          { id: alice, share: 6 },
          { id: bob, share: 6 },
        ],
      })
    );
    await assert.rejects(
      () => deleteExpenseFromGroup(groupId, expenseId, bob, 1),
      /Only the person/
    );

    // Owner with expectedVersion on already deleted -> ConflictError
    await assert.rejects(
      () => deleteExpenseFromGroup(groupId, expenseId, alice, 2),
      (err: any) => err instanceof ConflictError && err.details?.reason === 'deleted'
    );

    // Active expense with version mismatch -> ConflictError
    t.mock.method(Expense, 'findOne', () =>
      createQueryMock({
        _id: expenseId,
        group: groupId,
        paid_by: alice,
        amount: 12,
        version: 2,
        deletedAt: null,
        split_details: [
          { id: alice, share: 6 },
          { id: bob, share: 6 },
        ],
      })
    );
    await assert.rejects(
      () => deleteExpenseFromGroup(groupId, expenseId, alice, 1),
      (err: any) => err instanceof ConflictError && err.details?.reason === 'version_mismatch'
    );

    // Successful delete via controller reading expectedVersion from query
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { person: alice, amount: 6 },
        { person: bob, amount: -6 },
      ])
    );
    let bulkOps: any[] = [];
    t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
      bulkOps = ops;
      return {};
    });
    let tombstoned: any = null;
    t.mock.method(Expense, 'findByIdAndUpdate', (_id: string, update: any) => {
      tombstoned = update;
      return createQueryMock({ _id: expenseId, ...update });
    });
    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, members: [alice, bob] })
    );
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const reqDelBad = createMockReq({
      params: { groupId, expenseId },
      query: { expectedVersion: 'abc' },
    });
    const resDelBad = createMockRes();
    resDelBad.locals.verifiedPersonId = alice;
    await deleteExpenseHandler(reqDelBad, resDelBad as any);
    assert.equal(resDelBad.statusCode, 400);
    assert.match(resDelBad.body.message, /positive integer/);

    const reqDel = createMockReq({
      params: { groupId, expenseId },
      query: { expectedVersion: '2' },
    });
    const resDel = createMockRes();
    resDel.locals.verifiedPersonId = alice;
    resDel.locals.idempotencyKey = 'n-del';
    await deleteExpenseHandler(reqDel, resDel as any);

    assert.equal(resDel.statusCode, 204);
    assert.ok(tombstoned.deletedAt instanceof Date);
    assert.equal(tombstoned.deletedBy, alice);
    const byPerson = new Map(
      bulkOps.map((op) => [op.updateOne.filter.person, op.updateOne.update.$set.amount])
    );
    assert.equal(byPerson.get(alice), 0);
    assert.equal(byPerson.get(bob), 0);
  });

  it('getBalances and getSettlements simplify multi-party debts and exclude zero/sub-cent dust', async (t) => {
    const groupId = newObjectId();
    const alice = { _id: newObjectId(), name: 'Alice' };
    const bob = { _id: newObjectId(), name: 'Bob' };
    const carol = { _id: newObjectId(), name: 'Carol' };
    const dave = { _id: newObjectId(), name: 'Dave' };
    const dust = { _id: newObjectId(), name: 'Dust' };

    t.mock.method(Balance, 'find', () => createQueryMock([]));
    assert.deepEqual(await getBalances(groupId), []);

    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { person: alice, amount: 50.0 },
        { person: bob, amount: 25.0 },
        { person: carol, amount: -60.0 },
        { person: dave, amount: -15.0 },
        { person: dust, amount: 0.004 }, // rounds to 0 cents -> excluded
      ])
    );

    const balances = await getBalances(groupId);
    assert.equal(balances.length, 5);
    assert.equal(balances[4].balance, 0);

    const settlements = await getSettlements(groupId);
    // Greedy: Carol(-60) pays Alice(+50) -> 50; Bob(+25) receives 15 from Dave(-15) and 10 from Carol(-10)
    assert.equal(settlements.length, 3);
    const totalSettled = settlements.reduce((s, tx) => s + Math.round(tx.amount * 100), 0);
    assert.equal(totalSettled, 7500);
    assert.equal(
      settlements.some((tx) => tx.from._id === dust._id || tx.to._id === dust._id),
      false
    );
    assert.deepEqual(settlements[0], { from: carol, to: alice, amount: 50 });
  });

  it('recordSettlement supports $0.01 settlements and rejects self-settle or exceeding debtor/creditor limits', async (t) => {
    const groupId = newObjectId();
    const debtor = newObjectId();
    const creditor = newObjectId();
    const neutral = newObjectId();

    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);
    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, members: [debtor, creditor, neutral] })
    );

    // Self-settlement
    await assert.rejects(
      () => recordSettlement(groupId, debtor, debtor, 1),
      /cannot record a settlement with yourself/
    );

    // Debtor has no debt
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(
        filter.person === neutral ? { person: neutral, amount: 0 } : { person: creditor, amount: 10 }
      )
    );
    await assert.rejects(
      () => recordSettlement(groupId, neutral, creditor, 1),
      /do not have an outstanding debt/
    );

    // Exceeds debtor debt
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(
        filter.person === debtor ? { person: debtor, amount: -5 } : { person: creditor, amount: 10 }
      )
    );
    await assert.rejects(
      () => recordSettlement(groupId, debtor, creditor, 5.01),
      /cannot exceed your outstanding debt/
    );

    // Exceeds creditor credit
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(
        filter.person === debtor ? { person: debtor, amount: -10 } : { person: creditor, amount: 2 }
      )
    );
    await assert.rejects(
      () => recordSettlement(groupId, debtor, creditor, 2.01),
      /cannot exceed recipient's owed balance/
    );

    // $0.01 settlement succeeds via controller
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(
        filter.person === debtor ? { person: debtor, amount: -0.01 } : { person: creditor, amount: 0.05 }
      )
    );
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { person: debtor, amount: -0.01 },
        { person: creditor, amount: 0.05 },
      ])
    );
    let bulkOps: any[] = [];
    t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
      bulkOps = ops;
      return {};
    });
    t.mock.method(Settlement, 'create', async (docs: any[]) => [
      { _id: newObjectId(), ...docs[0] },
    ]);
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const req = createMockReq({
      params: { groupId },
      body: { to: creditor, amount: 0.01, note: 'penny' },
    });
    const res = createMockRes();
    res.locals.verifiedPersonId = debtor;
    res.locals.idempotencyKey = 'n-settle';

    await recordSettlementHandler(req, res as any);
    assert.equal(res.statusCode, 201);
    assert.equal(res.body.amount, 0.01);
    const byPerson = new Map(
      bulkOps.map((op) => [op.updateOne.filter.person, op.updateOne.update.$set.amount])
    );
    assert.equal(byPerson.get(debtor), 0);
    assert.equal(byPerson.get(creditor), 0.04);
  });

  it('requireSelfBodyField rejects paid_by mismatch with 403 and getSettlementHistory queries sorted desc', async (t) => {
    const groupId = newObjectId();
    const alice = newObjectId();
    const bob = newObjectId();

    const req = createMockReq({
      params: { groupId },
      body: { description: 'Test', amount: 10, paid_by: bob, split_details: [{ id: alice, share: 10 }] },
    });
    const res = createMockRes();
    res.locals.verifiedPersonId = alice;
    let nextCalled = false;
    requireSelfBodyField('paid_by')(req, res as any, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(res.statusCode, 403);

    t.mock.method(Settlement, 'find', () => createQueryMock([{ _id: newObjectId(), amount: 5 }]));
    const hist = await getSettlementHistory(groupId);
    assert.equal(hist.length, 1);
  });

  it('emits query:invalidate strictly AFTER transaction commit for expense & settlement mutations, and never on abort', async (t) => {
    const groupId = newObjectId();
    const alice = newObjectId();
    const bob = newObjectId();

    const events: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (personIds: string[], keys: string[][], actor?: any) => {
      events.push({ personIds, keys, actor });
      return true;
    });

    // 1. Aborted transaction must NOT emit query:invalidate
    const failSession = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => failSession as any);
    t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, members: [alice, bob] }));
    await assert.rejects(() =>
      addExpenseToGroup(groupId, {
        description: 'Bad split',
        amount: 10,
        paid_by: alice as any,
        split_details: [{ id: alice as any, share: 5 }],
      })
    );
    assert.equal(failSession.aborted, 1);
    assert.equal(events.length, 0);

    // 2. Committed addExpense emits ['group', groupId, 'expenses'|'balances'|'settlements'] AFTER commit
    const okSession = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => okSession as any);
    t.mock.method(Expense, 'create', async (docs: any[]) => [{ _id: newObjectId(), ...docs[0] }]);
    t.mock.method(Balance, 'find', () => createQueryMock([]));
    t.mock.method(Balance, 'bulkWrite', async () => ({}));
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const reqAdd = createMockReq({
      params: { groupId },
      body: {
        description: 'Lunch',
        amount: 10,
        split_details: [
          { id: alice, share: 5 },
          { id: bob, share: 5 },
        ],
      },
    });
    const resAdd = createMockRes();
    resAdd.locals.verifiedPersonId = alice;
    resAdd.locals.verifiedKeyKid = 'kid-alice';
    await addExpenseHandler(reqAdd, resAdd as any);
    assert.equal(resAdd.statusCode, 201);
    assert.equal(okSession.committed, 1);
    assert.equal(events.length, 1);
    assert.deepEqual(events[0].personIds, [alice, bob]);
    assert.deepEqual(events[0].keys, [
      ['group', groupId, 'expenses'],
      ['group', groupId, 'balances'],
      ['group', groupId, 'settlements'],
    ]);
    assert.deepEqual(events[0].actor, { personId: alice, kid: 'kid-alice' });

    // 3. Committed recordSettlement emits settlements, settlementsHistory, balances
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(filter.person === bob ? { person: bob, amount: -5 } : { person: alice, amount: 5 })
    );
    t.mock.method(Settlement, 'create', async (docs: any[]) => [{ _id: newObjectId(), ...docs[0] }]);
    await recordSettlement(groupId, bob, alice, 5, 'Cash', { personId: bob, kid: 'kid-bob' });
    assert.equal(events.length, 2);
    assert.deepEqual(events[1].keys, [
      ['group', groupId, 'settlements'],
      ['group', groupId, 'settlementsHistory'],
      ['group', groupId, 'balances'],
    ]);
    assert.deepEqual(events[1].actor, { personId: bob, kid: 'kid-bob' });
  });
});
