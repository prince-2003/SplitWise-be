import { after, before, describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import express from 'express';
import mongoose from 'mongoose';
import * as wsMod from '@/ws/deviceAuthWs';
import expenseRouter from '@/routers/expense';
import {
  addExpenseToGroup,
  clearExpenseDispute,
  confirmExpense,
  ConflictError,
  deleteExpenseFromGroup,
  disputeExpense,
  getBalances,
  getExpensesForGroup,
  getSettlementHistory,
  getSettlements,
  recordSettlement,
  confirmSettlement,
  runInTransaction,
  updateExpenseInGroup,
  voidSettlement,
} from '@/services/expenses';
import { kickMember } from '@/services/group';
import { backfillPaise } from '@/scripts/backfillPaise';
import { BadRequestError } from '@/utils/errors';
import { fromPaise, readPaise, toPaise } from '@/utils/money';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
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
import { Person } from '@/models/user';
import { IdempotencyRecord } from '@/models/idempotency';
import {
  createMockReq,
  createMockRes,
  createMockSession,
  createQueryMock,
  generateTestKeyPair,
  newObjectId,
} from './helpers/testUtils';

describe('services/expenses & controllers/expenses', () => {
  // These tests stub models by hand; the deleted-account lookup sees no deleted people.
  before(() => mock.method(Person, 'find', () => createQueryMock([])));
  after(() => mock.restoreAll());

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

    const list = (await getExpensesForGroup(groupId)) as any;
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
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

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
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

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

    t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, members: [] }));
    t.mock.method(Settlement, 'find', () => createQueryMock([]));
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
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));
    t.mock.method(Settlement, 'find', () => createQueryMock([]));

    // Debtor-recorded → pending, balances untouched until the creditor confirms.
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
    assert.equal(res.body.status, 'pending');
    assert.equal(bulkOps.length, 0);

    // Creditor-recorded ("payment received") → confirmed immediately and balances move.
    const creditorReq = createMockReq({
      params: { groupId },
      body: { from: debtor, to: creditor, amount: 0.01, note: 'penny' },
    });
    const creditorRes = createMockRes();
    creditorRes.locals.verifiedPersonId = creditor;
    creditorRes.locals.idempotencyKey = 'n-settle-2';
    await recordSettlementHandler(creditorReq, creditorRes as any);
    assert.equal(creditorRes.statusCode, 201);
    assert.equal(creditorRes.body.status, 'confirmed');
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
    const hist = (await getSettlementHistory(groupId)) as any;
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
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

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
    t.mock.method(Settlement, 'find', () => createQueryMock([]));
    await recordSettlement(groupId, bob, alice, 5, 'Cash', { personId: bob, kid: 'kid-bob' });
    assert.equal(events.length, 2);
    assert.deepEqual(events[1].keys, [
      ['group', groupId, 'settlements'],
      ['group', groupId, 'settlementsHistory'],
      ['group', groupId, 'balances'],
    ]);
    assert.deepEqual(events[1].actor, { personId: bob, kid: 'kid-bob' });
  });

  it('toPaise, fromPaise, readPaise, and Mongoose integer validators enforce exact integer paise math', async () => {
    assert.equal(toPaise(0.1 + 0.2), 30);
    assert.equal(toPaise(19.99), 1999);
    assert.equal(Object.is(toPaise(-0.001), 0), true);
    assert.equal(fromPaise(1999), 19.99);
    assert.equal(Object.is(fromPaise(-0), 0), true);

    assert.throws(() => toPaise(Number.NaN), BadRequestError);
    assert.throws(() => toPaise(Number.POSITIVE_INFINITY), BadRequestError);
    assert.throws(() => toPaise(Number.MAX_SAFE_INTEGER), BadRequestError);

    assert.equal(readPaise({ amountPaise: 550, amount: 9.99 }), 550);
    assert.equal(readPaise({ amountPaise: null, amount: 12.34 }), 1234);
    assert.equal(readPaise({ sharePaise: 334, share: 3.33 }), 334);
    assert.equal(readPaise({ share: 3.33 }), 333);
    assert.equal(readPaise({}), 0);

    // Mongoose schema integer validation rejects fractional paise
    const badBal = new Balance({
      person: newObjectId(),
      group: newObjectId(),
      amount: 1.5,
      amountPaise: 150.5,
    });
    const balErr = badBal.validateSync();
    assert.ok(balErr?.errors?.amountPaise);

    const badExp = new Expense({
      group: newObjectId(),
      description: 'Frac',
      amount: 10,
      amountPaise: 1000.2,
      paid_by: newObjectId(),
      split_details: [{ id: newObjectId(), share: 10, sharePaise: 999.9 }],
    });
    const expErr = badExp.validateSync();
    assert.ok(expErr?.errors?.amountPaise);
    assert.ok(expErr?.errors?.['split_details.0.sharePaise']);

    const badStl = new Settlement({
      group: newObjectId(),
      from: newObjectId(),
      to: newObjectId(),
      amount: 5,
      amountPaise: 500.1,
    });
    const stlErr = badStl.validateSync();
    assert.ok(stlErr?.errors?.amountPaise);
  });

  it('maintains zero-drift integer paise dual-write across splits, updates, deletes, settlements, voids, and backfillPaise', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);

    const alice = newObjectId();
    const bob = newObjectId();
    const carol = newObjectId();
    const groupId = newObjectId();

    db.collections.persons.push(
      { _id: alice, name: 'Alice', email: 'alice@paise.test', publicKeys: [] },
      { _id: bob, name: 'Bob', email: 'bob@paise.test', publicKeys: [] },
      { _id: carol, name: 'Carol', email: 'carol@paise.test', publicKeys: [] }
    );
    db.collections.groups.push({
      _id: groupId,
      name: 'Paise Group',
      owner: alice,
      members: [alice, bob, carol],
      groupSecret: 'sec-paise',
    });

    const assertZeroSumPaise = () => {
      const groupBalances = db.collections.balances.filter((b) => b.group === groupId);
      const sumPaise = groupBalances.reduce((sum, b) => sum + b.amountPaise, 0);
      assert.equal(sumPaise, 0, 'SUM(balances.amountPaise) must equal 0');
      for (const b of groupBalances) {
        assert.equal(Number.isInteger(b.amountPaise), true);
        assert.equal(b.amount, fromPaise(b.amountPaise));
      }
    };

    // 1. Add expense 0.30 split 0.10 / 0.10 / 0.10
    const exp1 = await addExpenseToGroup(groupId, {
      description: 'Tea',
      amount: 0.3,
      paid_by: alice as any,
      split_details: [
        { id: alice as any, share: 0.1 },
        { id: bob as any, share: 0.1 },
        { id: carol as any, share: 0.1 },
      ],
    });
    const storedExp1 = db.collections.expenses.find((e) => e._id === exp1._id);
    assert.equal(storedExp1.amountPaise, 30);
    assert.equal(storedExp1.amount, 0.3);
    assert.deepEqual(
      storedExp1.split_details.map((s: any) => s.sharePaise),
      [10, 10, 10]
    );
    assertZeroSumPaise();

    // 2. Add expense 19.99 split 6.67 / 6.66 / 6.66
    const exp2 = await addExpenseToGroup(groupId, {
      description: 'Lunch',
      amount: 19.99,
      paid_by: bob as any,
      split_details: [
        { id: alice as any, share: 6.67 },
        { id: bob as any, share: 6.66 },
        { id: carol as any, share: 6.66 },
      ],
    });
    const storedExp2 = db.collections.expenses.find((e) => e._id === exp2._id);
    assert.equal(storedExp2.amountPaise, 1999);
    assertZeroSumPaise();

    // 3. Update exp2 to 10.00 split 3.34 / 3.33 / 3.33
    await updateExpenseInGroup(
      groupId,
      String(exp2._id),
      {
        description: 'Lunch v2',
        amount: 10,
        paid_by: bob as any,
        split_details: [
          { id: alice as any, share: 3.34 },
          { id: bob as any, share: 3.33 },
          { id: carol as any, share: 3.33 },
        ],
      },
      bob,
      1
    );
    const updatedExp2 = db.collections.expenses.find((e) => e._id === exp2._id);
    assert.equal(updatedExp2.amountPaise, 1000);
    assert.deepEqual(
      updatedExp2.split_details.map((s: any) => s.sharePaise),
      [334, 333, 333]
    );
    assertZeroSumPaise();

    // 4. Record settlement Carol -> Bob 1.11 and verify amountPaise + SUM === 0
    //    (Carol records it → pending; Bob, the creditor, confirms → balances applied.)
    const stl = await recordSettlement(groupId, carol, bob, 1.11, 'UPI');
    await confirmSettlement(groupId, String(stl._id), bob);
    const storedStl = db.collections.settlements.find((s) => s._id === stl._id);
    assert.equal(storedStl.amountPaise, 111);
    assert.equal(storedStl.amount, 1.11);
    assert.equal(storedStl.status, 'confirmed');
    assertZeroSumPaise();

    // 5. Void settlement and verify reversal + SUM === 0 (kept as a 'voided' tombstone)
    await voidSettlement(groupId, String(stl._id), carol);
    assert.equal(db.collections.settlements.length, 1);
    assert.equal(db.collections.settlements[0].status, 'voided');
    assertZeroSumPaise();

    // 6. Soft-delete exp1 and verify balance reversal + SUM === 0
    await deleteExpenseFromGroup(groupId, String(exp1._id), alice, 1);
    assertZeroSumPaise();

    // 7. kickMember checks integer paise balance even when legacy amount is 0 or missing
    const aliceBal = db.collections.balances.find((b) => b.person === alice && b.group === groupId);
    assert.equal(aliceBal.amountPaise, -334);
    await assert.rejects(() => kickMember(groupId, alice, carol), /unsettled balance/);

    // 8. Idempotent backfillPaise migrates legacy docs lacking amountPaise without overwriting existing ones
    const legacyGroupId = newObjectId();
    const legacyExpId = newObjectId();
    const legacyBalId = newObjectId();
    const legacyStlId = newObjectId();
    db.collections.expenses.push({
      _id: legacyExpId,
      group: legacyGroupId,
      description: 'Legacy Dinner',
      amount: 12.34,
      paid_by: alice,
      split_details: [
        { id: alice, share: 6.17 },
        { id: bob, share: 6.17 },
      ],
      version: 1,
      deletedAt: null,
    });
    db.collections.balances.push({
      _id: legacyBalId,
      person: alice,
      group: legacyGroupId,
      amount: 6.17,
      publicKeys: [],
    });
    db.collections.settlements.push({
      _id: legacyStlId,
      group: legacyGroupId,
      from: bob,
      to: alice,
      amount: 6.17,
      settledAt: new Date(),
    });

    const dry = await backfillPaise({ dryRun: true, batchSize: 1 });
    assert.deepEqual(dry, { expensesUpdated: 1, balancesUpdated: 1, settlementsUpdated: 1 });
    assert.equal(db.collections.balances.find((b) => b._id === legacyBalId).amountPaise, undefined);

    const firstRun = await backfillPaise({ batchSize: 1 });
    assert.deepEqual(firstRun, { expensesUpdated: 1, balancesUpdated: 1, settlementsUpdated: 1 });
    const migratedExp = db.collections.expenses.find((e) => e._id === legacyExpId);
    assert.equal(migratedExp.amountPaise, 1234);
    assert.deepEqual(
      migratedExp.split_details.map((s: any) => s.sharePaise),
      [617, 617]
    );
    assert.equal(db.collections.balances.find((b) => b._id === legacyBalId).amountPaise, 617);
    assert.equal(db.collections.settlements.find((s) => s._id === legacyStlId).amountPaise, 617);

    const secondRun = await backfillPaise({ batchSize: 1 });
    assert.deepEqual(secondRun, { expensesUpdated: 0, balancesUpdated: 0, settlementsUpdated: 0 });
  });

  it('Wave C: supports multi-payer (paid_by !== creator), immutable created_by, disputes, category/date/notes, backdated cursor pagination, and archived guards', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });

    const alice = newObjectId();
    const bob = newObjectId();
    const carol = newObjectId();
    const groupId = newObjectId();
    const kpAlice = generateTestKeyPair();
    const kpBob = generateTestKeyPair();

    db.collections.persons.push(
      { _id: alice, name: 'Alice', email: 'alice@wc.test', publicKeys: [{ kid: kpAlice.kid, jwk: kpAlice.publicKeyJwk }] },
      { _id: bob, name: 'Bob', email: 'bob@wc.test', publicKeys: [{ kid: kpBob.kid, jwk: kpBob.publicKeyJwk }] },
      { _id: carol, name: 'Carol', email: 'carol@wc.test', publicKeys: [] }
    );
    db.collections.groups.push({
      _id: groupId,
      name: 'Wave C Trip',
      owner: alice,
      members: [alice, bob, carol],
      groupSecret: 'sec-wc',
      archivedAt: null,
    });
    db.collections.balances.push(
      { _id: newObjectId(), person: alice, group: groupId, amount: 0, amountPaise: 0, publicKeys: [{ kid: kpAlice.kid, jwk: kpAlice.publicKeyJwk, trustedForAccount: true }] },
      { _id: newObjectId(), person: bob, group: groupId, amount: 0, amountPaise: 0, publicKeys: [{ kid: kpBob.kid, jwk: kpBob.publicKeyJwk, trustedForAccount: true }] },
      { _id: newObjectId(), person: carol, group: groupId, amount: 0, amountPaise: 0, publicKeys: [] }
    );

    const app = express();
    app.use(
      express.json({
        verify: (req: any, _res, buf) => {
          req.rawBody = buf;
        },
      })
    );
    app.use('/groups/:groupId', expenseRouter);

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. Future expenseDate > 2 days in future is rejected with 400
      const farFuture = new Date(Date.now() + 5 * 86400_000).toISOString().slice(0, 10);
      const badDateBody = JSON.stringify({
        description: 'Future Flight',
        amount: 50,
        paid_by: bob,
        expenseDate: farFuture,
        split_details: [{ id: alice, share: 25 }, { id: bob, share: 25 }],
      });
      const nBadDate = `nbd-${newObjectId()}`;
      const tsBadDate = String(Date.now());
      const resBadDate = await fetch(`${baseUrl}/groups/${groupId}/expenses`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nBadDate,
          'x-timestamp': tsBadDate,
          'x-signature': kpAlice.signHttp('POST', `/groups/${groupId}/expenses`, nBadDate, badDateBody, tsBadDate),
        },
        body: badDateBody,
      });
      assert.equal(resBadDate.status, 400);

      // 2. Alice creates expense where Bob paid_by, with category, backdated expenseDate, and notes
      const addBody = JSON.stringify({
        description: 'Hotel Booking',
        amount: 60,
        paid_by: bob,
        category: 'stay',
        expenseDate: '2026-01-15',
        notes: '  Paid via Bob card  ',
        split_details: [
          { id: alice, share: 20 },
          { id: bob, share: 20 },
          { id: carol, share: 20 },
        ],
      });
      const nAdd = `nadd-${newObjectId()}`;
      const tsAdd = String(Date.now());
      const resAdd = await fetch(`${baseUrl}/groups/${groupId}/expenses`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nAdd,
          'x-timestamp': tsAdd,
          'x-signature': kpAlice.signHttp('POST', `/groups/${groupId}/expenses`, nAdd, addBody, tsAdd),
        },
        body: addBody,
      });
      assert.equal(resAdd.status, 201);
      const createdExp: any = await resAdd.json();
      const exp1Id = String(createdExp._id);
      assert.equal(createdExp.paid_by, bob);
      assert.equal(createdExp.created_by, alice);
      assert.equal(createdExp.category, 'stay');
      assert.equal(createdExp.notes, 'Paid via Bob card');
      assert.equal(new Date(createdExp.expenseDate).toISOString(), '2026-01-15T12:00:00.000Z');

      // Naming Bob as payer makes it pending: no balance effect until Bob confirms.
      assert.equal(createdExp.status, 'pending');
      assert.deepEqual(createdExp.pendingPayerIds.map(String), [bob]);
      assert.equal(db.collections.balances.find((b) => b.person === bob)?.amountPaise, 0);
      assert.equal(db.collections.balances.find((b) => b.person === alice)?.amountPaise, 0);

      const confirmBody = JSON.stringify({ expectedVersion: 1 });
      const nConf = `nconf-${newObjectId()}`;
      const tsConf = String(Date.now());
      const resConf = await fetch(`${baseUrl}/groups/${groupId}/expenses/${exp1Id}/confirm`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': bob,
          'x-nonce': nConf,
          'x-timestamp': tsConf,
          'x-signature': kpBob.signHttp('POST', `/groups/${groupId}/expenses/${exp1Id}/confirm`, nConf, confirmBody, tsConf),
        },
        body: confirmBody,
      });
      assert.equal(resConf.status, 200);
      const confirmedExp: any = await resConf.json();
      assert.equal(confirmedExp.status, 'active');
      assert.equal(confirmedExp.version, 2);

      // Balances: Bob +40, Alice -20, Carol -20
      assert.equal(db.collections.balances.find((b) => b.person === bob)?.amountPaise, 4000);
      assert.equal(db.collections.balances.find((b) => b.person === alice)?.amountPaise, -2000);
      assert.equal(db.collections.balances.find((b) => b.person === carol)?.amountPaise, -2000);

      // 3. Attributed payer (Bob) CANNOT edit or delete Alice's expense -> 403
      const bobEditBody = JSON.stringify({
        description: 'Hacked Hotel',
        amount: 60,
        paid_by: bob,
        split_details: [{ id: alice, share: 30 }, { id: bob, share: 30 }],
      });
      const nBobEdit = `nbe-${newObjectId()}`;
      const tsBobEdit = String(Date.now());
      const resBobEdit = await fetch(`${baseUrl}/groups/${groupId}/expenses/${exp1Id}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': bob,
          'x-nonce': nBobEdit,
          'x-timestamp': tsBobEdit,
          'x-signature': kpBob.signHttp('PUT', `/groups/${groupId}/expenses/${exp1Id}`, nBobEdit, bobEditBody, tsBobEdit),
        },
        body: bobEditBody,
      });
      assert.equal(resBobEdit.status, 403);
      await assert.rejects(
        () => deleteExpenseFromGroup(groupId, exp1Id, bob),
        /Only the person who added this expense/
      );

      // 4. Creator (Alice) CANNOT dispute her own expense (400); attributed payer (Bob) CAN dispute (200)
      const selfDisputeBody = JSON.stringify({ reason: 'Self check' });
      const nSelfD = `nsd-${newObjectId()}`;
      const tsSelfD = String(Date.now());
      const resSelfD = await fetch(`${baseUrl}/groups/${groupId}/expenses/${exp1Id}/dispute`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nSelfD,
          'x-timestamp': tsSelfD,
          'x-signature': kpAlice.signHttp('POST', `/groups/${groupId}/expenses/${exp1Id}/dispute`, nSelfD, selfDisputeBody, tsSelfD),
        },
        body: selfDisputeBody,
      });
      assert.equal(resSelfD.status, 400);

      const bobDisputeBody = JSON.stringify({ reason: 'Wrong total' });
      const nBobD = `nbd2-${newObjectId()}`;
      const tsBobD = String(Date.now());
      const resBobD = await fetch(`${baseUrl}/groups/${groupId}/expenses/${exp1Id}/dispute`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': bob,
          'x-nonce': nBobD,
          'x-timestamp': tsBobD,
          'x-signature': kpBob.signHttp('POST', `/groups/${groupId}/expenses/${exp1Id}/dispute`, nBobD, bobDisputeBody, tsBobD),
        },
        body: bobDisputeBody,
      });
      assert.equal(resBobD.status, 200);
      const disputedExp: any = await resBobD.json();
      assert.equal(disputedExp.disputes.length, 1);
      assert.equal(disputedExp.disputes[0].person.name, 'Bob');
      assert.equal(disputedExp.disputes[0].reason, 'Wrong total');

      // 5. Alice updates expense: changes paid_by from Bob -> Carol, clears notes with "", keeps created_by immutable, stamps last_edited_by
      const updBody = JSON.stringify({
        description: 'Hotel Updated',
        amount: 60,
        paid_by: carol,
        category: 'utilities',
        notes: '',
        expectedVersion: 2,
        split_details: [
          { id: alice, share: 20 },
          { id: bob, share: 20 },
          { id: carol, share: 20 },
        ],
      });
      const nUpd = `nupd-${newObjectId()}`;
      const tsUpd = String(Date.now());
      const resUpd = await fetch(`${baseUrl}/groups/${groupId}/expenses/${exp1Id}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nUpd,
          'x-timestamp': tsUpd,
          'x-signature': kpAlice.signHttp('PUT', `/groups/${groupId}/expenses/${exp1Id}`, nUpd, updBody, tsUpd),
        },
        body: updBody,
      });
      assert.equal(resUpd.status, 200);
      const updatedExp: any = await resUpd.json();
      assert.equal(updatedExp.paid_by, carol);
      assert.equal(updatedExp.created_by, alice);
      assert.equal(updatedExp.last_edited_by, alice);
      assert.ok(updatedExp.last_edited_at);
      assert.equal(updatedExp.category, 'utilities');
      assert.equal(updatedExp.notes, '');
      // Re-pointing the payer to Carol re-pends it and reverses Bob's confirmed effect.
      assert.equal(updatedExp.status, 'pending');
      assert.equal(db.collections.balances.find((b) => b.person === bob)?.amountPaise, 0);
      assert.equal(db.collections.balances.find((b) => b.person === carol)?.amountPaise, 0);
      await confirmExpense(groupId, exp1Id, carol);
      // Balances accurately shifted: Bob -20, Carol +40, Alice -20
      assert.equal(db.collections.balances.find((b) => b.person === bob)?.amountPaise, -2000);
      assert.equal(db.collections.balances.find((b) => b.person === carol)?.amountPaise, 4000);
      assert.equal(db.collections.balances.find((b) => b.person === alice)?.amountPaise, -2000);

      // 6. Bob clears his dispute via DELETE /dispute
      const nClr = `nclr-${newObjectId()}`;
      const tsClr = String(Date.now());
      const resClr = await fetch(`${baseUrl}/groups/${groupId}/expenses/${exp1Id}/dispute`, {
        method: 'DELETE',
        headers: {
          'x-person-id': bob,
          'x-nonce': nClr,
          'x-timestamp': tsClr,
          'x-signature': kpBob.signHttp('DELETE', `/groups/${groupId}/expenses/${exp1Id}/dispute`, nClr, '', tsClr),
        },
      });
      assert.equal(resClr.status, 200);
      const clearedExp: any = await resClr.json();
      assert.equal(clearedExp.disputes.length, 0);

      // 7. Backdated expenses preserve { createdAt: -1, _id: -1 } cursor pagination
      const exp2 = await addExpenseToGroup(
        groupId,
        {
          description: 'Backdated Coffee',
          amount: 10,
          paid_by: alice as any,
          expenseDate: '2025-05-01',
          split_details: [{ id: alice as any, share: 5 }, { id: bob as any, share: 5 }],
        },
        { personId: alice }
      );
      const page1 = (await getExpensesForGroup(groupId, { paginated: true, limit: 1 })) as any;
      assert.equal(page1.items.length, 1);
      assert.equal(page1.items[0]._id, String(exp2._id));
      assert.equal(page1.items[0].created_by.name, 'Alice');
      assert.equal(page1.hasMore, true);
      const page2 = (await getExpensesForGroup(groupId, {
        paginated: true,
        limit: 1,
        before: page1.nextCursor,
      })) as any;
      assert.equal(page2.items.length, 1);
      assert.equal(page2.items[0]._id, exp1Id);
      assert.equal(page2.items[0].last_edited_by.name, 'Alice');
      assert.equal(page2.hasMore, false);

      // 8. Archived group blocks expense & settlement mutations with 400
      const stl = await recordSettlement(groupId, bob, carol, 5);
      const pendingStl = await recordSettlement(groupId, bob, carol, 1);
      await confirmSettlement(groupId, String(stl._id), carol);
      db.collections.groups[0].archivedAt = new Date();
      await assert.rejects(
        () =>
          addExpenseToGroup(groupId, {
            description: 'Blocked',
            amount: 10,
            paid_by: alice as any,
            split_details: [{ id: alice as any, share: 10 }],
          }),
        /archived/i
      );
      await assert.rejects(
        () =>
          updateExpenseInGroup(
            groupId,
            exp1Id,
            { description: 'Blocked', amount: 60, split_details: [{ id: alice as any, share: 60 }] },
            alice
          ),
        /archived/i
      );
      await assert.rejects(() => deleteExpenseFromGroup(groupId, exp1Id, alice), /archived/i);
      await assert.rejects(() => recordSettlement(groupId, alice, carol, 5), /archived/i);
      await assert.rejects(() => voidSettlement(groupId, String(stl._id), bob), /archived/i);
      await assert.rejects(() => confirmSettlement(groupId, String(pendingStl._id), carol), /archived/i);
      await assert.rejects(() => disputeExpense(groupId, exp1Id, bob, 'Nope'), /archived/i);
      await assert.rejects(() => clearExpenseDispute(groupId, exp1Id, bob), /archived/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
