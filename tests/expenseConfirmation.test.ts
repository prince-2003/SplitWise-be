import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import express from 'express';
import * as wsMod from '@/ws/deviceAuthWs';
import expenseRouter from '@/routers/expense';
import {
  addExpenseToGroup,
  confirmExpense,
  deleteExpenseFromGroup,
  disputeExpense,
  getExpensesForGroup,
  rejectExpense,
  updateExpenseInGroup,
} from '@/services/expenses';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair } from './helpers/testUtils';

interface Actor {
  personId: string;
  keyPair: TestKeyPair;
}

async function setup(t: any) {
  const db = new InMemoryMongoStore();
  db.install(t);
  const invalidations: { ids: string[]; keys: string[][] }[] = [];
  t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][]) => {
    invalidations.push({ ids, keys });
    return true;
  });

  const groupId = newObjectId();
  const mk = (name: string): Actor & { name: string } => ({
    name,
    personId: newObjectId(),
    keyPair: generateTestKeyPair(),
  });
  const alice = mk('Alice');
  const bob = mk('Bob');
  const carol = mk('Carol');
  for (const p of [alice, bob, carol]) {
    db.collections.persons.push({
      _id: p.personId,
      name: p.name,
      email: `${p.name.toLowerCase()}@confirm.test`,
      publicKeys: [{ kid: p.keyPair.kid, jwk: p.keyPair.publicKeyJwk }],
    });
    db.collections.balances.push({
      _id: newObjectId(),
      person: p.personId,
      group: groupId,
      amount: 0,
      amountPaise: 0,
      publicKeys: [{ kid: p.keyPair.kid, jwk: p.keyPair.publicKeyJwk, trustedForAccount: true }],
    });
  }
  db.collections.groups.push({
    _id: groupId,
    name: 'Confirm Trip',
    owner: alice.personId,
    members: [alice.personId, bob.personId, carol.personId],
    groupSecret: 'sec-confirm',
    archivedAt: null,
  });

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

  const signed = async (
    method: string,
    apiPath: string,
    actor: Actor,
    body?: unknown,
    nonce = `n-${newObjectId()}`
  ) => {
    const rawBody = body !== undefined ? JSON.stringify(body) : '';
    const ts = String(Date.now());
    const headers: Record<string, string> = {
      'x-person-id': actor.personId,
      'x-nonce': nonce,
      'x-timestamp': ts,
      'x-signature': actor.keyPair.signHttp(method, apiPath, nonce, rawBody, ts),
    };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${baseUrl}${apiPath}`, {
      method,
      headers,
      ...(body !== undefined ? { body: rawBody } : {}),
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null };
  };

  const balanceOf = (personId: string) =>
    db.collections.balances.find((b) => String(b.person) === personId)?.amountPaise ?? 0;
  const close = () => new Promise<void>((resolve) => server.close(() => resolve()));

  return { db, groupId, alice, bob, carol, signed, balanceOf, invalidations, close };
}

const split3 = (a: string, b: string, c: string, each: number) => [
  { id: a, share: each },
  { id: b, share: each },
  { id: c, share: each },
];

describe('payer-confirmed expenses', () => {
  it('self-paid expense stays immediate and an offline-style idempotent replay is identical', async (t) => {
    const ctx = await setup(t);
    const { alice, bob, carol, groupId } = ctx;
    try {
      const body = {
        description: 'Groceries',
        amount: 30,
        paid_by: alice.personId,
        split_details: split3(alice.personId, bob.personId, carol.personId, 10),
      };
      const path = `/groups/${groupId}/expenses`;
      const first = await ctx.signed('POST', path, alice, body, 'offline-replay-1');
      assert.equal(first.status, 201);
      assert.equal(first.json.status, 'active');
      assert.deepEqual(first.json.pendingPayerIds, []);
      assert.equal(ctx.balanceOf(alice.personId), 2000);
      assert.equal(ctx.balanceOf(bob.personId), -1000);

      const replay = await ctx.signed('POST', path, alice, body, 'offline-replay-1');
      assert.equal(replay.status, 201);
      assert.deepEqual(replay.json, first.json);
      assert.equal(ctx.db.collections.expenses.length, 1);
      assert.equal(ctx.balanceOf(alice.personId), 2000);

      // Omitting paid_by defaults to the signer: still immediate.
      const implicit = await ctx.signed('POST', path, bob, {
        description: 'Snacks',
        amount: 2,
        split_details: [{ id: alice.personId, share: 1 }, { id: bob.personId, share: 1 }],
      });
      assert.equal(implicit.status, 201);
      assert.equal(implicit.json.status, 'active');
      assert.equal(ctx.balanceOf(bob.personId), -900);
    } finally {
      await ctx.close();
    }
  });

  it('naming another payer creates a pending expense with no balance effect until that payer confirms', async (t) => {
    const ctx = await setup(t);
    const { alice, bob, carol, groupId } = ctx;
    try {
      const created = await ctx.signed('POST', `/groups/${groupId}/expenses`, alice, {
        description: 'Hotel',
        amount: 10_000_000,
        paid_by: bob.personId,
        split_details: [{ id: carol.personId, share: 10_000_000 }],
      });
      assert.equal(created.status, 201);
      assert.equal(created.json.status, 'pending');
      assert.deepEqual(created.json.pendingPayerIds.map(String), [bob.personId]);
      for (const p of [alice, bob, carol]) assert.equal(ctx.balanceOf(p.personId), 0);
      const lastInv = ctx.invalidations[ctx.invalidations.length - 1];
      assert.deepEqual(
        lastInv.keys.map((k) => k[2]).sort(),
        ['balances', 'expenses', 'settlements']
      );

      const listed = await ctx.signed('GET', `/groups/${groupId}/expenses`, carol);
      assert.equal(listed.status, 200);
      assert.equal(listed.json[0].status, 'pending');
      assert.deepEqual(listed.json[0].pendingPayerIds, [bob.personId]);

      const expenseId = String(created.json._id);
      const confirmPath = `/groups/${groupId}/expenses/${expenseId}/confirm`;

      // Non-payers (including the creator) cannot confirm.
      assert.equal((await ctx.signed('POST', confirmPath, carol, {})).status, 403);
      assert.equal((await ctx.signed('POST', confirmPath, alice, {})).status, 403);
      // Disputes are only for active expenses.
      await assert.rejects(() => disputeExpense(groupId, expenseId, carol.personId), /Only confirmed/);
      // Stale expectedVersion → 409.
      assert.equal((await ctx.signed('POST', confirmPath, bob, { expectedVersion: 7 })).status, 409);

      const confirmed = await ctx.signed('POST', confirmPath, bob, { expectedVersion: 1 });
      assert.equal(confirmed.status, 200);
      assert.equal(confirmed.json.status, 'active');
      assert.deepEqual(confirmed.json.pendingPayerIds, []);
      assert.equal(confirmed.json.version, 2);
      assert.equal(ctx.balanceOf(bob.personId), 1_000_000_000);
      assert.equal(ctx.balanceOf(carol.personId), -1_000_000_000);
      assert.equal(ctx.balanceOf(alice.personId), 0);

      // Confirming again is a conflict, not a double-apply.
      assert.equal((await ctx.signed('POST', confirmPath, bob, {})).status, 409);
      assert.equal(ctx.balanceOf(bob.personId), 1_000_000_000);
    } finally {
      await ctx.close();
    }
  });

  it('requires every pending payer to confirm before balances apply', async (t) => {
    const ctx = await setup(t);
    const { alice, bob, carol, groupId, db } = ctx;
    try {
      const expenseId = newObjectId();
      db.collections.expenses.push({
        _id: expenseId,
        group: groupId,
        description: 'Shared booking',
        amount: 30,
        amountPaise: 3000,
        paid_by: bob.personId,
        created_by: alice.personId,
        split_details: split3(alice.personId, bob.personId, carol.personId, 10).map((s) => ({
          ...s,
          sharePaise: 1000,
        })),
        status: 'pending',
        pendingPayerIds: [bob.personId, carol.personId],
        version: 1,
        deletedAt: null,
        disputes: [],
        createdAt: new Date(),
      });

      const afterBob = await confirmExpense(groupId, expenseId, bob.personId, 1);
      assert.equal(afterBob.status, 'pending');
      assert.deepEqual(afterBob.pendingPayerIds, [carol.personId]);
      for (const p of [alice, bob, carol]) assert.equal(ctx.balanceOf(p.personId), 0);
      await assert.rejects(() => confirmExpense(groupId, expenseId, bob.personId), /already confirmed/);

      const afterCarol = await confirmExpense(groupId, expenseId, carol.personId, 2);
      assert.equal(afterCarol.status, 'active');
      assert.equal(ctx.balanceOf(bob.personId), 2000);
      assert.equal(ctx.balanceOf(alice.personId), -1000);
      assert.equal(ctx.balanceOf(carol.personId), -1000);
    } finally {
      await ctx.close();
    }
  });

  it('a named payer can reject; rejected expenses never touch balances and the creator can fix or delete them', async (t) => {
    const ctx = await setup(t);
    const { alice, bob, carol, groupId } = ctx;
    try {
      const created = await addExpenseToGroup(
        groupId,
        {
          description: 'Dinner',
          amount: 30,
          paid_by: bob.personId as any,
          split_details: split3(alice.personId, bob.personId, carol.personId, 10) as any,
        },
        { personId: alice.personId }
      );
      const expenseId = String(created._id);

      const rejectPath = `/groups/${groupId}/expenses/${expenseId}/reject`;
      assert.equal((await ctx.signed('POST', rejectPath, carol, { reason: 'nope' })).status, 403);
      const rejected = await ctx.signed('POST', rejectPath, bob, { reason: '  I did not pay  ' });
      assert.equal(rejected.status, 200);
      assert.equal(rejected.json.status, 'rejected');
      assert.equal(rejected.json.rejectedBy.name, 'Bob');
      assert.equal(rejected.json.rejectedReason, 'I did not pay');
      for (const p of [alice, bob, carol]) assert.equal(ctx.balanceOf(p.personId), 0);
      await assert.rejects(() => confirmExpense(groupId, expenseId, bob.personId), /already rejected/);

      // Creator fixes it to pay herself → becomes active immediately.
      const fixed = await updateExpenseInGroup(
        groupId,
        expenseId,
        {
          description: 'Dinner',
          amount: 30,
          paid_by: alice.personId as any,
          split_details: split3(alice.personId, bob.personId, carol.personId, 10) as any,
        },
        alice.personId,
        2
      );
      assert.equal(fixed.status, 'active');
      assert.equal((fixed as any).rejectedBy, null);
      assert.equal(ctx.balanceOf(alice.personId), 2000);

      // A second rejected expense is deleted with no reversal.
      const second = await addExpenseToGroup(
        groupId,
        {
          description: 'Taxi',
          amount: 9,
          paid_by: carol.personId as any,
          split_details: split3(alice.personId, bob.personId, carol.personId, 3) as any,
        },
        { personId: alice.personId }
      );
      await rejectExpense(groupId, String(second._id), carol.personId);
      await deleteExpenseFromGroup(groupId, String(second._id), alice.personId, 2);
      assert.equal(ctx.balanceOf(alice.personId), 2000);
      assert.equal(ctx.balanceOf(carol.personId), -1000);
    } finally {
      await ctx.close();
    }
  });

  it('updating an active expense to name another payer reverses it and re-pends; pending edits recompute payers', async (t) => {
    const ctx = await setup(t);
    const { alice, bob, carol, groupId } = ctx;
    try {
      const created = await addExpenseToGroup(
        groupId,
        {
          description: 'Fuel',
          amount: 30,
          paid_by: alice.personId as any,
          split_details: split3(alice.personId, bob.personId, carol.personId, 10) as any,
        },
        { personId: alice.personId }
      );
      const expenseId = String(created._id);
      assert.equal(created.status, 'active');
      assert.equal(ctx.balanceOf(alice.personId), 2000);

      const repended = await updateExpenseInGroup(
        groupId,
        expenseId,
        {
          description: 'Fuel',
          amount: 30,
          paid_by: bob.personId as any,
          split_details: split3(alice.personId, bob.personId, carol.personId, 10) as any,
        },
        alice.personId,
        1
      );
      assert.equal(repended.status, 'pending');
      assert.equal(repended.version, 2);
      assert.deepEqual((repended.pendingPayerIds ?? []).map(String), [bob.personId]);
      for (const p of [alice, bob, carol]) assert.equal(ctx.balanceOf(p.personId), 0);

      const repointed = await updateExpenseInGroup(
        groupId,
        expenseId,
        {
          description: 'Fuel',
          amount: 30,
          paid_by: carol.personId as any,
          split_details: split3(alice.personId, bob.personId, carol.personId, 10) as any,
        },
        alice.personId,
        2
      );
      assert.equal(repointed.status, 'pending');
      assert.deepEqual((repointed.pendingPayerIds ?? []).map(String), [carol.personId]);
      for (const p of [alice, bob, carol]) assert.equal(ctx.balanceOf(p.personId), 0);
      await assert.rejects(() => confirmExpense(groupId, expenseId, bob.personId), /Only a payer named/);

      // Deleting the pending expense does not reverse anything.
      await deleteExpenseFromGroup(groupId, expenseId, alice.personId, 3);
      for (const p of [alice, bob, carol]) assert.equal(ctx.balanceOf(p.personId), 0);
    } finally {
      await ctx.close();
    }
  });

  it('treats legacy status-less expenses as active (listing, disputes, delete reversal)', async (t) => {
    const ctx = await setup(t);
    const { alice, bob, groupId, db } = ctx;
    try {
      const expenseId = newObjectId();
      db.collections.expenses.push({
        _id: expenseId,
        group: groupId,
        description: 'Legacy',
        amount: 20,
        amountPaise: 2000,
        paid_by: bob.personId,
        created_by: alice.personId,
        split_details: [
          { id: alice.personId, share: 10, sharePaise: 1000 },
          { id: bob.personId, share: 10, sharePaise: 1000 },
        ],
        version: 1,
        deletedAt: null,
        disputes: [],
        createdAt: new Date(),
      });
      db.collections.balances.find((b) => b.person === bob.personId)!.amountPaise = 1000;
      db.collections.balances.find((b) => b.person === alice.personId)!.amountPaise = -1000;

      const rows = (await getExpensesForGroup(groupId)) as any;
      assert.equal(rows[0].status, 'active');
      assert.deepEqual(rows[0].pendingPayerIds, []);

      const disputed = (await disputeExpense(groupId, expenseId, bob.personId, 'check')) as any;
      assert.equal(disputed.disputes.length, 1);
      await assert.rejects(() => confirmExpense(groupId, expenseId, bob.personId), /already confirmed/);

      await deleteExpenseFromGroup(groupId, expenseId, alice.personId);
      assert.equal(ctx.balanceOf(bob.personId), 0);
      assert.equal(ctx.balanceOf(alice.personId), 0);
    } finally {
      await ctx.close();
    }
  });
});
