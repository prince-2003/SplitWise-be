import { describe, it, TestContext } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import * as webPushMod from '@/utils/webPush';
import { Nudge } from '@/models/nudge';
import { createNudge, listMyNudges, markNudgeRead } from '@/services/nudges';
import {
  addExpenseToGroup,
  clearExpenseDispute,
  confirmExpense,
  deleteExpenseFromGroup,
  disputeExpense,
  recordSettlement,
  updateExpenseInGroup,
  voidSettlement,
} from '@/services/expenses';
import { buildDeletedEmail } from '@/utils/accountConstants';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

/** Best-effort notices are written after the response, on the next ticks. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

function setup(t: TestContext) {
  const db = new InMemoryMongoStore();
  db.install(t);
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
  const pushes: string[] = [];
  const names = new Map<string, string>();
  t.mock.method(webPushMod, 'sendPushToPerson', async (id: string, payload: any) => {
    assert.deepEqual(Object.keys(payload).sort(), ['groupId', 'kind']);
    pushes.push(`${names.get(id)}:${payload.kind}`);
    return { enabled: true, sent: 1, pruned: 0 };
  });
  const groupId = newObjectId();
  const [alice, bob, carol, dan] = ['Alice', 'Bob', 'Carol', 'Dan'].map((name) => {
    const id = newObjectId();
    names.set(id, name);
    db.collections.persons.push({ _id: id, name, email: `${name.toLowerCase()}@notices.test`, publicKeys: [] });
    db.collections.balances.push({ _id: newObjectId(), person: id, group: groupId, amount: 0, amountPaise: 0 });
    return id;
  });
  db.collections.groups.push({
    _id: groupId, name: 'Trip', owner: dan, members: [dan, alice, bob, carol], groupSecret: 's', archivedAt: null,
  });

  const body = (payer: string, shares: Record<string, number>, description = 'Dinner') => ({
    description,
    amount: Object.values(shares).reduce((a, b) => a + b, 0),
    paid_by: payer,
    split_details: Object.entries(shares).map(([id, share]) => ({ id, share })),
  });
  const add = async (actor: string, payer: string, shares: Record<string, number>, description?: string) =>
    String((await addExpenseToGroup(groupId, body(payer, shares, description) as any, { personId: actor }))._id);
  const edit = (id: string, by: string, payer: string, shares: Record<string, number>, version?: number, description?: string) =>
    updateExpenseInGroup(groupId, id, body(payer, shares, description) as any, by, version);
  const row = (id: string) => db.collections.expenses.find((e) => String(e._id) === id)!;
  const bal = (id: string) => db.collections.balances.find((b) => String(b.person) === id)!.amountPaise;
  return { db, groupId, alice, bob, carol, dan, pushes, add, edit, row, bal };
}

describe('notices about expenses', () => {
  it('add, edit and delete reach everyone with a share or the payer, except the actor', async (t) => {
    const c = setup(t);
    const id = await c.add(c.alice, c.alice, { [c.alice]: 10, [c.bob]: 10 });
    await settle();
    assert.deepEqual(c.pushes, ['Bob:expense_added']);
    c.pushes.length = 0;

    // Bob is dropped and Carol added: both are affected. Dan is not.
    await c.edit(id, c.alice, c.alice, { [c.alice]: 10, [c.carol]: 10 }, 1);
    await settle();
    assert.deepEqual(c.pushes.sort(), ['Bob:expense_edited', 'Carol:expense_edited']);
    c.pushes.length = 0;

    await deleteExpenseFromGroup(c.groupId, id, c.alice, 2);
    await settle();
    assert.deepEqual(c.pushes, ['Carol:expense_deleted']);
  });

  it('an expense naming another payer tells people only once it counts', async (t) => {
    const c = setup(t);
    const id = await c.add(c.alice, c.bob, { [c.alice]: 10, [c.bob]: 10, [c.carol]: 10 });
    await settle();
    assert.deepEqual(c.pushes, ['Bob:expense_confirm']);
    c.pushes.length = 0;
    await confirmExpense(c.groupId, id, c.bob);
    await settle();
    assert.deepEqual(c.pushes, ['Carol:expense_added'], 'not the confirmer, not the person who wrote it');
  });

  it('an edit that names another payer asks that payer and tells everyone else it changed', async (t) => {
    const c = setup(t);
    const id = await c.add(c.alice, c.alice, { [c.bob]: 10, [c.carol]: 10 });
    await settle();
    c.pushes.length = 0;
    await c.edit(id, c.alice, c.bob, { [c.bob]: 10, [c.carol]: 10 }, 1);
    await settle();
    assert.deepEqual(c.pushes.sort(), ['Bob:expense_confirm', 'Carol:expense_edited']);
    c.pushes.length = 0;

    // It counts for nobody now, so deleting it is no news.
    await deleteExpenseFromGroup(c.groupId, id, c.alice, 2);
    await settle();
    assert.deepEqual(c.pushes, []);
  });

  it('keeps one unread in-app notice per expense, apart from payment reminders', async (t) => {
    const c = setup(t);
    const id = await c.add(c.alice, c.alice, { [c.alice]: 10, [c.bob]: 10 });
    await settle();
    await c.edit(id, c.alice, c.alice, { [c.alice]: 20, [c.bob]: 20 }, 1, 'Late dinner');
    await settle();

    let inbox: any = await listMyNudges(c.bob);
    assert.deepEqual(inbox.nudges, [], 'installed clients render every nudge as a payment reminder');
    assert.equal(inbox.notices.length, 1);
    const [notice] = inbox.notices;
    assert.equal(notice.kind, 'expense_edited');
    assert.equal(notice.expenseTitle, 'Late dinner');
    assert.equal(String(notice.expenseId), id);
    assert.equal(notice.amount, 40);
    assert.equal(notice.from.name, 'Alice');

    // A notice must not use up the payment-reminder limits.
    await assert.doesNotReject(() => createNudge(c.groupId, c.alice, c.bob));
    inbox = await listMyNudges(c.bob);
    assert.equal(inbox.nudges.length, 1);
    assert.equal(inbox.notices.length, 1);

    await markNudgeRead(c.bob, String(notice._id));
    await deleteExpenseFromGroup(c.groupId, id, c.alice, 2);
    await settle();
    inbox = await listMyNudges(c.bob);
    assert.deepEqual(inbox.notices.map((n: any) => [n.kind, Boolean(n.readAt)]).sort(), [
      ['expense_deleted', false],
      ['expense_edited', true],
    ]);
  });

  it('a failing notification never fails the write', async (t) => {
    const c = setup(t);
    t.mock.method(webPushMod, 'sendPushToPerson', async () => { throw new Error('push down'); });
    t.mock.method(Nudge, 'bulkWrite', async () => { throw new Error('db down'); });
    const id = await c.add(c.alice, c.alice, { [c.alice]: 10, [c.bob]: 10 });
    await deleteExpenseFromGroup(c.groupId, id, c.alice, 1);
    await settle();
    assert.equal(c.bal(c.bob), 0);
  });

  it('push bodies are fixed text with no title, name or amount', () => {
    for (const kind of ['expense_added', 'expense_edited', 'expense_deleted', 'payment_voided'] as const) {
      const p = webPushMod.buildNoticePushPayload(kind, 'g1');
      assert.equal(p.kind, kind);
      assert.equal(p.url, '/?group=g1');
      assert.ok(!/₹|\d/.test(p.body));
    }
  });
});

describe('flags', () => {
  it('only the person who raised a flag can clear it', async (t) => {
    const c = setup(t);
    const id = await c.add(c.alice, c.alice, { [c.bob]: 10, [c.carol]: 10 });
    await disputeExpense(c.groupId, id, c.bob, 'No');
    await disputeExpense(c.groupId, id, c.carol, 'Nope');
    await assert.rejects(() => clearExpenseDispute(c.groupId, id, c.alice), (e: any) =>
      e.statusCode === 400 && /Only the person who raised/.test(e.message));
    assert.equal(c.row(id).disputes.length, 2);
    await clearExpenseDispute(c.groupId, id, c.bob);
    assert.deepEqual(c.row(id).disputes.map((d: any) => String(d.person)), [c.carol]);
  });

  it('whoever added the expense can clear flags from people who left or deleted their account, only those', async (t) => {
    const c = setup(t);
    const id = await c.add(c.dan, c.dan, { [c.alice]: 10, [c.bob]: 10, [c.carol]: 10 });
    for (const who of [c.alice, c.bob, c.carol]) await disputeExpense(c.groupId, id, who, 'No');
    const flaggers = () => c.row(id).disputes.map((d: any) => String(d.person));

    await assert.rejects(() => clearExpenseDispute(c.groupId, id, c.dan), /Only the person who raised/);

    c.db.collections.groups[0].members = [c.dan, c.alice, c.bob];
    c.db.collections.persons.find((p) => p._id === c.bob)!.email = buildDeletedEmail(c.bob);
    // Clearing your own flag leaves the others alone, whoever raised them.
    await clearExpenseDispute(c.groupId, id, c.alice);
    assert.deepEqual(flaggers(), [c.bob, c.carol]);
    await assert.rejects(() => clearExpenseDispute(c.groupId, id, c.alice), /Only the person who raised/);

    c.row(id).disputes.push({ person: c.alice, createdAt: new Date() });
    await clearExpenseDispute(c.groupId, id, c.dan);
    assert.deepEqual(flaggers(), [c.alice]);
  });
});

describe('notices about undone payments', () => {
  it('reach both sides of the payment, except whoever undid it', async (t) => {
    const c = setup(t);
    await c.add(c.alice, c.alice, { [c.bob]: 60 });
    const pay = async () =>
      String((await recordSettlement(c.groupId, c.bob, c.alice, 20, undefined, undefined, c.alice))._id);
    for (const [actor, told] of [
      [c.alice, [c.bob]],
      [c.bob, [c.alice]],
      [c.dan, [c.alice, c.bob]],
    ] as const) {
      const id = await pay();
      await settle();
      c.pushes.length = 0;
      c.db.collections.nudges = [];
      await voidSettlement(c.groupId, id, actor);
      await settle();
      assert.equal(c.bal(c.bob), -6000);
      const sent = c.db.collections.nudges.map((n) => [n.kind, String(n.from), String(n.to), n.amount]);
      assert.deepEqual(sent.sort(), told.map((to) => ['payment_voided', actor, to, 20]).sort());
      assert.equal(c.pushes.length, told.length);
      assert.ok(c.pushes.every((p) => p.endsWith(':payment_voided')));
    }
  });

  it('are not sent for a pending payment that is cancelled', async (t) => {
    const c = setup(t);
    await c.add(c.alice, c.alice, { [c.bob]: 60 });
    const id = String((await recordSettlement(c.groupId, c.bob, c.alice, 20))._id);
    await settle();
    c.pushes.length = 0;
    await voidSettlement(c.groupId, id, c.bob);
    await settle();
    assert.deepEqual(c.pushes, []);
  });
});
