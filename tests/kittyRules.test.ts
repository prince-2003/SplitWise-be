import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import {
  addExpenseToGroup,
  computeKittyPoolPaise,
  updateExpenseInGroup,
} from '@/services/expenses';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

function setup(t: any, kitty: { kittyEnabled?: boolean; kittyHolder?: 'alice' | null } = {}) {
  const db = new InMemoryMongoStore();
  db.install(t);
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  const groupId = newObjectId();
  const alice = newObjectId();
  const bob = newObjectId();
  const carol = newObjectId();
  for (const [id, name] of [
    [alice, 'Alice'],
    [bob, 'Bob'],
    [carol, 'Carol'],
  ]) {
    db.collections.persons.push({ _id: id, name, email: `${name}@kitty.test`, publicKeys: [] });
  }
  db.collections.groups.push({
    _id: groupId,
    name: 'Goa',
    owner: alice,
    members: [alice, bob, carol],
    archivedAt: null,
    kittyEnabled: kitty.kittyEnabled ?? true,
    kittyHolder: kitty.kittyHolder === null ? null : alice,
  });
  const add = (actor: string, data: Record<string, any>) =>
    addExpenseToGroup(groupId, { description: 'k', ...data } as any, { personId: actor });
  const topup = (actor: string, amount: number, extra: Record<string, any> = {}) =>
    add(actor, {
      amount,
      paid_by: actor,
      kind: 'kitty_topup',
      split_details: [{ id: alice, share: amount }],
      ...extra,
    });
  const balanceOf = (personId: string) =>
    db.collections.balances.find((b) => String(b.person) === personId)?.amountPaise ?? 0;
  return { db, groupId, alice, bob, carol, add, topup, balanceOf };
}

describe('server-enforced trip kitty rules', () => {
  it('rule 1: kitty kinds/sources require an enabled kitty with a holder', async (t) => {
    const off = setup(t, { kittyEnabled: false });
    await assert.rejects(() => off.topup(off.bob, 100), /kitty isn't set up/);
    await assert.rejects(
      () =>
        off.add(off.alice, {
          amount: 10,
          paid_by: off.alice,
          source: 'kitty',
          split_details: [{ id: off.bob, share: 10 }],
        }),
      /kitty isn't set up/
    );
    // Standard expenses are unaffected.
    const std = await off.add(off.bob, {
      amount: 10,
      paid_by: off.bob,
      split_details: [{ id: off.alice, share: 10 }],
    });
    assert.equal(std.status, 'active');
  });

  it('rule 1: enabled kitty without a holder is rejected', async (t) => {
    const noHolder = setup(t, { kittyEnabled: true, kittyHolder: null });
    await assert.rejects(() => noHolder.topup(noHolder.bob, 100), /choose a holder/);
  });

  it('rule 2: top-ups are self-paid and 100% to the holder (holder may top up)', async (t) => {
    const k = setup(t);
    const ok = await k.topup(k.bob, 500);
    assert.equal(ok.status, 'active');
    assert.equal(k.balanceOf(k.bob), 50000);
    assert.equal(k.balanceOf(k.alice), -50000);

    // Naming someone else as the contributor is rejected (never pending).
    await assert.rejects(
      () =>
        k.add(k.bob, {
          amount: 100,
          paid_by: k.carol,
          kind: 'kitty_topup',
          split_details: [{ id: k.alice, share: 100 }],
        }),
      /your own money/
    );
    // The holder topping up moves no balance but grows the pool.
    const own = await k.topup(k.alice, 100);
    assert.equal(own.status, 'active');
    assert.equal(k.balanceOf(k.alice), -50000);
    await assert.rejects(
      () =>
        k.add(k.carol, {
          amount: 100,
          paid_by: k.carol,
          kind: 'kitty_topup',
          split_details: [
            { id: k.alice, share: 50 },
            { id: k.bob, share: 50 },
          ],
        }),
      /100% to the kitty holder/
    );
    await assert.rejects(
      () =>
        k.add(k.carol, {
          amount: 100,
          paid_by: k.carol,
          kind: 'kitty_topup',
          split_details: [{ id: k.carol, share: 100 }],
        }),
      /100% to the kitty holder/
    );
    assert.equal(k.db.collections.expenses.length, 2); // bob's + the holder's own top-up
  });

  it('rule 3: only the holder spends from or refunds the kitty, paying as themselves; overspend allowed', async (t) => {
    const k = setup(t);
    await k.topup(k.bob, 100);
    const spend = (actor: string, payer: string, amount: number) =>
      k.add(actor, {
        amount,
        paid_by: payer,
        source: 'kitty',
        split_details: [
          { id: k.bob, share: amount / 2 },
          { id: k.carol, share: amount / 2 },
        ],
      });
    await assert.rejects(() => spend(k.bob, k.alice, 40), /Only the kitty holder can pay/);
    await assert.rejects(() => spend(k.bob, k.bob, 40), /Only the kitty holder can pay/);
    await assert.rejects(() => spend(k.alice, k.bob, 40), /paid by the kitty holder/);

    const fine = await spend(k.alice, k.alice, 40);
    assert.equal(fine.status, 'active');
    // Overspending the pool (holder fronting money) is allowed.
    const over = await spend(k.alice, k.alice, 200);
    assert.equal(over.status, 'active');
    assert.equal(computeKittyPoolPaise(k.db.collections.expenses), 10000 - 4000 - 20000);

    await assert.rejects(
      () =>
        k.add(k.bob, {
          amount: 10,
          paid_by: k.alice,
          kind: 'kitty_refund',
          split_details: [{ id: k.bob, share: 10 }],
        }),
      /Only the kitty holder can refund/
    );
  });

  it('rule 4: refunds are capped by the server-side pool of ACTIVE expenses (409)', async (t) => {
    const k = setup(t);
    await k.topup(k.bob, 100);
    await k.topup(k.carol, 50);
    // A pending (unconfirmed) top-up must not count toward the pool.
    k.db.collections.expenses.push({
      _id: newObjectId(),
      group: k.groupId,
      description: 'unconfirmed',
      amount: 1000,
      amountPaise: 100000,
      paid_by: k.bob,
      created_by: k.carol,
      kind: 'kitty_topup',
      source: 'personal',
      status: 'pending',
      pendingPayerIds: [k.bob],
      split_details: [{ id: k.alice, share: 1000, sharePaise: 100000 }],
      deletedAt: null,
      version: 1,
    });
    await k.add(k.alice, {
      amount: 30,
      paid_by: k.alice,
      source: 'kitty',
      split_details: [{ id: k.bob, share: 30 }],
    });
    // Pool = 100 + 50 - 30 = 120.
    const refund = (amount: number) =>
      k.add(k.alice, {
        amount,
        paid_by: k.alice,
        kind: 'kitty_refund',
        split_details: [
          { id: k.bob, share: amount / 2 },
          { id: k.carol, share: amount / 2 },
        ],
      });
    await assert.rejects(
      () => refund(120.02),
      (err: any) => {
        assert.equal(err.statusCode, 409);
        assert.match(err.message, /₹120\.00 available/);
        return true;
      }
    );
    const r1 = await refund(100);
    assert.equal(r1.status, 'active');
    await assert.rejects(() => refund(20.02), /₹20\.00 available/);

    // Editing a refund re-checks the cap without counting itself.
    const grown = await updateExpenseInGroup(
      k.groupId,
      String(r1._id),
      {
        description: 'refund',
        amount: 120,
        paid_by: k.alice as any,
        split_details: [
          { id: k.bob as any, share: 60 },
          { id: k.carol as any, share: 60 },
        ],
      },
      k.alice,
      1
    );
    assert.equal(grown.amountPaise, 12000);
    await assert.rejects(
      () =>
        updateExpenseInGroup(
          k.groupId,
          String(r1._id),
          {
            description: 'refund',
            amount: 121,
            paid_by: k.alice as any,
            split_details: [{ id: k.bob as any, share: 121 }],
          },
          k.alice,
          2
        ),
      /more than what's left/
    );
  });

  it('rule 5: disabling the kitty keeps history but validates new writes', async (t) => {
    const k = setup(t);
    await k.topup(k.bob, 100);
    const group = k.db.collections.groups[0];
    group.kittyEnabled = false;
    assert.equal(k.db.collections.expenses.length, 1);
    assert.equal(k.db.collections.expenses[0].kind, 'kitty_topup');
    await assert.rejects(() => k.topup(k.carol, 10), /kitty isn't set up/);

    // Changing the holder: the old holder can no longer spend from the kitty.
    // Aborted transactions restore a snapshot, so re-read the group doc before mutating it.
    const groupNow = k.db.collections.groups[0];
    groupNow.kittyEnabled = true;
    groupNow.kittyHolder = k.carol;
    await assert.rejects(
      () =>
        k.add(k.alice, {
          amount: 10,
          paid_by: k.alice,
          source: 'kitty',
          split_details: [{ id: k.bob, share: 10 }],
        }),
      /Only the kitty holder/
    );
    assert.equal(k.balanceOf(k.bob), 10000);
  });

  it('computeKittyPoolPaise skips pending, rejected and deleted expenses', () => {
    const rows = [
      { kind: 'kitty_topup', amountPaise: 1000 },
      { kind: 'kitty_topup', amountPaise: 500, status: 'pending' },
      { kind: 'kitty_topup', amountPaise: 700, status: 'rejected' },
      { kind: 'kitty_topup', amountPaise: 900, deletedAt: new Date() },
      { kind: 'standard', source: 'kitty', amountPaise: 300, status: 'active' },
      { kind: 'kitty_refund', source: 'kitty', amountPaise: 200 },
    ];
    assert.equal(computeKittyPoolPaise(rows), 500);
  });
});
