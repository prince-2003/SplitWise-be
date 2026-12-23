import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import { addExpenseToGroup, getSettlements, getSettlementsWithKitty } from '@/services/expenses';
import { applyKittySetAside } from '@/services/ledger/kitty';
import { computeGroupSimplifiedDebts } from '@/services/nudges';
import { updateGroup } from '@/services/group/lifecycle';
import { formatSafeGroup } from '@/services/group/shared';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

const topup = (payer: string, holder: string, paise: number) => ({
  kind: 'kitty_topup', paid_by: payer, amountPaise: paise, split_details: [{ id: holder, sharePaise: paise }],
});
const spend = (holder: string, paise: number, ids: string[]) => ({
  source: 'kitty', paid_by: holder, amountPaise: paise,
  split_details: ids.map((id) => ({ id, sharePaise: paise / ids.length })),
});
const refund = (holder: string, paise: number, splits: Record<string, number>) => ({
  kind: 'kitty_refund', paid_by: holder, amountPaise: paise,
  split_details: Object.entries(splits).map(([id, sharePaise]) => ({ id, sharePaise })),
});
const grp = (members: string[], holder: string | null = 'A', enabled = true) => ({
  kittyEnabled: enabled, kittyHolder: holder, members,
});
const bal = (o: Record<string, number>) => new Map(Object.entries(o));
const obj = (m: Map<string, number>) => Object.fromEntries(m);

describe('applyKittySetAside', () => {
  const exps = [
    topup('B', 'A', 300000), topup('C', 'A', 300000), topup('A', 'A', 0),
    spend('A', 450000, ['A', 'B', 'C']),
  ].filter((e) => e.amountPaise > 0);
  const raw = bal({ A: -300000, B: 150000, C: 150000 });

  it('worked example: pool 150000 is set aside pro-rata', () => {
    const r = applyKittySetAside(raw, grp(['A', 'B', 'C']), exps);
    assert.deepEqual(obj(r.balances), { A: -150000, B: 75000, C: 75000 });
    assert.deepEqual(r.kitty, {
      setAsidePaise: 150000, holderId: 'A',
      stakes: [{ personId: 'B', paise: 75000 }, { personId: 'C', paise: 75000 }],
    });
  });

  it('holder top-ups are their own stake: equal contributors end even', () => {
    const e = [topup('A', 'A', 300000), topup('B', 'A', 300000), topup('C', 'A', 300000), spend('A', 450000, ['A', 'B', 'C'])];
    const r = applyKittySetAside(bal({ A: -300000, B: 150000, C: 150000 }), grp(['A', 'B', 'C']), e);
    assert.deepEqual(obj(r.balances), { A: 0, B: 0, C: 0 });
    assert.equal(r.kitty?.stakes.find((s) => s.personId === 'A')?.paise, 150000);
  });

  it('no change when disabled, no holder or negative pool', () => {
    assert.equal(applyKittySetAside(raw, grp(['A', 'B', 'C'], 'A', false), exps).kitty, null);
    assert.equal(applyKittySetAside(raw, grp(['A', 'B', 'C'], null), exps).kitty, null);
    const over = [...exps, spend('A', 200000, ['A', 'B'])];
    const r = applyKittySetAside(raw, grp(['A', 'B', 'C']), over);
    assert.equal(r.kitty, null);
    assert.equal(r.balances, raw);
  });

  it('uneven contributions: remainder paise go by fractional remainder then id, sum exact', () => {
    const e = [topup('B', 'A', 100), topup('C', 'A', 100), topup('D', 'A', 100), spend('A', 200, ['A'])];
    // pool 100 over 3 equal stakes -> 33 each, 1 left -> lowest id (B) gets it
    const r = applyKittySetAside(bal({ A: 0, B: 0, C: 0, D: 0 }), grp(['A', 'B', 'C', 'D']), e);
    assert.deepEqual(r.kitty!.stakes.map((s) => [s.personId, s.paise]), [['B', 34], ['C', 33], ['D', 33]]);
    assert.equal([...r.balances.values()].reduce((a, b) => a + b, 0), 0);
    // 2:1 contributions, pool 100 -> 66.67/33.33 -> B gets the extra paise (larger remainder)
    const e2 = [topup('B', 'A', 200), topup('C', 'A', 100), spend('A', 200, ['A'])];
    const r2 = applyKittySetAside(bal({}), grp(['A', 'B', 'C']), e2);
    assert.deepEqual(r2.kitty!.stakes.map((s) => s.paise), [67, 33]);
  });

  it('partial refund reduces the refunded contributor stake', () => {
    const e = [topup('B', 'A', 300), topup('C', 'A', 300), refund('A', 100, { B: 100 })];
    // pool 500, contributions B 200, C 300
    const r = applyKittySetAside(bal({}), grp(['A', 'B', 'C']), e);
    assert.deepEqual(r.kitty!.stakes, [{ personId: 'B', paise: 200 }, { personId: 'C', paise: 300 }]);
  });

  it('ignores contributors who left, pending/deleted expenses', () => {
    const e = [
      topup('B', 'A', 300), topup('C', 'A', 300),
      { ...topup('B', 'A', 999), status: 'pending' }, { ...topup('B', 'A', 999), deletedAt: new Date() },
    ];
    const r = applyKittySetAside(bal({}), grp(['A', 'B']), e);
    assert.deepEqual(r.kitty!.stakes, [{ personId: 'B', paise: 600 }]);
    assert.equal(r.balances.get('A'), 600);
  });
});

describe('settle-up paths and kittyLog', () => {
  function setup(t: any) {
    const db = new InMemoryMongoStore();
    db.install(t);
    t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
    const groupId = newObjectId();
    const [a, b, c] = [newObjectId(), newObjectId(), newObjectId()];
    for (const [id, n] of [[a, 'A'], [b, 'B'], [c, 'C']]) {
      db.collections.persons.push({ _id: id, name: n, email: `${n}@k.test`, publicKeys: [] });
    }
    db.collections.groups.push({
      _id: groupId, name: 'Goa', owner: a, members: [a, b, c], archivedAt: null, kittyEnabled: true, kittyHolder: a,
    });
    return { db, groupId, a, b, c };
  }

  it('getSettlements and the nudge path return the same edges, with kitty info', async (t) => {
    const { groupId, a, b, c } = setup(t);
    const add = (actor: string, d: any) =>
      addExpenseToGroup(groupId, { description: 'k', ...d } as any, { personId: actor });
    for (const p of [b, c]) await add(p, { amount: 3000, paid_by: p, kind: 'kitty_topup', split_details: [{ id: a, share: 3000 }] });
    await add(a, { amount: 4500, paid_by: a, source: 'kitty', split_details: [a, b, c].map((id) => ({ id, share: 1500 })) });

    const edges = await computeGroupSimplifiedDebts(groupId);
    const viaSettlements = (await getSettlements(groupId)).map((s: any) => ({
      fromPersonId: String(s.from._id), toPersonId: String(s.to._id), amountPaise: Math.round(s.amount * 100),
    }));
    assert.deepEqual(edges, viaSettlements);
    assert.deepEqual(edges.map((e) => [e.fromPersonId, e.toPersonId, e.amountPaise]), [
      [a, b, 75000], [a, c, 75000],
    ]);
    const withKitty = await getSettlementsWithKitty(groupId);
    assert.equal(withKitty.kitty!.setAsidePaise, 150000);
  });

  it('updateGroup appends kittyLog only on real changes; serialized as strings', async (t) => {
    const { groupId, a, b } = setup(t);
    await updateGroup(groupId, a, { kittyEnabled: true, kittyHolder: a }); // no change
    await updateGroup(groupId, a, { kittyHolder: b });
    await updateGroup(groupId, a, { kittyEnabled: false });
    await updateGroup(groupId, a, { kittyHolder: null });
    const group = await (await import('@/models/group')).Group.findById(groupId).lean();
    const log = formatSafeGroup(group!).kittyLog;
    assert.deepEqual(log.map((e: any) => e.type), ['holder_changed', 'disabled', 'holder_cleared']);
    assert.equal(log[0].holderId, b);
    assert.equal(log[0].by, a);
    assert.equal(log[2].holderId, null);
    assert.match(log[0].at, /^\d{4}-\d\d-\d\dT/);
  });
});
