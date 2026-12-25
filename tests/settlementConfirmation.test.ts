import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import {
  confirmSettlement,
  getSettlementHistory,
  getSettlements,
  recordSettlement,
  rejectSettlement,
  voidSettlement,
} from '@/services/expenses';
import { leaveGroup } from '@/services/group';
import { recordSettlementHandler } from '@/controllers/expenses';
import { rejectSettlementSchema, settlementSchema } from '@/middleware/validate';
import { readSettlementStatus } from '@/models/settlement';
import { IdempotencyRecord } from '@/models/idempotency';
import { createNudge } from '@/services/nudges';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { createMockReq, createMockRes, newObjectId } from './helpers/testUtils';

/**
 * Seeds a group where Debtor owes Creditor 100.00 and Other is settled (0).
 * Balances are seeded directly so these tests only exercise the settlement lifecycle.
 */
function setup(t: any) {
  const db = new InMemoryMongoStore();
  db.install(t);
  const invalidations: { personIds: string[]; keys: string[][] }[] = [];
  t.mock.method(wsMod, 'notifyQueryInvalidation', (personIds: string[], keys: string[][]) => {
    invalidations.push({ personIds, keys });
    return true;
  });
  t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

  const owner = newObjectId();
  const debtor = newObjectId();
  const creditor = newObjectId();
  const groupId = newObjectId();

  db.collections.persons.push(
    { _id: owner, name: 'Owner', email: 'owner@stl.test', publicKeys: [] },
    { _id: debtor, name: 'Debtor', email: 'debtor@stl.test', publicKeys: [] },
    { _id: creditor, name: 'Creditor', email: 'creditor@stl.test', publicKeys: [] }
  );
  db.collections.groups.push({
    _id: groupId,
    name: 'Settle Group',
    owner,
    members: [owner, debtor, creditor],
    groupSecret: 'sec-stl',
  });
  const seed = (person: string, paise: number) =>
    db.collections.balances.push({
      _id: newObjectId(),
      person,
      group: groupId,
      amount: paise / 100,
      amountPaise: paise,
      publicKeys: [],
      claimToken: null,
    });
  seed(owner, 0);
  seed(debtor, -10000);
  seed(creditor, 10000);

  const paiseOf = (person: string) =>
    db.collections.balances.find((b) => b.person === person && b.group === groupId)?.amountPaise;
  const stlDoc = (id: unknown) => db.collections.settlements.find((s) => s._id === String(id));

  return { db, owner, debtor, creditor, groupId, paiseOf, stlDoc, invalidations };
}

describe('creditor-confirmed settlements', () => {
  it('debtor-recorded settlement is pending and leaves balances unchanged; creditor confirm applies them', async (t) => {
    const { debtor, creditor, groupId, paiseOf, stlDoc, invalidations } = setup(t);

    const stl = await recordSettlement(groupId, debtor, creditor, 40, 'UPI', { personId: debtor });
    assert.equal(stl.status, 'pending');
    assert.equal(stlDoc(stl._id).recordedBy, debtor);
    assert.equal(paiseOf(debtor), -10000);
    assert.equal(paiseOf(creditor), 10000);
    assert.deepEqual(invalidations[invalidations.length - 1].keys, [
      ['group', groupId, 'settlements'],
      ['group', groupId, 'settlementsHistory'],
      ['group', groupId, 'balances'],
    ]);
    assert.ok(invalidations[invalidations.length - 1].personIds.includes(creditor));

    // Suggestions count the pending payment as sent, so nobody is asked to send it twice.
    const suggestions = await getSettlements(groupId);
    assert.equal(suggestions[0].amount, 60);

    const confirmed = (await confirmSettlement(groupId, String(stl._id), creditor, { personId: creditor }))!;
    assert.equal(confirmed.status, 'confirmed');
    assert.ok(confirmed.confirmedAt instanceof Date);
    assert.equal(confirmed.respondedBy, creditor);
    assert.equal(paiseOf(debtor), -6000);
    assert.equal(paiseOf(creditor), 6000);

    // Confirming twice is a conflict, not a double-apply.
    await assert.rejects(
      () => confirmSettlement(groupId, String(stl._id), creditor),
      (err: any) => err.statusCode === 409
    );
    assert.equal(paiseOf(debtor), -6000);
  });

  it('a fully pending debt is neither suggested nor open to a reminder', async (t) => {
    const { debtor, creditor, groupId } = setup(t);
    await recordSettlement(groupId, debtor, creditor, 100);

    assert.deepEqual(await getSettlements(groupId), []);
    await assert.rejects(() => createNudge(groupId, creditor, debtor), /does not owe you/);
  });

  it('only the creditor can confirm or reject (403 for the debtor and third parties)', async (t) => {
    const { owner, debtor, creditor, groupId, paiseOf } = setup(t);
    const stl = await recordSettlement(groupId, debtor, creditor, 10);

    for (const who of [debtor, owner]) {
      await assert.rejects(
        () => confirmSettlement(groupId, String(stl._id), who),
        (err: any) => err.statusCode === 403
      );
      await assert.rejects(
        () => rejectSettlement(groupId, String(stl._id), who),
        (err: any) => err.statusCode === 403
      );
    }
    assert.equal(paiseOf(debtor), -10000);
  });

  it('creditor reject marks the settlement rejected without moving balances', async (t) => {
    const { debtor, creditor, groupId, paiseOf, stlDoc } = setup(t);
    const stl = await recordSettlement(groupId, debtor, creditor, 25);

    const rejected = (await rejectSettlement(groupId, String(stl._id), creditor, '  never received  '))!;
    assert.equal(rejected.status, 'rejected');
    assert.equal(stlDoc(stl._id).rejectionReason, 'never received');
    assert.equal(stlDoc(stl._id).respondedBy, creditor);
    assert.equal(paiseOf(debtor), -10000);
    assert.equal(paiseOf(creditor), 10000);

    await assert.rejects(
      () => confirmSettlement(groupId, String(stl._id), creditor),
      (err: any) => err.statusCode === 409
    );
  });

  it('debtor cancels a pending settlement via DELETE; creditor DELETE on pending counts as reject', async (t) => {
    const { debtor, creditor, groupId, paiseOf, stlDoc } = setup(t);
    const a = await recordSettlement(groupId, debtor, creditor, 10);
    const b = await recordSettlement(groupId, debtor, creditor, 10);

    await voidSettlement(groupId, String(a._id), debtor);
    assert.equal(stlDoc(a._id).status, 'cancelled');
    await voidSettlement(groupId, String(b._id), creditor);
    assert.equal(stlDoc(b._id).status, 'rejected');
    assert.equal(paiseOf(debtor), -10000);
    assert.equal(paiseOf(creditor), 10000);

    // Cancelled settlements cannot be cancelled/voided again.
    await assert.rejects(
      () => voidSettlement(groupId, String(a._id), debtor),
      (err: any) => err.statusCode === 409
    );
  });

  it('voiding a confirmed settlement reverses balances and keeps a voided tombstone', async (t) => {
    const { db, debtor, creditor, groupId, paiseOf, stlDoc } = setup(t);
    const stl = await recordSettlement(groupId, debtor, creditor, 30);
    await confirmSettlement(groupId, String(stl._id), creditor);
    assert.equal(paiseOf(debtor), -7000);

    await voidSettlement(groupId, String(stl._id), debtor);
    assert.equal(paiseOf(debtor), -10000);
    assert.equal(paiseOf(creditor), 10000);
    assert.equal(db.collections.settlements.length, 1);
    assert.equal(stlDoc(stl._id).status, 'voided');
    assert.equal(stlDoc(stl._id).voidedBy, debtor);

    // A second void must not reverse balances again.
    await assert.rejects(
      () => voidSettlement(groupId, String(stl._id), creditor),
      (err: any) => err.statusCode === 409
    );
    assert.equal(paiseOf(debtor), -10000);
  });

  it('creditor-recorded payment ({from, to: caller}) is confirmed immediately; third parties are forbidden', async (t) => {
    const { owner, debtor, creditor, groupId, paiseOf } = setup(t);

    const req = createMockReq({ params: { groupId }, body: { from: debtor, to: creditor, amount: 15 } });
    const res = createMockRes();
    res.locals.verifiedPersonId = creditor;
    res.locals.idempotencyKey = 'cred-rec';
    await recordSettlementHandler(req, res as any);
    assert.equal(res.statusCode, 201);
    assert.equal(res.body.status, 'confirmed');
    assert.ok(res.body.confirmedAt);
    assert.equal(paiseOf(debtor), -8500);
    assert.equal(paiseOf(creditor), 8500);

    // The owner cannot record a debtor->creditor payment on their behalf.
    const badReq = createMockReq({ params: { groupId }, body: { from: debtor, to: creditor, amount: 5 } });
    const badRes = createMockRes();
    badRes.locals.verifiedPersonId = owner;
    badRes.locals.idempotencyKey = 'cred-bad';
    await recordSettlementHandler(badReq, badRes as any);
    assert.equal(badRes.statusCode, 403);
    assert.equal(paiseOf(debtor), -8500);

    // Legacy {to, amount} shape from the debtor still works (now pending).
    const legacyReq = createMockReq({ params: { groupId }, body: { to: creditor, amount: 5 } });
    const legacyRes = createMockRes();
    legacyRes.locals.verifiedPersonId = debtor;
    legacyRes.locals.idempotencyKey = 'legacy';
    await recordSettlementHandler(legacyReq, legacyRes as any);
    assert.equal(legacyRes.statusCode, 201);
    assert.equal(legacyRes.body.status, 'pending');
    assert.equal(paiseOf(debtor), -8500);
  });

  it('pending totals to the same creditor cannot exceed what is owed (409)', async (t) => {
    const { debtor, creditor, groupId } = setup(t);
    await recordSettlement(groupId, debtor, creditor, 60);
    await recordSettlement(groupId, debtor, creditor, 40);
    await assert.rejects(
      () => recordSettlement(groupId, debtor, creditor, 0.01),
      (err: any) => err.statusCode === 409 && /awaiting confirmation/.test(err.message)
    );
  });

  it('confirm re-validates against current balances and 409s when they changed', async (t) => {
    const { db, debtor, creditor, groupId, paiseOf, stlDoc } = setup(t);
    const stl = await recordSettlement(groupId, debtor, creditor, 80);

    // Balances move (e.g. an expense was deleted) so only 50 is now owed.
    db.collections.balances.find((b) => b.person === debtor)!.amountPaise = -5000;
    db.collections.balances.find((b) => b.person === creditor)!.amountPaise = 5000;

    await assert.rejects(
      () => confirmSettlement(groupId, String(stl._id), creditor),
      (err: any) => err.statusCode === 409 && /no longer be confirmed/.test(err.message)
    );
    assert.equal(stlDoc(stl._id).status, 'pending');
    assert.equal(paiseOf(debtor), -5000);
    assert.equal(paiseOf(creditor), 5000);
  });

  it('legacy settlement docs without a status are treated as confirmed (history + void)', async (t) => {
    const { db, debtor, creditor, groupId, paiseOf, stlDoc } = setup(t);
    const legacyId = newObjectId();
    db.collections.settlements.push({
      _id: legacyId,
      group: groupId,
      from: debtor,
      to: creditor,
      amount: 20,
      amountPaise: 2000,
      settledAt: new Date(),
    });
    assert.equal(readSettlementStatus({}), 'confirmed');

    const history = (await getSettlementHistory(groupId)) as any;
    assert.equal(history.length, 1);
    assert.equal(history[0].status, 'confirmed');

    // Legacy docs are not pending, so they can't be confirmed again...
    await assert.rejects(
      () => confirmSettlement(groupId, legacyId, creditor),
      (err: any) => err.statusCode === 409
    );
    // ...but can be voided, which reverses their (already applied) effect.
    await voidSettlement(groupId, legacyId, creditor);
    assert.equal(stlDoc(legacyId).status, 'voided');
    assert.equal(paiseOf(debtor), -12000);
    assert.equal(paiseOf(creditor), 12000);
  });

  it('a pending settlement does not settle anything: the debtor still cannot leave', async (t) => {
    const { debtor, creditor, groupId } = setup(t);
    await recordSettlement(groupId, debtor, creditor, 100);
    await assert.rejects(() => leaveGroup(groupId, debtor), /unsettled balance/);
  });

  it('validation schemas accept the optional creditor `from` and reject reason', () => {
    const id = newObjectId();
    assert.equal(settlementSchema.safeParse({ to: id, amount: 1, from: id }).success, true);
    assert.equal(settlementSchema.safeParse({ to: id, amount: 1, from: 'nope' }).success, false);
    assert.equal(rejectSettlementSchema.safeParse(undefined).success, true);
    assert.equal(rejectSettlementSchema.safeParse({ reason: 'x'.repeat(201) }).success, false);
  });
});

describe('departing members close their pending ledger items', () => {
  it('leaving cancels pending settlements and rejects pending expenses that involve the member; history untouched', async (t) => {
    const { db, owner, creditor, groupId, invalidations } = setup(t);
    const leaver = newObjectId();
    db.collections.persons.push({ _id: leaver, name: 'Leaver', email: 'leaver@stl.test', publicKeys: [] });
    db.collections.groups[0].members.push(leaver);
    db.collections.balances.push({
      _id: newObjectId(), person: leaver, group: groupId, amount: 0, amountPaise: 0, publicKeys: [], claimToken: null,
    });

    const pendingStl = newObjectId();
    const confirmedStl = newObjectId();
    db.collections.settlements.push(
      { _id: pendingStl, group: groupId, from: leaver, to: creditor, amount: 5, amountPaise: 500, status: 'pending' },
      { _id: confirmedStl, group: groupId, from: leaver, to: creditor, amount: 5, amountPaise: 500, status: 'confirmed' }
    );
    const pendingInvolving = newObjectId();
    const pendingUnrelated = newObjectId();
    const activeInvolving = newObjectId();
    db.collections.expenses.push(
      { _id: pendingInvolving, group: groupId, description: 'Cab', amount: 10, paid_by: creditor, created_by: owner,
        status: 'pending', pendingPayerIds: [creditor], split_details: [{ id: leaver, share: 10 }] },
      { _id: pendingUnrelated, group: groupId, description: 'Tea', amount: 4, paid_by: creditor, created_by: owner,
        status: 'pending', pendingPayerIds: [creditor], split_details: [{ id: owner, share: 4 }] },
      { _id: activeInvolving, group: groupId, description: 'Old', amount: 6, paid_by: leaver, created_by: leaver,
        status: 'active', split_details: [{ id: leaver, share: 6 }] }
    );

    await leaveGroup(groupId, leaver, { personId: leaver });

    const stl = (id: string) => db.collections.settlements.find((s) => s._id === id);
    const exp = (id: string) => db.collections.expenses.find((e) => e._id === id);
    assert.equal(stl(pendingStl).status, 'cancelled');
    assert.equal(stl(confirmedStl).status, 'confirmed');
    assert.equal(exp(pendingInvolving).status, 'rejected');
    assert.deepEqual(exp(pendingInvolving).pendingPayerIds, []);
    assert.equal(exp(pendingUnrelated).status, 'pending');
    assert.equal(exp(activeInvolving).status, 'active');

    const keys = invalidations.flatMap((i) => i.keys).map((k) => k.join(':'));
    assert.ok(keys.includes(`group:${groupId}:expenses`));
    assert.ok(keys.includes(`group:${groupId}:settlementsHistory`));
  });
});
