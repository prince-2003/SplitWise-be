import { describe, it, TestContext } from 'node:test';
import assert from 'node:assert/strict';
import * as wsMod from '@/ws/deviceAuthWs';
import { runSupport } from '@/scripts/support';
import { addExpenseToGroup, recordSettlement, voidSettlement } from '@/services/expenses';
import { deleteMyAccount } from '@/services/user';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

const setup = (t: TestContext, group: Record<string, any> = {}) => {
  const db = new InMemoryMongoStore();
  db.install(t);
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  const groupId = newObjectId();
  const [alice, bob] = [newObjectId(), newObjectId()];
  for (const [id, name] of [[alice, 'Alice'], [bob, 'Bob']]) {
    db.collections.persons.push({ _id: id, name, email: `${name.toLowerCase()}@s.test`, publicKeys: [] });
    db.collections.balances.push({ _id: newObjectId(), person: id, group: groupId, amountPaise: 0, publicKeys: [{ kid: name }] });
  }
  db.collections.groups.push({ _id: groupId, name: 'Alice & Bob', owner: alice, members: [alice, bob], archivedAt: null, ...group });
  return { db, groupId, alice, bob };
};

/** Bob owes Alice 50 and has paid it, confirmed by Alice. */
const settledDebt = async (groupId: string, alice: string, bob: string) => {
  await addExpenseToGroup(
    groupId,
    { description: 'x', amount: 100, paid_by: alice, split_details: [{ id: alice, share: 50 }, { id: bob, share: 50 }] } as any,
    { personId: alice }
  );
  return String(((await recordSettlement(groupId, bob, alice, 50, undefined, { personId: alice })) as any)._id);
};

describe('voiding a payment', () => {
  it('is refused once one side has left the group', async (t) => {
    const { db, groupId, alice, bob } = setup(t);
    const settlementId = await settledDebt(groupId, alice, bob);
    db.collections.groups[0].members = [alice];

    await assert.rejects(() => voidSettlement(groupId, settlementId, alice), /left the group/);
    assert.ok(db.collections.balances.every((b) => b.amountPaise === 0));
  });
});

describe('account deletion', () => {
  it('takes the name out of 1:1 titles', async (t) => {
    const { db, alice } = setup(t, { directPairKey: 'pair' });
    await deleteMyAccount(alice, { confirmEmail: 'alice@s.test' });
    assert.equal(db.collections.groups[0].name, 'Bob & Deleted user');
  });

  it('takes the name out of titles of groups that started as 1:1', async (t) => {
    const { db, alice } = setup(t, { name: 'Alice, Bob & Alicent', convertedFromDirectAt: new Date() });
    await deleteMyAccount(alice, { confirmEmail: 'alice@s.test' });
    assert.equal(db.collections.groups[0].name, 'Deleted user, Bob & Alicent');
  });
});

describe('support script', () => {
  it('previews without --apply, then suspends and restores', async (t) => {
    const { db, alice } = setup(t);
    const person = () => db.collections.persons.find((p) => String(p._id) === alice)!;

    await runSupport(['suspend', 'alice@s.test']);
    assert.equal(person().email, 'alice@s.test');

    await runSupport(['suspend', 'alice@s.test', '--apply']);
    assert.equal(person().suspendedEmail, 'alice@s.test');
    assert.notEqual(person().email, 'alice@s.test');
    assert.deepEqual(db.collections.balances.find((b) => String(b.person) === alice)!.publicKeys, []);

    await runSupport(['unsuspend', 'alice@s.test', '--apply']);
    assert.equal(person().email, 'alice@s.test');
  });

  it('deletes a confirmed account without the emailed code the app asks for', async (t) => {
    const { db, alice } = setup(t);
    const person = () => db.collections.persons.find((p) => String(p._id) === alice)!;
    person().emailVerifiedAt = new Date();
    await assert.rejects(() => deleteMyAccount(alice, { confirmEmail: 'alice@s.test' }), { statusCode: 403 });
    await runSupport(['delete-account', 'alice@s.test', '--apply']);
    assert.notEqual(person().email, 'alice@s.test');
  });

  it('check-ledger reports only real mismatches', async (t) => {
    const { db, groupId, alice, bob } = setup(t);
    await settledDebt(groupId, alice, bob);
    assert.match((await runSupport(['check-ledger']))[0], /match/);

    db.collections.balances[0].amountPaise = 500;
    assert.match((await runSupport(['check-ledger']))[0], /stored 5, ledger says 0/);
  });

  it('deletes an expense for its creator only with --apply', async (t) => {
    const { db, groupId, alice, bob } = setup(t);
    await settledDebt(groupId, alice, bob);
    const id = String(db.collections.expenses[0]._id);

    await runSupport(['delete-expense', groupId, id]);
    assert.ok(!db.collections.expenses[0].deletedAt);
    await runSupport(['delete-expense', groupId, id, '--apply']);
    assert.ok(db.collections.expenses[0].deletedAt);
  });
});
