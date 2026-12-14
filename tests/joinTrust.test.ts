import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { addMember, createMemberRecoveryToken, joinGroup } from '@/services/group';
import { Person } from '@/models/user';
import { BadRequestError } from '@/utils/errors';
import { buildDeletedEmail } from '@/utils/accountConstants';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';

async function bootRealApp(t: any, db: InMemoryMongoStore) {
  db.install(t);

  const prevPort = process.env.PORT;
  process.env.PORT = '0';

  let capturedServer: http.Server | undefined;
  let capturedWss: any;
  const origCreateServer = http.createServer;
  t.mock.method(http, 'createServer', ((...args: any[]) => {
    capturedServer = origCreateServer.apply(http, args as any);
    return capturedServer;
  }) as any);

  const wsInitMod = require('@/ws/deviceAuthWs');
  const origInitWs = wsInitMod.initDeviceAuthWs;
  t.mock.method(wsInitMod, 'initDeviceAuthWs', (srv: http.Server) => {
    capturedWss = origInitWs(srv);
    return capturedWss;
  });

  t.mock.method(mongoose, 'connect', async () => mongoose);
  const origReadyState = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
  Object.defineProperty(mongoose.connection, 'readyState', { value: 1, configurable: true });

  const indexPath = require.resolve('@/index');
  delete require.cache[indexPath];
  require('@/index');

  for (let i = 0; i < 40 && (!capturedServer || !capturedServer.listening); i++) {
    await waitFor(15);
  }
  assert.ok(capturedServer?.listening, 'Expected real Express server to listen');
  const { port } = capturedServer!.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  const close = async () => {
    process.env.PORT = prevPort;
    if (origReadyState) {
      Object.defineProperty(mongoose.connection, 'readyState', origReadyState);
    }
    if (capturedWss) {
      for (const c of capturedWss.clients) c.terminate();
      await new Promise<void>((r) => capturedWss.close(() => r()));
    }
    if (capturedServer) {
      await new Promise<void>((r) => capturedServer!.close(() => r()));
    }
  };

  return { baseUrl, close };
}

async function signedFetch(
  baseUrl: string,
  method: string,
  apiPath: string,
  actor: { personId: string; keyPair: TestKeyPair },
  body?: unknown
) {
  const rawBody = body !== undefined ? JSON.stringify(body) : '';
  const nonce = `n-${newObjectId()}`;
  const timestamp = String(Date.now());
  const headers: Record<string, string> = {
    'x-person-id': actor.personId,
    'x-nonce': nonce,
    'x-timestamp': timestamp,
    'x-signature': actor.keyPair.signHttp(method, apiPath, nonce, rawBody, timestamp),
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${apiPath}`, {
    method,
    headers,
    ...(body !== undefined ? { body: rawBody } : {}),
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json };
}

async function signup(baseUrl: string, name: string, email: string, kp: TestKeyPair) {
  const res = await fetch(`${baseUrl}/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name,
      email,
      publicKeyJwk: kp.publicKeyJwk,
      emailProofToken: await seedEmailProof(email),
    }),
  });
  assert.equal(res.status, 201);
  const json: any = await res.json();
  assert.equal(json.keyRegistered, true);
  return { personId: json._id as string, keyPair: kp };
}

async function joinViaLink(
  baseUrl: string,
  groupId: string,
  groupSecret: string,
  body: { name: string; email: string; publicKeyJwk: Record<string, any> }
) {
  const res = await fetch(`${baseUrl}/groups/${groupId}/join`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null };
}

function silenceWs(t: any) {
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyGroupKicked', () => true);
}

describe('joinGroup account-trust hardening (pre-invited account takeover)', () => {
  it('brand-new joiner is group-only until it proves the email; an email already in use is refused; a proven key stays trusted', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice@jt.test', generateTestKeyPair());
      const created = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Group A',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'alice@jt.test' },
          { name: 'Bob', email: 'bob@jt.test' },
        ],
      });
      assert.equal(created.status, 201);
      const groupA = created.json.group._id as string;
      const secretA = created.json.groupSecret as string;
      const bobId = created.json.group.members[1] as string;

      // Mallory owns her own group, so she knows its invite secret.
      const mallory = await signup(baseUrl, 'Mallory', 'mallory@jt.test', generateTestKeyPair());
      const createdM = await signedFetch(baseUrl, 'POST', '/groups', mallory, {
        name: 'Mallory Group',
        category: 'party',
        members: [
          { name: 'Mallory', email: 'mallory@jt.test' },
          { name: 'Zed', email: 'zed@jt.test' },
        ],
      });
      assert.equal(createdM.status, 201);
      const groupM = createdM.json.group._id as string;
      const secretM = createdM.json.groupSecret as string;

      // 1. Brand-new email joins -> group-only; nothing is bound to the Person.
      const daveKp = generateTestKeyPair();
      const daveJoin = await joinViaLink(baseUrl, groupA, secretA, {
        name: 'Dave',
        email: 'dave@jt.test',
        publicKeyJwk: daveKp.publicKeyJwk,
      });
      assert.equal(daveJoin.status, 200);
      assert.equal(daveJoin.json.trustedForAccount, false);
      const daveId = daveJoin.json.personId as string;
      const davePerson = db.collections.persons.find((p) => p._id === daveId);
      assert.equal(davePerson.publicKeys.length, 0);
      const dave = { personId: daveId, keyPair: daveKp };
      const daveUnlockBefore = await signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', dave, {
        publicKeyJwk: daveKp.publicKeyJwk,
      });
      assert.equal(daveUnlockBefore.status, 403, 'a group-only key cannot act for the account');

      // 1b. Dave proves the inbox with the same key -> account-trusted.
      const daveUpgrade = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Dave',
          email: 'dave@jt.test',
          publicKeyJwk: daveKp.publicKeyJwk,
          emailProofToken: await seedEmailProof('dave@jt.test'),
        }),
      });
      assert.equal(daveUpgrade.status, 201);
      const daveUpgradeJson: any = await daveUpgrade.json();
      assert.equal(daveUpgradeJson.keyRegistered, true);
      assert.equal(daveUpgradeJson._id, daveId);
      assert.deepEqual(
        db.collections.persons.find((p) => p._id === daveId).publicKeys.map((k: any) => k.kid),
        [daveKp.kid]
      );
      const daveUnlock = await signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', dave, {
        publicKeyJwk: daveKp.publicKeyJwk,
      });
      assert.equal(daveUnlock.status, 200);

      // 2. Attack: Mallory joins HER group claiming Bob's (pre-invited, never claimed) email -> refused.
      const attackerKp = generateTestKeyPair();
      const hijack = await joinViaLink(baseUrl, groupM, secretM, {
        name: 'Bob',
        email: 'bob@jt.test',
        publicKeyJwk: attackerKp.publicKeyJwk,
      });
      assert.equal(hijack.status, 409);
      assert.equal(hijack.json.code, 'EMAIL_IN_USE');

      const bobPerson = db.collections.persons.find((p) => p._id === bobId);
      assert.equal(bobPerson.publicKeys.length, 0, 'attacker key must not be bound to Bob account');
      assert.equal(
        db.collections.balances.find((b) => b.person === bobId && b.group === groupM),
        undefined,
        'Bob must not be added to the attacker group'
      );
      const groupMDoc = db.collections.groups.find((g) => g._id === groupM);
      assert.ok(!groupMDoc.members.map(String).includes(bobId));
      // Bob's Group A balance still has no attacker key and its claim token is intact.
      const bobBalA = db.collections.balances.find((b) => b.person === bobId && b.group === groupA);
      assert.equal(bobBalA.publicKeys.length, 0);
      assert.ok(bobBalA.claimToken);

      // 3. Dave's already-trusted browser (same kid) joins another group -> stays trusted, no duplicate key.
      const daveJoinM = await joinViaLink(baseUrl, groupM, secretM, {
        name: 'Dave',
        email: 'dave@jt.test',
        publicKeyJwk: daveKp.publicKeyJwk,
      });
      assert.equal(daveJoinM.status, 200);
      assert.equal(daveJoinM.json.trustedForAccount, true);
      const daveAfter = db.collections.persons.find((p) => p._id === daveId);
      assert.deepEqual(daveAfter.publicKeys.map((k: any) => k.kid), [daveKp.kid]);
      const daveBalM = db.collections.balances.find((b) => b.person === daveId && b.group === groupM);
      assert.equal(daveBalM.publicKeys[0].trustedForAccount, true);

      // 4. Deleted-account email cannot be used to join.
      const ghost = await joinViaLink(baseUrl, groupA, secretA, {
        name: 'Ghost',
        email: buildDeletedEmail(bobId),
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      });
      assert.equal(ghost.status, 400);
    } finally {
      await close();
    }
  });

  it('Person with passkeys, recovery codes, or a device-auth request (but no publicKeys) cannot be joined as by someone else', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    silenceWs(t);

    const groupId = newObjectId();
    const ownerId = newObjectId();
    db.collections.persons.push({ _id: ownerId, name: 'Owner', email: 'owner@jt.test', publicKeys: [] });
    db.collections.groups.push({
      _id: groupId,
      name: 'Joinable',
      owner: ownerId,
      members: [ownerId],
      groupSecret: 'sec-jt',
    });

    const pkId = newObjectId();
    const rcId = newObjectId();
    const darId = newObjectId();
    db.collections.persons.push(
      {
        _id: pkId,
        name: 'Passkey User',
        email: 'pk@jt.test',
        publicKeys: [],
        passkeys: [{ credentialId: 'cred-1', counter: 0 }],
      },
      {
        _id: rcId,
        name: 'Recovery User',
        email: 'rc@jt.test',
        publicKeys: [],
        recoveryCodes: [{ codeHash: 'x', usedAt: null }],
      },
      { _id: darId, name: 'Pending User', email: 'dar@jt.test', publicKeys: [] }
    );
    db.collections.deviceAuthRequests.push({
      _id: newObjectId(),
      person: darId,
      kind: 'approval',
      status: 'pending',
    });

    for (const [id, name, email] of [
      [pkId, 'Passkey User', 'pk@jt.test'],
      [rcId, 'Recovery User', 'rc@jt.test'],
      [darId, 'Pending User', 'dar@jt.test'],
    ]) {
      const kp = generateTestKeyPair();
      // The email belongs to someone: a self-asserted join would impersonate them in this group.
      await assert.rejects(
        joinGroup(groupId, { name, email, publicKeyJwk: kp.publicKeyJwk }),
        (err: any) => err?.statusCode === 409 && err?.details?.code === 'EMAIL_IN_USE',
        String(email)
      );
      const p = db.collections.persons.find((x) => x._id === id);
      assert.equal(p.publicKeys.length, 0, `${email} Person.publicKeys must stay empty`);
      assert.equal(
        db.collections.balances.some((b) => b.person === id && b.group === groupId),
        false
      );
    }
  });

  it('downgrades to group-only when the conditional Person key bind loses a race', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    silenceWs(t);

    const groupId = newObjectId();
    const ownerId = newObjectId();
    db.collections.persons.push({ _id: ownerId, name: 'Owner', email: 'owner2@jt.test', publicKeys: [] });
    db.collections.groups.push({ _id: groupId, name: 'Race', owner: ownerId, members: [ownerId] });

    // Simulate a concurrent enrollment landing between the pristine check and the bind.
    t.mock.method(Person, 'updateOne', async () => ({ matchedCount: 0, modifiedCount: 0 }));

    const kp = generateTestKeyPair();
    const res = await joinGroup(groupId, { name: 'Racer', email: 'racer@jt.test', publicKeyJwk: kp.publicKeyJwk });
    assert.equal(res.trustedForAccount, false);
    const bal = db.collections.balances.find((b) => b.person === res.personId && b.group === groupId);
    assert.equal(bal.publicKeys[0].trustedForAccount, false);
  });

  it('rejects deleted-account emails in joinGroup/addMember and owner recovery links for deleted members', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    silenceWs(t);

    const groupId = newObjectId();
    const ownerId = newObjectId();
    const deletedId = newObjectId();
    db.collections.persons.push(
      { _id: ownerId, name: 'Owner', email: 'owner3@jt.test', publicKeys: [] },
      { _id: deletedId, name: 'Deleted user', email: buildDeletedEmail(deletedId), publicKeys: [] }
    );
    db.collections.groups.push({
      _id: groupId,
      name: 'Has Deleted',
      owner: ownerId,
      members: [ownerId, deletedId],
    });
    db.collections.balances.push({
      _id: newObjectId(),
      person: deletedId,
      group: groupId,
      amount: -5,
      amountPaise: -500,
      publicKeys: [],
    });

    const otherGroupId = newObjectId();
    db.collections.groups.push({ _id: otherGroupId, name: 'Other', owner: ownerId, members: [ownerId] });

    const deletedEmail = buildDeletedEmail(deletedId);
    const isBadRequest = (err: any) => {
      assert.ok(err instanceof BadRequestError);
      assert.equal(err.statusCode ?? 400, 400);
      return true;
    };

    await assert.rejects(
      () =>
        joinGroup(otherGroupId, {
          name: 'Deleted user',
          email: deletedEmail.toUpperCase(),
          publicKeyJwk: generateTestKeyPair().publicKeyJwk,
        }),
      isBadRequest
    );
    await assert.rejects(
      () => addMember(otherGroupId, { name: 'Deleted user', email: deletedEmail } as any),
      isBadRequest
    );
    await assert.rejects(() => createMemberRecoveryToken(groupId, ownerId, deletedId), isBadRequest);

    const other = db.collections.groups.find((g) => g._id === otherGroupId);
    assert.deepEqual(other.members, [ownerId]);
    const deletedBal = db.collections.balances.find((b) => b.person === deletedId);
    assert.equal(deletedBal.deviceLinkToken ?? null, null);
  });
});
