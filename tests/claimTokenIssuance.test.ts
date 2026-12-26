import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { Person } from '@/models/user';
import { issueOneTimeClaimToken } from '@/services/group/shared';
import { unlockInvitedGroups } from '@/services/deviceAuth/accountLinks';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';

/**
 * Regression suite: an inviter must never be handed a claimToken for a member slot that belongs
 * to a REGISTERED user (account device keys, passkeys or recovery codes). Otherwise the inviter
 * can claim it with their own key and impersonate that user inside the group. Registered users
 * reach new groups from their own trusted device via POST /users/device-auth/unlock-invited.
 */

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

type Actor = { personId: string; keyPair: TestKeyPair };

async function signedFetch(
  baseUrl: string,
  method: string,
  apiPath: string,
  actor: Actor,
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

async function signup(baseUrl: string, name: string, email: string): Promise<Actor> {
  const kp = generateTestKeyPair();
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

async function unlockInvited(baseUrl: string, actor: Actor) {
  return signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', actor, {
    publicKeyJwk: actor.keyPair.publicKeyJwk,
    deviceLabel: 'Trusted device',
  });
}

describe('claimToken issuance never targets registered users', () => {
  it('createGroup: omits registered members, still issues for keyless invitees; registered member unlocks and creator keeps working', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice@ct.test');
      const bob = await signup(baseUrl, 'Bob', 'bob@ct.test');

      const created = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Trip',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'alice@ct.test' },
          { name: 'Bob', email: 'bob@ct.test' },
          { name: 'Kim', email: 'kim@ct.test' },
        ],
      });
      assert.equal(created.status, 201);
      const groupId = created.json.group._id as string;
      const memberIds = (created.json.group.members as any[]).map((m) => String(m?._id ?? m));
      const kimId = memberIds.find((id) => id !== alice.personId && id !== bob.personId)!;

      // Registered Bob and the creator get no token; keyless Kim still does (her only way in).
      assert.equal(created.json.claimTokens[bob.personId], undefined);
      assert.equal(created.json.claimTokens[alice.personId], undefined);
      assert.ok(created.json.claimTokens[kimId], 'keyless invitee must still receive a claimToken');

      // Bob's Balance exists (ledger relies on it) with no token and no keys yet.
      const bobBal: any = await Balance.findOne({ person: bob.personId, group: groupId }).lean();
      assert.ok(bobBal, 'Balance must exist for registered member');
      assert.equal(bobBal.claimToken ?? null, null);
      assert.equal((bobBal.publicKeys || []).length, 0);

      // Before unlocking, Bob cannot read the group's ledger with his account key.
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, bob)).status, 403);

      // Bob unlocks from his own trusted device and can then use the group.
      const unlocked = await unlockInvited(baseUrl, bob);
      assert.equal(unlocked.status, 200);
      assert.ok(
        (unlocked.json.groups as any[]).some((g) => g.groupId === groupId && g.groupSecret),
        'unlock-invited must return the new group secret'
      );
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, bob)).status, 200);

      // Creator flow is unaffected: Alice can add an expense right away.
      const expense = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, {
        description: 'Dinner',
        amount: 30,
        split_details: [
          { id: alice.personId, share: 10 },
          { id: bob.personId, share: 10 },
          { id: kimId, share: 10 },
        ],
      });
      assert.equal(expense.status, 201);
    } finally {
      await close();
    }
  });

  it('addMember: keyless email gets a token, registered user gets null and unlocks instead', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice2@ct.test');
      const carol = await signup(baseUrl, 'Carol', 'carol2@ct.test');

      const created = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Flat',
        category: 'apartment',
        members: [{ name: 'Alice', email: 'alice2@ct.test' }],
      });
      assert.equal(created.status, 201);
      const groupId = created.json.group._id as string;

      const addKeyless = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/members`, alice, {
        member: { name: 'Dan', email: 'dan2@ct.test' },
      });
      assert.equal(addKeyless.status, 200);
      assert.ok(addKeyless.json.claimToken, 'keyless invitee must still receive a claimToken');

      const addRegistered = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/members`, alice, {
        member: { name: 'Carol', email: 'carol2@ct.test' },
      });
      assert.equal(addRegistered.status, 200);
      assert.equal(addRegistered.json.claimToken, null);

      const carolBal: any = await Balance.findOne({ person: carol.personId, group: groupId }).lean();
      assert.ok(carolBal);
      assert.equal(carolBal.claimToken ?? null, null);

      const unlocked = await unlockInvited(baseUrl, carol);
      assert.equal(unlocked.status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, carol)).status, 200);
    } finally {
      await close();
    }
  });

  it('addMember: a full group (50 members) is refused with 400', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);
    try {
      const alice = await signup(baseUrl, 'Alice', 'alice3@ct.test');
      const created = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Big',
        category: 'apartment',
        members: [{ name: 'Alice', email: 'alice3@ct.test' }],
      });
      const groupId = created.json.group._id as string;
      const group = db.collections.groups.find((g: any) => String(g._id) === groupId);
      while (group.members.length < 50) {
        // Real persons: the service populates members, which drops dangling ids.
        const id = new mongoose.Types.ObjectId();
        db.collections.persons.push({ _id: id, name: `Filler ${group.members.length}`, email: `f${group.members.length}@ct.test` });
        group.members.push(id);
      }
      const res = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/members`, alice, {
        member: { name: 'Dan', email: 'dan3@ct.test' },
      });
      assert.equal(res.status, 400);
    } finally {
      await close();
    }
  });

  it('issueOneTimeClaimToken: passkey/recovery-code-only users get no token and stale tokens are invalidated', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice3@ct.test');
      const created = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Club',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'alice3@ct.test' },
          { name: 'Erin', email: 'erin3@ct.test' },
        ],
      });
      assert.equal(created.status, 201);
      const groupId = created.json.group._id as string;
      const erin: any = await Person.findOne({ email: 'erin3@ct.test' }).lean();
      const erinId = String(erin._id);
      const staleToken = created.json.claimTokens[erinId];
      assert.ok(staleToken, 'keyless Erin initially receives a token');

      // Erin later enrolls recovery codes only (no device keys on Person).
      await Person.updateOne(
        { _id: erinId },
        { $set: { recoveryCodes: [{ codeHash: 'h'.repeat(64), usedAt: null }] } }
      );

      // Re-issuing for her existing slot returns null and clears the stale token.
      assert.equal(await issueOneTimeClaimToken(erinId, groupId), null);
      const erinBal: any = await Balance.findOne({ person: erinId, group: groupId }).lean();
      assert.equal(erinBal.claimToken ?? null, null);

      // The previously handed-out token can no longer be claimed.
      const claim = await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': created.json.groupSecret },
        body: JSON.stringify({ claimToken: staleToken, publicKeyJwk: generateTestKeyPair().publicKeyJwk }),
      });
      assert.equal(claim.status, 403);

      // A passkey-only user gets no token for a brand-new slot either.
      const frank: any = await Person.create({ name: 'Frank', email: 'frank3@ct.test' });
      await Person.updateOne(
        { _id: frank._id },
        { $set: { passkeys: [{ credentialId: 'cred-1', publicKey: Buffer.from('pk'), counter: 0 }] } }
      );
      assert.equal(await issueOneTimeClaimToken(String(frank._id), groupId), null);
      const frankBal: any = await Balance.findOne({ person: frank._id, group: groupId }).lean();
      assert.ok(frankBal, 'Balance is still created for the member slot');
      assert.equal(frankBal.claimToken ?? null, null);
    } finally {
      await close();
    }
  });

  it('POST /groups/direct: registered friend gets no claimToken and unlocks the 1:1 ledger', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice4@ct.test');
      const bob = await signup(baseUrl, 'Bob', 'bob4@ct.test');

      const direct = await signedFetch(baseUrl, 'POST', '/groups/direct', alice, {
        friendId: bob.personId,
        friendEmail: 'bob4@ct.test',
      });
      assert.ok(direct.status === 200 || direct.status === 201, `unexpected status ${direct.status}`);
      const groupId = String(direct.json.group?._id ?? direct.json.groupId);
      assert.ok(groupId && groupId !== 'undefined', 'direct group id must be returned');
      assert.equal(direct.json.claimToken ?? null, null);

      // Caller can use the ledger immediately.
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, alice)).status, 200);

      const unlocked = await unlockInvited(baseUrl, bob);
      assert.equal(unlocked.status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, bob)).status, 200);
    } finally {
      await close();
    }
  });
});

describe('unlock-invited only unlocks for the key that asked', () => {
  it('rejects a different key and stores nothing', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);
    try {
      const dan = await signup(baseUrl, 'Dan', 'dan@ct.test');
      const planted = generateTestKeyPair();
      const res = await signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', dan, {
        publicKeyJwk: planted.publicKeyJwk,
      });
      assert.equal(res.status, 400);
      assert.equal(JSON.stringify(db.collections).includes(planted.publicKeyJwk.x), false);
    } finally {
      await close();
    }
  });

  it('does not put back a key removed while the request was running', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);
    try {
      const dan = await signup(baseUrl, 'Dan', 'dan2@ct.test');
      const removed = generateTestKeyPair();
      await assert.rejects(
        unlockInvitedGroups(dan.personId, removed.publicKeyJwk, undefined, {
          personId: dan.personId,
          kid: removed.kid,
        })
      );
      assert.equal(JSON.stringify(db.collections).includes(removed.publicKeyJwk.x), false);
    } finally {
      await close();
    }
  });
});
