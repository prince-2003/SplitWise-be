import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import WebSocket from 'ws';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { seedEmailProof } from './helpers/emailProof';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';

interface ActorClient {
  name: string;
  email: string;
  personId: string;
  keyPair: TestKeyPair;
}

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
  assert.ok(capturedServer?.listening, 'Expected real Express + WS server to listen');
  const { port } = capturedServer!.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}/ws`;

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

  return { baseUrl, wsUrl, close };
}

async function signedFetch(
  baseUrl: string,
  method: string,
  apiPath: string,
  actor: { personId: string; keyPair: TestKeyPair },
  body?: unknown,
  nonce = `n-${newObjectId()}`,
  query = '',
  timestamp = String(Date.now())
) {
  const rawBody = body !== undefined ? JSON.stringify(body) : '';
  const fullPath = `${apiPath}${query}`;
  const sig = actor.keyPair.signHttp(method, fullPath, nonce, rawBody, timestamp);
  const headers: Record<string, string> = {
    'x-person-id': actor.personId,
    'x-nonce': nonce,
    'x-timestamp': timestamp,
    'x-signature': sig,
  };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(`${baseUrl}${fullPath}`, {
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

async function openAuthenticatedWs(
  wsUrl: string,
  actor: { personId: string; keyPair: TestKeyPair },
  groupScope?: { groupId: string; groupSecret: string }
) {
  const ws = new WebSocket(wsUrl);
  const messages: any[] = [];
  let closedCode: number | null = null;
  ws.on('message', (raw) => messages.push(JSON.parse(raw.toString())));
  ws.on('close', (code) => {
    closedCode = code;
  });

  await new Promise<void>((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });

  const nonce = `ws-${newObjectId()}`;
  const ts = String(Date.now());
  ws.send(
    JSON.stringify({
      type: 'auth_device',
      personId: actor.personId,
      ...(groupScope || {}),
      nonce,
      timestamp: ts,
      signature: actor.keyPair.signWs(nonce, ts),
    })
  );

  for (let i = 0; i < 30 && !messages.some((m) => m.type === 'auth_ok' || m.type === 'auth_error' || m.type === 'device:revoked'); i++) {
    await waitFor(15);
  }

  return {
    ws,
    messages,
    get closedCode() {
      return closedCode;
    },
    async waitForMessage(pred: (m: any) => boolean, timeoutMs = 1500) {
      const start = Date.now();
      while (Date.now() - start < timeoutMs) {
        const match = messages.find(pred);
        if (match) return match;
        await waitFor(15);
      }
      return null;
    },
  };
}

describe('Holistic Platform End-to-End Scenarios (Real Express + WS + Stateful In-Memory DB)', () => {
  it('Scenario 1: Full multi-user onboarding, anti-hijack, self-join, exact cent splits, settlement simplification & WS query:invalidate fan-out', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, wsUrl, close } = await bootRealApp(t, db);

    try {
      // 1. Alice signs up with her account ECDSA key -> keyRegistered: true, 0 groups
      const aliceKp = generateTestKeyPair();
      const signupAlice = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Alice',
          email: 'alice@splitr.app',
          publicKeyJwk: aliceKp.publicKeyJwk,
          deviceLabel: 'Alice Phone',
          emailProofToken: await seedEmailProof('alice@splitr.app'),
        }),
      });
      assert.equal(signupAlice.status, 201);
      const aliceData: any = await signupAlice.json();
      assert.equal(aliceData.keyRegistered, true);
      const alice: ActorClient = {
        name: 'Alice',
        email: 'alice@splitr.app',
        personId: aliceData._id,
        keyPair: aliceKp,
      };

      const initialGroups = await signedFetch(baseUrl, 'GET', '/users/me/groups', alice);
      assert.equal(initialGroups.status, 200);
      assert.deepEqual(initialGroups.json, []);

      // 2. Alice creates "Goa Trip" with pre-invited Bob & Carol (authenticated + idempotent; Alice key pre-registered)
      const createRes = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Goa Trip',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'alice@splitr.app' },
          { name: 'Bob', email: 'bob@splitr.app' },
          { name: 'Carol', email: 'carol@splitr.app' },
        ],
      });
      assert.equal(createRes.status, 201);
      const createdGroup: any = createRes.json;
      const groupId = createdGroup.group._id;
      const groupSecret = createdGroup.groupSecret;
      assert.equal(createdGroup.claimTokens[alice.personId], undefined);
      const bobId = createdGroup.group.members[1];
      const carolId = createdGroup.group.members[2];

      // 3. Attacker tries to hijack pre-invited Bob via POST /users -> keyRegistered MUST be false
      const attackerKp = generateTestKeyPair();
      const hijackRes = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Bob',
          email: 'bob@splitr.app',
          publicKeyJwk: attackerKp.publicKeyJwk,
        }),
      });
      assert.equal(hijackRes.status, 201);
      const hijackJson: any = await hijackRes.json();
      assert.equal(hijackJson.keyRegistered, false);

      const attackerGroups = await signedFetch(baseUrl, 'GET', '/users/me/groups', {
        personId: bobId,
        keyPair: attackerKp,
      });
      assert.equal(attackerGroups.status, 403);

      // 4. Bob & Carol claim their personal claimTokens. A claim link never proves who you are, so each
      //    claim carries a proof of the invitee's inbox (one-time code -> emailProofToken).
      //    Dave self-joins via /join as a guest (group-only) and upgrades with an email proof.
      const bobKp = generateTestKeyPair();
      const bobClaimRes = await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
        body: JSON.stringify({
          claimToken: createdGroup.claimTokens[bobId],
          publicKeyJwk: bobKp.publicKeyJwk,
          deviceLabel: 'Bob Phone',
          emailProofToken: await seedEmailProof('bob@splitr.app'),
        }),
      });
      assert.equal(bobClaimRes.status, 200);
      const bobClaimJson: any = await bobClaimRes.json();
      assert.equal(bobClaimJson.status, 'claimed');
      assert.equal(bobClaimJson.person.email, 'bob@splitr.app');
      assert.equal(bobClaimJson.trustedForAccount, true);
      assert.equal(bobClaimJson.personId, bobId);
      const bob: ActorClient = { name: 'Bob', email: 'bob@splitr.app', personId: bobId, keyPair: bobKp };
      assert.equal((await signedFetch(baseUrl, 'GET', '/users/me/groups', bob)).status, 200);
      // The earlier hijack attempt with Bob's email still gains nothing.
      const attackerAfterClaim = await signedFetch(baseUrl, 'GET', '/users/me/groups', {
        personId: bobId,
        keyPair: attackerKp,
      });
      assert.equal(attackerAfterClaim.status, 403);

      const carolKp = generateTestKeyPair();
      const carolClaimRes = await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
        body: JSON.stringify({
          claimToken: createdGroup.claimTokens[carolId],
          publicKeyJwk: carolKp.publicKeyJwk,
          deviceLabel: 'Carol Phone',
          emailProofToken: await seedEmailProof('carol@splitr.app'),
        }),
      });
      assert.equal(carolClaimRes.status, 200);
      const carol: ActorClient = { name: 'Carol', email: 'carol@splitr.app', personId: carolId, keyPair: carolKp };

      const daveKp = generateTestKeyPair();
      const daveJoinRes = await fetch(`${baseUrl}/groups/${groupId}/join`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
        body: JSON.stringify({
          name: 'Dave',
          email: 'dave@splitr.app',
          publicKeyJwk: daveKp.publicKeyJwk,
          deviceLabel: 'Dave Laptop',
        }),
      });
      assert.equal(daveJoinRes.status, 200);
      const daveJoinJson: any = await daveJoinRes.json();
      assert.equal(daveJoinJson.trustedForAccount, false);
      assert.equal(daveJoinJson.group.members.length, 4);
      const daveUpgrade = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Dave',
          email: 'dave@splitr.app',
          publicKeyJwk: daveKp.publicKeyJwk,
          emailProofToken: await seedEmailProof('dave@splitr.app'),
        }),
      });
      assert.equal(daveUpgrade.status, 201);
      assert.equal(((await daveUpgrade.json()) as any).keyRegistered, true);
      const dave: ActorClient = {
        name: 'Dave',
        email: 'dave@splitr.app',
        personId: daveJoinJson.personId,
        keyPair: daveKp,
      };

      // 5. Alice & Dave connect account-wide WebSockets; Bob connects a group-scoped WS
      const aliceWs = await openAuthenticatedWs(wsUrl, alice);
      const bobWs = await openAuthenticatedWs(wsUrl, bob, { groupId, groupSecret });
      const daveWs = await openAuthenticatedWs(wsUrl, dave);
      assert.ok(aliceWs.messages.some((m) => m.type === 'auth_ok'));
      assert.ok(bobWs.messages.some((m) => m.type === 'auth_ok'));
      assert.ok(daveWs.messages.some((m) => m.type === 'auth_ok'));

      // 6. Alice adds Eve via signed POST /groups/:groupId/members -> Eve claims -> Dave receives detail invalidation
      const addEve = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/members`, alice, {
        member: { name: 'Eve', email: 'eve@splitr.app' },
      });
      assert.equal(addEve.status, 200);
      const eveId = addEve.json.group.members.find((m: any) => m.name === 'Eve')._id;
      const eveKp = generateTestKeyPair();
      await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
        body: JSON.stringify({
          claimToken: addEve.json.claimToken,
          publicKeyJwk: eveKp.publicKeyJwk,
          emailProofToken: await seedEmailProof('eve@splitr.app'),
        }),
      });
      const eve: ActorClient = { name: 'Eve', email: 'eve@splitr.app', personId: eveId, keyPair: eveKp };

      const detailInv = await daveWs.waitForMessage(
        (m) =>
          m.type === 'query:invalidate' &&
          m.keys.some((k: string[]) => k[0] === 'group' && k[1] === groupId && k[2] === 'detail')
      );
      assert.ok(detailInv, 'Dave WS should receive group detail invalidation when Eve is added');

      // 7. Alice pays $10.00 split $3.34 / $3.33 / $3.33 (Alice / Bob / Carol)
      const exp1 = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, {
        description: 'Beach Lunch',
        amount: 10.0,
        paid_by: alice.personId,
        split_details: [
          { id: alice.personId, share: 3.34 },
          { id: bob.personId, share: 3.33 },
          { id: carol.personId, share: 3.33 },
        ],
      });
      assert.equal(exp1.status, 201);

      // Verify Bob & Dave receive expenses/balances/settlements invalidation with Alice's actorKid
      const expInv = await bobWs.waitForMessage(
        (m) =>
          m.type === 'query:invalidate' &&
          m.actorKid === alice.keyPair.kid &&
          m.keys.some((k: string[]) => k[2] === 'expenses') &&
          m.keys.some((k: string[]) => k[2] === 'balances') &&
          m.keys.some((k: string[]) => k[2] === 'settlements')
      );
      assert.ok(expInv, 'Bob WS should receive query:invalidate with actorKid');

      // 8. Bob pays $15.01 split $5.01 / $5.00 / $5.00 (Bob / Dave / Eve)
      const exp2 = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, bob, {
        description: 'Scooter Rental',
        amount: 15.01,
        paid_by: bob.personId,
        split_details: [
          { id: bob.personId, share: 5.01 },
          { id: dave.personId, share: 5.0 },
          { id: eve.personId, share: 5.0 },
        ],
      });
      assert.equal(exp2.status, 201);

      // 9. Carol records a $0.01 penny settlement to Alice -> WS invalidates settlementsHistory
      const stl1 = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/settlements`, carol, {
        to: alice.personId,
        amount: 0.01,
        note: 'Penny test',
      });
      assert.equal(stl1.status, 201);
      // Debtor-recorded settlements are pending until the creditor (Alice) confirms them.
      assert.equal(stl1.json.status, 'pending');
      const stl1Confirm = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/settlements/${stl1.json._id}/confirm`,
        alice
      );
      assert.equal(stl1Confirm.status, 200);
      assert.equal(stl1Confirm.json.status, 'confirmed');

      const stlInv = await daveWs.waitForMessage(
        (m) =>
          m.type === 'query:invalidate' &&
          m.keys.some((k: string[]) => k[2] === 'settlementsHistory')
      );
      assert.ok(stlInv, 'Dave WS should receive settlementsHistory invalidation');

      // 10. Check exact balances (sum === 0) & simplified settlements & history
      const balRes = await signedFetch(baseUrl, 'GET', `/groups/${groupId}/balances`, alice);
      assert.equal(balRes.status, 200);
      const balMap = new Map<string, number>(
        balRes.json.map((b: any) => [b.person._id, b.balance])
      );
      // Alice: +10 - 3.34 - 0.01 = +6.65
      // Bob: -3.33 + 15.01 - 5.01 = +6.67
      // Carol: -3.33 + 0.01 = -3.32
      // Dave: -5.00
      // Eve: -5.00
      assert.equal(balMap.get(alice.personId), 6.65);
      assert.equal(balMap.get(bob.personId), 6.67);
      assert.equal(balMap.get(carol.personId), -3.32);
      assert.equal(balMap.get(dave.personId), -5);
      assert.equal(balMap.get(eve.personId), -5);
      const netSum = Array.from(balMap.values()).reduce((a, b) => a + Math.round(b * 100), 0);
      assert.equal(netSum, 0);

      const stlRes = await signedFetch(baseUrl, 'GET', `/groups/${groupId}/settlements`, dave);
      assert.equal(stlRes.status, 200);
      assert.ok(stlRes.json.every((tx: any) => tx.amount > 0));

      const histRes = await signedFetch(baseUrl, 'GET', `/groups/${groupId}/settlements/history`, eve);
      assert.equal(histRes.status, 200);
      assert.equal(histRes.json.length, 1);
      assert.equal(histRes.json[0].amount, 0.01);
      assert.equal(histRes.json[0].status, 'confirmed');

      aliceWs.ws.terminate();
      bobWs.ws.terminate();
      daveWs.ws.terminate();
    } finally {
      await close();
    }
  });

  it('Scenario 2: Offline queue idempotency replay, 400 lock release, transaction rollback & 409 optimistic conflicts', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, wsUrl, close } = await bootRealApp(t, db);

    try {
      const aliceKp = generateTestKeyPair();
      const bobKp = generateTestKeyPair();
      const uRes = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Alice', email: 'alice2@splitr.app', publicKeyJwk: aliceKp.publicKeyJwk, emailProofToken: await seedEmailProof('alice2@splitr.app') }),
      });
      const aliceId = ((await uRes.json()) as any)._id;
      const gRes = await signedFetch(baseUrl, 'POST', '/groups', { personId: aliceId, keyPair: aliceKp }, {
        name: 'Offline Lab',
        category: 'house',
        members: [
          { name: 'Alice', email: 'alice2@splitr.app' },
          { name: 'Bob', email: 'bob2@splitr.app' },
        ],
      });
      const gJson: any = gRes.json;
      const groupId = gJson.group._id;
      const bobId = gJson.group.members[1];
      await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': gJson.groupSecret },
        body: JSON.stringify({
          claimToken: gJson.claimTokens[bobId],
          publicKeyJwk: bobKp.publicKeyJwk,
          emailProofToken: await seedEmailProof('bob2@splitr.app'),
        }),
      });

      const alice: ActorClient = { name: 'Alice', email: 'alice2@splitr.app', personId: aliceId, keyPair: aliceKp };
      const bob: ActorClient = { name: 'Bob', email: 'bob2@splitr.app', personId: bobId, keyPair: bobKp };
      const unlockAlice = await signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', alice, {
        publicKeyJwk: aliceKp.publicKeyJwk,
        deviceLabel: 'Alice Laptop',
      });
      assert.equal(unlockAlice.status, 200);
      assert.ok(unlockAlice.json.groups.some((g: any) => g.groupId === groupId));
      const bobWs = await openAuthenticatedWs(wsUrl, bob, { groupId, groupSecret: gJson.groupSecret });

      // 1. Bad split sum (400) -> transaction aborts, balances untouched, NO WS invalidation, lock released
      const badBody = {
        description: 'Bad Math',
        amount: 20,
        paid_by: alice.personId,
        split_details: [{ id: bob.personId, share: 19 }],
      };
      const badNonce = 'reuse-after-400-nonce';
      const badRes = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, badBody, badNonce);
      assert.equal(badRes.status, 400);
      await waitFor(40);
      assert.equal(bobWs.messages.some((m) => m.type === 'query:invalidate'), false);

      // 2. Reusing same nonce with valid payload after 400 succeeds (lock was released!)
      const goodBody = {
        description: 'Groceries',
        amount: 20,
        paid_by: alice.personId,
        split_details: [
          { id: alice.personId, share: 10 },
          { id: bob.personId, share: 10 },
        ],
      };
      const goodRes = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, goodBody, badNonce);
      assert.equal(goodRes.status, 201);
      const expenseId = goodRes.json._id;

      // 3. Replaying exact same nonce + payload returns cached 201 without creating a duplicate expense
      const replayRes = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, goodBody, badNonce);
      assert.equal(replayRes.status, 201);
      assert.equal(replayRes.json._id, expenseId);

      const listAfterReplay = await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, alice);
      assert.equal(listAfterReplay.json.length, 1);

      // 4. Reusing same nonce with tampered amount returns 409 conflict
      const tamperedRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/expenses`,
        alice,
        { ...goodBody, amount: 30 },
        badNonce
      );
      assert.equal(tamperedRes.status, 409);

      // 5. Bob (non-owner) attempting PUT with stale expectedVersion gets 403 (not 409)
      const bobPut = await signedFetch(baseUrl, 'PUT', `/groups/${groupId}/expenses/${expenseId}`, bob, {
        description: 'Hacked',
        amount: 20,
        paid_by: bob.personId,
        expectedVersion: 99,
        split_details: [{ id: alice.personId, share: 20 }],
      });
      assert.equal(bobPut.status, 403);

      // 6. Online Alice edits v1 -> v2; Offline Alice with stale expectedVersion: 1 gets 409 version_mismatch
      const updV2 = await signedFetch(baseUrl, 'PUT', `/groups/${groupId}/expenses/${expenseId}`, alice, {
        description: 'Groceries v2',
        amount: 24,
        paid_by: alice.personId,
        expectedVersion: 1,
        split_details: [
          { id: alice.personId, share: 12 },
          { id: bob.personId, share: 12 },
        ],
      });
      assert.equal(updV2.status, 200);
      assert.equal(updV2.json.version, 2);

      const stalePut = await signedFetch(baseUrl, 'PUT', `/groups/${groupId}/expenses/${expenseId}`, alice, {
        description: 'Offline Stale Edit',
        amount: 20,
        paid_by: alice.personId,
        expectedVersion: 1,
        split_details: [{ id: bob.personId, share: 20 }],
      });
      assert.equal(stalePut.status, 409);
      assert.equal(stalePut.json.reason, 'version_mismatch');
      assert.equal(stalePut.json.currentVersion, 2);

      // 7. Online Alice deletes v2; Offline Alice attempting stale DELETE (?expectedVersion=2) gets 409 deleted
      const delOk = await signedFetch(
        baseUrl,
        'DELETE',
        `/groups/${groupId}/expenses/${expenseId}`,
        alice,
        undefined,
        `del-${newObjectId()}`,
        '?expectedVersion=2'
      );
      assert.equal(delOk.status, 204);

      const staleDel = await signedFetch(
        baseUrl,
        'DELETE',
        `/groups/${groupId}/expenses/${expenseId}`,
        alice,
        undefined,
        `del-stale-${newObjectId()}`,
        '?expectedVersion=2'
      );
      assert.equal(staleDel.status, 409);
      assert.equal(staleDel.json.reason, 'deleted');

      const finalBals = await signedFetch(baseUrl, 'GET', `/groups/${groupId}/balances`, bob);
      assert.ok(finalBals.json.every((b: any) => b.balance === 0));

      bobWs.ws.terminate();
    } finally {
      await close();
    }
  });

  it('Scenario 3: Cross-device sign-in approval, account-link, 6th-device eviction & offline revocation WS replay', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, wsUrl, close } = await bootRealApp(t, db);

    try {
      // 1. Alice signs up on Phone (Device 1) and creates a group
      const phoneKp = generateTestKeyPair();
      const uRes = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Alice',
          email: 'alice3@splitr.app',
          publicKeyJwk: phoneKp.publicKeyJwk,
          deviceLabel: 'Device 1 Phone',
          emailProofToken: await seedEmailProof('alice3@splitr.app'),
        }),
      });
      const aliceId = ((await uRes.json()) as any)._id;
      const alicePhone: ActorClient = { name: 'Alice', email: 'alice3@splitr.app', personId: aliceId, keyPair: phoneKp };

      const gRes = await signedFetch(baseUrl, 'POST', '/groups', alicePhone, {
        name: 'Devices Group',
        category: 'office',
        members: [{ name: 'Alice', email: 'alice3@splitr.app' }],
      });
      assert.equal(gRes.status, 201);
      const gJson: any = gRes.json;
      assert.equal(gJson.claimTokens[aliceId], undefined);

      const phoneWs = await openAuthenticatedWs(wsUrl, alicePhone);

      // 2. Device 2 (Laptop) requests sign-in approval & watches via WS
      const laptopKp = generateTestKeyPair();
      const loginLaptop = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Alice',
          email: 'alice3@splitr.app',
          publicKeyJwk: laptopKp.publicKeyJwk,
          deviceLabel: 'Device 2 Laptop',
        }),
      });
      assert.equal(((await loginLaptop.json()) as any).keyRegistered, false);

      const reqApp = await fetch(`${baseUrl}/users/device-auth/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice3@splitr.app',
          publicKeyJwk: laptopKp.publicKeyJwk,
          deviceLabel: 'Device 2 Laptop',
        }),
      });
      const reqAppJson: any = await reqApp.json();
      assert.equal(reqAppJson.requiresApproval, true);
      assert.ok(reqAppJson.requestId && reqAppJson.pollToken);

      const pendingPush = await phoneWs.waitForMessage(
        (m) => m.type === 'device_auth:pending' && m.requests.some((r: any) => r._id === reqAppJson.requestId)
      );
      assert.ok(pendingPush, 'Phone WS must receive real-time device_auth:pending');

      // Laptop connects WS & watches requestId
      const laptopWatchWs = new WebSocket(wsUrl);
      const watchMsgs: any[] = [];
      laptopWatchWs.on('message', (raw) => watchMsgs.push(JSON.parse(raw.toString())));
      await new Promise<void>((r) => laptopWatchWs.once('open', () => r()));
      laptopWatchWs.send(
        JSON.stringify({
          type: 'watch_request',
          requestId: reqAppJson.requestId,
          pollToken: reqAppJson.pollToken,
        })
      );
      await waitFor(30);

      // Phone approves Laptop
      const approveRes = await signedFetch(
        baseUrl,
        'POST',
        `/users/device-auth/${reqAppJson.requestId}/respond`,
        alicePhone,
        { action: 'approve', code: reqAppJson.code }
      );
      assert.equal(approveRes.status, 200);
      assert.equal(approveRes.json.status, 'approved');

      for (let i = 0; i < 30 && !watchMsgs.some((m) => m.type === 'device_auth:resolved'); i++) {
        await waitFor(15);
      }
      const resolvedMsg = watchMsgs.find((m) => m.type === 'device_auth:resolved');
      assert.equal(resolvedMsg?.status, 'approved');
      assert.equal(resolvedMsg?.groups?.length, 1);

      laptopWatchWs.send(
        JSON.stringify({
          type: 'device_auth:resolved_ack',
          requestId: reqAppJson.requestId,
          pollToken: reqAppJson.pollToken,
        })
      );
      await waitFor(30);
      laptopWatchWs.terminate();

      const aliceLaptop: ActorClient = { name: 'Alice', email: 'alice3@splitr.app', personId: aliceId, keyPair: laptopKp };
      const laptopGroups = await signedFetch(baseUrl, 'GET', '/users/me/groups', aliceLaptop);
      assert.equal(laptopGroups.status, 200);
      assert.equal(laptopGroups.json.length, 1);

      // 3. Link Devices 3, 4, 5, and then 6 -> Device 1 (Phone) is evicted & closed with 4001!
      const extraClients: ActorClient[] = [];
      for (let i = 3; i <= 6; i++) {
        const linkTokRes = await signedFetch(baseUrl, 'POST', '/users/device-auth/account-link', aliceLaptop, {});
        assert.equal(linkTokRes.status, 201);
        const kp = generateTestKeyPair();
        const compRes = await fetch(`${baseUrl}/users/device-auth/account-link/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            accountLinkToken: linkTokRes.json.accountLinkToken,
            publicKeyJwk: kp.publicKeyJwk,
            deviceLabel: `Device ${i}`,
          }),
        });
        assert.equal(compRes.status, 200);
        extraClients.push({ name: 'Alice', email: 'alice3@splitr.app', personId: aliceId, keyPair: kp });
      }

      const phoneRevoked = await phoneWs.waitForMessage(
        (m) => m.type === 'device:revoked' && m.kid === phoneKp.kid
      );
      assert.ok(phoneRevoked, 'Evicted Device 1 WS must receive device:revoked');
      for (let i = 0; i < 40 && phoneWs.closedCode === null; i++) {
        await waitFor(100);
      }
      assert.equal(phoneWs.closedCode, 4001);

      // Evicted Phone can no longer call REST endpoints
      const phoneRejected = await signedFetch(baseUrl, 'GET', '/users/me/groups', alicePhone);
      assert.equal(phoneRejected.status, 403);

      // 4. Device 6 revokes offline Device 2 (Laptop); when Laptop connects WS later, it receives device:revoked & acks
      const device6 = extraClients[3];
      const revLaptop = await signedFetch(
        baseUrl,
        'DELETE',
        `/users/device-auth/devices/${laptopKp.kid}`,
        device6
      );
      assert.equal(revLaptop.status, 204);

      const laptopReconnectWs = await openAuthenticatedWs(wsUrl, aliceLaptop);
      const revNotice = await laptopReconnectWs.waitForMessage(
        (m) => m.type === 'device:revoked' && m.kid === laptopKp.kid
      );
      assert.ok(revNotice?.requestId);
      laptopReconnectWs.ws.send(
        JSON.stringify({ type: 'device:revoked_ack', requestId: revNotice.requestId })
      );
      for (let i = 0; i < 20 && laptopReconnectWs.closedCode === null; i++) {
        await waitFor(20);
      }
      assert.equal(laptopReconnectWs.closedCode, 4001);

      // Next reconnect by revoked Laptop gets auth_error (revocation was acked/completed)
      const laptopSecondWs = await openAuthenticatedWs(wsUrl, aliceLaptop);
      const authErr = await laptopSecondWs.waitForMessage((m) => m.type === 'auth_error');
      assert.equal(authErr?.code, 'device_auth_failed');
      laptopSecondWs.ws.terminate();
    } finally {
      await close();
    }
  });

  it('Scenario 4: Trust boundary isolation (secondary claim & owner recovery cannot escalate) and upgrade via account-link', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, wsUrl, close } = await bootRealApp(t, db);

    try {
      const phoneKp = generateTestKeyPair();
      const bobKp = generateTestKeyPair();

      const uAlice = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Alice', email: 'alice4@splitr.app', publicKeyJwk: phoneKp.publicKeyJwk, emailProofToken: await seedEmailProof('alice4@splitr.app') }),
      });
      const aliceId = ((await uAlice.json()) as any)._id;
      const alicePhone: ActorClient = { name: 'Alice', email: 'alice4@splitr.app', personId: aliceId, keyPair: phoneKp };

      // Create Group 1 (Alice + Bob) and Group 2 (Dave + Alice so Alice receives a claimToken for Group 2)
      const g1Res = (
        await signedFetch(baseUrl, 'POST', '/groups', alicePhone, {
          name: 'Group One',
          category: 'trip',
          members: [
            { name: 'Alice', email: 'alice4@splitr.app' },
            { name: 'Bob', email: 'bob4@splitr.app' },
          ],
        })
      ).json as any;
      const g1Id = g1Res.group._id;
      const bobId = g1Res.group.members[1];

      await fetch(`${baseUrl}/groups/${g1Id}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': g1Res.groupSecret },
        body: JSON.stringify({ claimToken: g1Res.claimTokens[bobId], publicKeyJwk: bobKp.publicKeyJwk }),
      });

      const daveKp4 = generateTestKeyPair();
      const uDave4 = await (
        await fetch(`${baseUrl}/users`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: 'Dave', email: 'dave4@splitr.app', publicKeyJwk: daveKp4.publicKeyJwk, emailProofToken: await seedEmailProof('dave4@splitr.app') }),
        })
      ).json() as any;
      const dave4: ActorClient = { name: 'Dave', email: 'dave4@splitr.app', personId: uDave4._id, keyPair: daveKp4 };

      const g2Res = (
        await signedFetch(baseUrl, 'POST', '/groups', dave4, {
          name: 'Group Two',
          category: 'food',
          members: [
            { name: 'Dave', email: 'dave4@splitr.app' },
            { name: 'Alice', email: 'alice4@splitr.app' },
          ],
        })
      ).json as any;
      const g2Id = g2Res.group._id;

      // Alice is a registered account, so Dave (the inviter) is never handed a claimToken for her slot.
      assert.equal(g2Res.claimTokens[aliceId], undefined);

      // 1. Alice gets a group-only key for Group 2 on an untrusted Cafe Browser via an owner-issued
      //    recovery link -> trustedForAccount: false
      const cafeKp = generateTestKeyPair();
      const cafeLink = await signedFetch(baseUrl, 'POST', `/groups/${g2Id}/members/${aliceId}/recover`, dave4);
      assert.equal(cafeLink.status, 200);
      const cafeClaim = await (
        await fetch(`${baseUrl}/groups/${g2Id}/devices/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-group-secret': g2Res.groupSecret },
          body: JSON.stringify({
            linkToken: cafeLink.json.linkToken,
            publicKeyJwk: cafeKp.publicKeyJwk,
            deviceLabel: 'Cafe Browser',
            emailProofToken: await seedEmailProof('alice4@splitr.app', 'group_recovery'),
          }),
        })
      ).json() as any;
      assert.equal(cafeClaim.trustedForAccount, false);
      const aliceCafe: ActorClient = { name: 'Alice', email: 'alice4@splitr.app', personId: aliceId, keyPair: cafeKp };

      // Cafe Browser CAN read/write in Group 2, CANNOT read Group 1 or account-wide routes
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${g2Id}/expenses`, aliceCafe)).status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${g1Id}/expenses`, aliceCafe)).status, 403);
      assert.equal((await signedFetch(baseUrl, 'GET', '/users/me/groups', aliceCafe)).status, 403);
      assert.equal((await signedFetch(baseUrl, 'GET', '/users/device-auth/pending', aliceCafe)).status, 403);
      assert.equal((await signedFetch(baseUrl, 'POST', '/users/device-auth/account-link', aliceCafe, {})).status, 403);
      assert.equal(
        (await signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', aliceCafe, { publicKeyJwk: cafeKp.publicKeyJwk })).status,
        403
      );

      // Untrusted Cafe WS does NOT receive device_auth:pending approval notifications
      const cafeWs = await openAuthenticatedWs(wsUrl, aliceCafe, {
        groupId: g2Id,
        groupSecret: g2Res.groupSecret,
      });
      const rogueKp = generateTestKeyPair();
      await fetch(`${baseUrl}/users/device-auth/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice4@splitr.app', publicKeyJwk: rogueKp.publicKeyJwk }),
      });
      await waitFor(50);
      assert.equal(cafeWs.messages.some((m) => m.type === 'device_auth:pending'), false);
      cafeWs.ws.terminate();

      // 2. Owner Recovery: Alice issues recovery link for Bob -> Bob completes on new device -> trustedForAccount: false
      const recLink = await signedFetch(baseUrl, 'POST', `/groups/${g1Id}/members/${bobId}/recover`, alicePhone);
      assert.equal(recLink.status, 200);
      const bobRecoveredKp = generateTestKeyPair();
      const recComp = await fetch(`${baseUrl}/groups/${g1Id}/devices/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': g1Res.groupSecret },
        body: JSON.stringify({
          linkToken: recLink.json.linkToken,
          publicKeyJwk: bobRecoveredKp.publicKeyJwk,
          deviceLabel: 'Bob Recovered',
          emailProofToken: await seedEmailProof('bob4@splitr.app', 'group_recovery'),
        }),
      });
      assert.equal(recComp.status, 200);
      const recCompJson: any = await recComp.json();
      assert.equal(recCompJson.trustedForAccount, false);

      const bobRec: ActorClient = { name: 'Bob', email: 'bob4@splitr.app', personId: bobId, keyPair: bobRecoveredKp };
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${g1Id}/expenses`, bobRec)).status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', '/users/me/groups', bobRec)).status, 403);

      // 3. Alice upgrades Cafe Browser using her trusted Phone via account-link -> unlocks Group 1 + /users/me/groups!
      const accLink = await signedFetch(baseUrl, 'POST', '/users/device-auth/account-link', alicePhone, {});
      assert.equal(accLink.status, 201);
      const upgradeRes = await fetch(`${baseUrl}/users/device-auth/account-link/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accountLinkToken: accLink.json.accountLinkToken,
          publicKeyJwk: cafeKp.publicKeyJwk,
          deviceLabel: 'Cafe Upgraded',
        }),
      });
      assert.equal(upgradeRes.status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', '/users/me/groups', aliceCafe)).status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${g1Id}/expenses`, aliceCafe)).status, 200);
    } finally {
      await close();
    }
  });

  it('Scenario 5: Invite secret rotation, unsettled kick block, member kick + WS group:kicked, re-add recovery & cross-group self-rename', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, wsUrl, close } = await bootRealApp(t, db);

    try {
      const aliceKp = generateTestKeyPair();
      const bobKp = generateTestKeyPair();
      const carolKp = generateTestKeyPair();

      const uAlice5 = await (
        await fetch(`${baseUrl}/users`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: 'Alice', email: 'alice5@splitr.app', publicKeyJwk: aliceKp.publicKeyJwk, emailProofToken: await seedEmailProof('alice5@splitr.app') }),
        })
      ).json() as any;

      const gRes = (
        await signedFetch(
          baseUrl,
          'POST',
          '/groups',
          { personId: uAlice5._id, keyPair: aliceKp },
          {
            name: 'Flatmates',
            category: 'apartment',
            members: [
              { name: 'Alice', email: 'alice5@splitr.app' },
              { name: 'Bob', email: 'bob5@splitr.app' },
              { name: 'Carol', email: 'carol5@splitr.app' },
            ],
          }
        )
      ).json as any;

      const groupId = gRes.group._id;
      const oldSecret = gRes.groupSecret;
      const [aliceId, bobId, carolId] = gRes.group.members;

      await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': oldSecret },
        body: JSON.stringify({
          claimToken: gRes.claimTokens[bobId],
          publicKeyJwk: bobKp.publicKeyJwk,
          emailProofToken: await seedEmailProof('bob5@splitr.app'),
        }),
      });
      await fetch(`${baseUrl}/groups/${groupId}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': oldSecret },
        body: JSON.stringify({
          claimToken: gRes.claimTokens[carolId],
          publicKeyJwk: carolKp.publicKeyJwk,
          emailProofToken: await seedEmailProof('carol5@splitr.app'),
        }),
      });

      const alice: ActorClient = { name: 'Alice', email: 'alice5@splitr.app', personId: aliceId, keyPair: aliceKp };
      const bob: ActorClient = { name: 'Bob', email: 'bob5@splitr.app', personId: bobId, keyPair: bobKp };
      const carol: ActorClient = { name: 'Carol', email: 'carol5@splitr.app', personId: carolId, keyPair: carolKp };

      const bobWs = await openAuthenticatedWs(wsUrl, bob, { groupId, groupSecret: oldSecret });
      const carolWs = await openAuthenticatedWs(wsUrl, carol, { groupId, groupSecret: oldSecret });

      // 1. Alice rotates invite secret -> old secret fails on /join, Bob's ECDSA ops still work uninterrupted!
      const rotRes = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/invite/rotate`, alice);
      assert.equal(rotRes.status, 200);
      const newSecret = rotRes.json.groupSecret;
      assert.notEqual(newSecret, oldSecret);

      const joinWithOld = await fetch(`${baseUrl}/groups/${groupId}/join`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': oldSecret },
        body: JSON.stringify({ name: 'Stranger', email: 'stranger@splitr.app', publicKeyJwk: generateTestKeyPair().publicKeyJwk }),
      });
      assert.equal(joinWithOld.status, 403);

      // Bob can still read & add expenses using ECDSA without needing the rotated secret
      const bobExp = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, bob, {
        description: 'WiFi Bill',
        amount: 10,
        paid_by: bob.personId,
        split_details: [
          { id: alice.personId, share: 5 },
          { id: bob.personId, share: 5 },
        ],
      });
      assert.equal(bobExp.status, 201);

      // 2. Alice cannot kick unsettled Bob (400); once settled up, kick succeeds & emits group:kicked
      const kickFail = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/members/${bobId}`, alice);
      assert.equal(kickFail.status, 400);

      const settleRes = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/settlements`, alice, {
        to: bob.personId,
        amount: 5,
      });
      assert.equal(settleRes.status, 201);
      // A pending settlement settles nothing: kick is still blocked until Bob confirms.
      const kickWhilePending = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/members/${bobId}`, alice);
      assert.equal(kickWhilePending.status, 400);
      const settleConfirm = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/settlements/${settleRes.json._id}/confirm`,
        bob
      );
      assert.equal(settleConfirm.status, 200);

      const kickOk = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/members/${bobId}`, alice);
      assert.equal(kickOk.status, 204);

      const kickedMsg = await bobWs.waitForMessage((m) => m.type === 'group:kicked' && m.groupId === groupId);
      assert.ok(kickedMsg, 'Bob WS must receive group:kicked');

      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, bob)).status, 403);
      // After kick, Bob keeps his own account (his email-proven device) but the
      // group is gone from it.
      const bobGroupsAfterKick = await signedFetch(baseUrl, 'GET', '/users/me/groups', bob);
      assert.equal(bobGroupsAfterKick.status, 200);
      assert.equal(JSON.stringify(bobGroupsAfterKick.json).includes(groupId), false);

      // 3. Re-adding previously kicked Bob: he now has a verified account device, so no
      //    claim link is issued and his existing trusted device regains the group on its own.
      const readdRes = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/members`, alice, {
        member: { name: 'Bob', email: 'bob5@splitr.app' },
      });
      assert.equal(readdRes.status, 200);
      assert.equal(readdRes.json.claimToken, null, 'Registered members unlock from their own device');
      const bobRejoined: ActorClient = bob;
      const unlocked = await signedFetch(baseUrl, 'POST', '/users/device-auth/unlock-invited', bob, {
        publicKeyJwk: bob.keyPair.publicKeyJwk,
        deviceLabel: 'Bob Phone',
      });
      assert.equal(unlocked.status, 200);
      assert.ok((unlocked.json.groups as any[]).some((g) => g.groupId === groupId && g.groupSecret));
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${groupId}/expenses`, bobRejoined)).status, 200);

      // 4. Alice (account-trusted) renaming herself to "Carol" -> 409; to "Alice Cooper" -> 200 + WS invalidation.
      //    (Group-only keys being refused a rename is covered in renameTrust.test.ts.)
      const dupRename = await signedFetch(baseUrl, 'PATCH', `/groups/${groupId}/me`, alice, { name: ' carol ' });
      assert.equal(dupRename.status, 409);

      const okRename = await signedFetch(baseUrl, 'PATCH', `/groups/${groupId}/me`, alice, { name: 'Alice Cooper' });
      assert.equal(okRename.status, 200);
      assert.deepEqual(okRename.json, { _id: alice.personId, name: 'Alice Cooper' });

      const renameInv = await carolWs.waitForMessage(
        (m) =>
          m.type === 'query:invalidate' &&
          m.keys.some((k: string[]) => k[0] === 'group' && k[1] === groupId && k[2] === 'detail')
      );
      assert.ok(renameInv);
      assert.equal(
        renameInv.keys.some((k: string[]) => k[0] === 'user' && k[1] === carol.personId && k[2] === 'groups'),
        false
      );

      // 5. Settlement void & pagination & ownership transfer
      // Add an extra expense -> Bob pays 20 split 10/10, Alice records settlement $5 -> voids it -> balances revert!
      const extraExp = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, bobRejoined, {
        description: 'Dinner',
        amount: 20,
        paid_by: bob.personId,
        split_details: [
          { id: alice.personId, share: 10 },
          { id: bob.personId, share: 10 },
        ],
      });
      assert.equal(extraExp.status, 201);

      const page1 = await signedFetch(
        baseUrl,
        'GET',
        `/groups/${groupId}/expenses`,
        alice,
        undefined,
        `pg1-${newObjectId()}`,
        '?paginated=1&limit=1'
      );
      assert.equal(page1.status, 200);
      assert.equal(page1.json.items.length, 1);
      assert.equal(page1.json.hasMore, true);
      assert.ok(page1.json.nextCursor);

      const page2 = await signedFetch(
        baseUrl,
        'GET',
        `/groups/${groupId}/expenses`,
        alice,
        undefined,
        `pg2-${newObjectId()}`,
        `?paginated=1&limit=1&before=${page1.json.nextCursor}`
      );
      assert.equal(page2.status, 200);
      assert.equal(page2.json.items.length, 1);
      assert.notEqual(page2.json.items[0]._id, page1.json.items[0]._id);

      const badSettle = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/settlements`, alice, {
        to: bob.personId,
        amount: 10,
      });
      assert.equal(badSettle.status, 201);
      const badSettleConfirm = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/settlements/${badSettle.json._id}/confirm`,
        bobRejoined
      );
      assert.equal(badSettleConfirm.status, 200);
      const voidRes = await signedFetch(
        baseUrl,
        'DELETE',
        `/groups/${groupId}/settlements/${badSettle.json._id}`,
        alice
      );
      assert.equal(voidRes.status, 204);
      const balsAfterVoid = await signedFetch(baseUrl, 'GET', `/groups/${groupId}/balances`, alice);
      const aliceBal = balsAfterVoid.json.find((b: any) => b.person._id === alice.personId);
      assert.equal(aliceBal.balance, -10);

      // Ownership transfer: Alice -> Carol, then Alice can no longer rotate invite secret (403) while Carol can (200)
      const transferRes = await signedFetch(baseUrl, 'PATCH', `/groups/${groupId}/owner`, alice, {
        newOwnerId: carol.personId,
      });
      assert.equal(transferRes.status, 200);
      assert.equal(transferRes.json.owner, carol.personId);

      const oldOwnerRot = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/invite/rotate`, alice);
      assert.equal(oldOwnerRot.status, 403);
      const newOwnerRot = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/invite/rotate`, carol);
      assert.equal(newOwnerRot.status, 200);

      bobWs.ws.terminate();
      carolWs.ws.terminate();
    } finally {
      await close();
    }
  });
});
