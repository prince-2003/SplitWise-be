import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';
import { IdempotencyRecord } from '@/models/idempotency';
import { containsSensitiveResponseData } from '@/middleware/auth/idempotency';
import { sha256Hex } from '@/utils/crypto';

type Actor = { personId: string; keyPair: TestKeyPair };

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

  const close = async () => {
    process.env.PORT = prevPort;
    if (origReadyState) Object.defineProperty(mongoose.connection, 'readyState', origReadyState);
    if (capturedWss) {
      for (const c of capturedWss.clients) c.terminate();
      await new Promise<void>((r) => capturedWss.close(() => r()));
    }
    if (capturedServer) await new Promise<void>((r) => capturedServer!.close(() => r()));
  };
  return { baseUrl: `http://127.0.0.1:${port}`, close };
}

async function signedFetch(
  baseUrl: string,
  method: string,
  apiPath: string,
  actor: Actor,
  body?: unknown,
  nonce = `n-${newObjectId()}`
) {
  const timestamp = String(Date.now());
  const rawBody = body !== undefined ? JSON.stringify(body) : '';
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
  return { status: res.status, json, text };
}

async function signup(baseUrl: string, name: string, email: string): Promise<Actor> {
  const keyPair = generateTestKeyPair();
  const res = await fetch(`${baseUrl}/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name,
      email,
      publicKeyJwk: keyPair.publicKeyJwk,
      emailProofToken: await seedEmailProof(email),
    }),
  });
  assert.equal(res.status, 201);
  const data: any = await res.json();
  return { personId: data._id, keyPair };
}

const REPLAY_UNAVAILABLE = {
  message: 'This request was already processed. Please retry the action.',
  reason: 'replay_unavailable',
};

describe('idempotency cache never persists live secrets', () => {
  it('classifies sensitive response bodies via a recursive key scan', () => {
    assert.equal(containsSensitiveResponseData({ codes: ['A-B'] }), true);
    assert.equal(containsSensitiveResponseData({ accountLinkToken: 'x' }), true);
    assert.equal(containsSensitiveResponseData({ linkToken: 'x', expiresAt: '2026' }), true);
    assert.equal(containsSensitiveResponseData({ group: {}, groupSecret: 's', claimTokens: { a: 'b' } }), true);
    assert.equal(containsSensitiveResponseData({ groups: [{ groupId: 'g', groupSecret: 's' }] }), true);
    assert.equal(containsSensitiveResponseData({ status: 'pending', pollToken: 'p' }), true);
    assert.equal(containsSensitiveResponseData({ friendClaimToken: 'f' }), true, 'suffix rule');
    assert.equal(containsSensitiveResponseData('{"claimToken":"c"}'), true, 'JSON string bodies');
    assert.equal(containsSensitiveResponseData(Buffer.from('{"nested":{"groupSecret":"s"}}')), true);
    // Non-sensitive bodies keep replaying
    assert.equal(containsSensitiveResponseData({ _id: 'e1', description: 'Lunch', amount: 10 }), false);
    assert.equal(containsSensitiveResponseData({ hasPushToken: true, groupSecret: null }), false);
    assert.equal(containsSensitiveResponseData([]), false);
    assert.equal(containsSensitiveResponseData(null), false);
    assert.equal(containsSensitiveResponseData('ok'), false);
  });

  it('redacts secret-bearing responses (409 replay_unavailable on reuse) while expenses replay byte-identically', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);
    const allRecordsJson = () => JSON.stringify(db.collections.idempotencyRecords);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice-idem@splitr.app');

      // 1. Recovery codes: plaintext codes are returned once but never stored.
      const genNonce = `gen-${newObjectId()}`;
      const gen = await signedFetch(baseUrl, 'POST', '/users/recovery-codes/generate', alice, undefined, genNonce);
      assert.equal(gen.status, 200);
      assert.ok(Array.isArray(gen.json.codes) && gen.json.codes.length > 0);
      await waitFor(25);
      const genRec: any = await IdempotencyRecord.findOne({ key: genNonce, group: null, person: alice.personId }).lean();
      assert.ok(genRec, 'record must exist (completed, for fingerprint/lock semantics)');
      assert.equal(genRec.statusCode, 200);
      assert.equal(genRec.responseRedacted, true);
      assert.equal(genRec.bodyHash, sha256Hex(Buffer.from('')));
      for (const code of gen.json.codes) {
        assert.equal(allRecordsJson().includes(code), false, 'plaintext recovery code persisted');
      }
      const personBefore = JSON.stringify(db.collections.persons.find((p: any) => String(p._id) === alice.personId)?.recoveryCodes);

      const genReplay = await signedFetch(baseUrl, 'POST', '/users/recovery-codes/generate', alice, undefined, genNonce);
      assert.equal(genReplay.status, 409);
      assert.deepEqual(genReplay.json, REPLAY_UNAVAILABLE);
      const personAfter = JSON.stringify(db.collections.persons.find((p: any) => String(p._id) === alice.personId)?.recoveryCodes);
      assert.equal(personAfter, personBefore, 'replay must not regenerate codes');

      // 2. Group creation: groupSecret + claimTokens never stored.
      const groupBody = {
        name: 'Trip',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'alice-idem@splitr.app' },
          { name: 'Bob', email: 'bob-idem@splitr.app' },
        ],
      };
      const gNonce = `grp-${newObjectId()}`;
      const g = await signedFetch(baseUrl, 'POST', '/groups', alice, groupBody, gNonce);
      assert.equal(g.status, 201);
      const groupId: string = g.json.group._id;
      const bobId: string = g.json.group.members[1];
      assert.ok(g.json.groupSecret);
      await waitFor(25);
      assert.equal(allRecordsJson().includes(g.json.groupSecret), false, 'groupSecret persisted');
      for (const tok of Object.values(g.json.claimTokens ?? {}) as string[]) {
        assert.equal(allRecordsJson().includes(tok), false, 'claimToken persisted');
      }
      const gReplay = await signedFetch(baseUrl, 'POST', '/groups', alice, groupBody, gNonce);
      assert.equal(gReplay.status, 409);
      assert.deepEqual(gReplay.json, REPLAY_UNAVAILABLE);

      // 3. Payload mismatch on a redacted record still reports the mismatch 409.
      const gMismatch = await signedFetch(baseUrl, 'POST', '/groups', alice, { ...groupBody, name: 'Other' }, gNonce);
      assert.equal(gMismatch.status, 409);
      assert.match(gMismatch.json.message, /different request method, path, or payload/);

      // 4. Regression: non-sensitive expense POST replays the identical cached 201 body.
      const expBody = {
        description: 'Lunch',
        amount: 10,
        paid_by: alice.personId,
        split_details: [
          { id: alice.personId, share: 5 },
          { id: bobId, share: 5 },
        ],
      };
      const eNonce = `exp-${newObjectId()}`;
      const e1 = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, expBody, eNonce);
      assert.equal(e1.status, 201);
      await waitFor(25);
      const e2 = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/expenses`, alice, expBody, eNonce);
      assert.equal(e2.status, 201);
      assert.equal(e2.text, e1.text, 'replayed body must be byte-identical');
      assert.equal(db.collections.expenses.filter((x: any) => String(x.group) === groupId).length, 1);
      const eRec: any = await IdempotencyRecord.findOne({ key: eNonce, group: groupId, person: alice.personId }).lean();
      assert.notEqual(eRec.responseRedacted, true);

      const eMismatch = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/expenses`,
        alice,
        { ...expBody, description: 'Dinner' },
        eNonce
      );
      assert.equal(eMismatch.status, 409);
      assert.match(eMismatch.json.message, /different request method, path, or payload/);

      // 5. Pre-fix legacy record still holding plaintext secrets is never replayed.
      const legacyNonce = `legacy-${newObjectId()}`;
      await IdempotencyRecord.create({
        key: legacyNonce,
        group: null,
        person: alice.personId,
        method: 'POST',
        path: '/users/recovery-codes/generate',
        bodyHash: sha256Hex(Buffer.from('')),
        statusCode: 200,
        responseBody: { codes: ['LEGACY-CODE-1', 'LEGACY-CODE-2'] },
      });
      const legacy = await signedFetch(baseUrl, 'POST', '/users/recovery-codes/generate', alice, undefined, legacyNonce);
      assert.equal(legacy.status, 409);
      assert.deepEqual(legacy.json, REPLAY_UNAVAILABLE);
      assert.equal(legacy.text.includes('LEGACY-CODE'), false);
    } finally {
      await close();
    }
  });
});
