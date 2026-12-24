import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedDeletionProof, seedEmailProof } from './helpers/emailProof';
import { Person } from '@/models/user';
import { IdempotencyRecord } from '@/models/idempotency';
import { buildDeletedEmail, isDeletedAccountEmail } from '@/utils/accountConstants';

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

async function signedFetch(baseUrl: string, method: string, apiPath: string, actor: Actor, body?: unknown) {
  const nonce = `n-${newObjectId()}`;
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
  return { status: res.status, json };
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

describe('PATCH /groups/:groupId/me requires an account-trusted device and returns a minimal projection', () => {
  it('trusted rename -> 200 {_id,name} only; group-only (guest-joined) key -> 403; cross-group duplicate -> 409', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const alice = await signup(baseUrl, 'Alice', 'alice-rt@splitr.app');

      // Group 2: Alice + Bob + Dave.
      const g2 = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Flat',
        category: 'apartment',
        members: [
          { name: 'Alice', email: 'alice-rt@splitr.app' },
          { name: 'Bob', email: 'bob-rt@splitr.app' },
          { name: 'Dave', email: 'dave-rt@splitr.app' },
        ],
      });
      assert.equal(g2.status, 201);

      // Group 1: Alice alone; Bob joins it as a guest via the invite link with an email nobody uses
      // yet -> group-only key (trustedForAccount: false).
      const g1 = await signedFetch(baseUrl, 'POST', '/groups', alice, {
        name: 'Trip',
        category: 'trip',
        members: [{ name: 'Alice', email: 'alice-rt@splitr.app' }],
      });
      assert.equal(g1.status, 201);
      const g1Id: string = g1.json.group._id;
      const bobKp = generateTestKeyPair();
      const join = await fetch(`${baseUrl}/groups/${g1Id}/join`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': g1.json.groupSecret },
        body: JSON.stringify({ name: 'Bob', email: 'bob-guest-rt@splitr.app', publicKeyJwk: bobKp.publicKeyJwk }),
      });
      assert.equal(join.status, 200);
      const joinJson: any = await join.json();
      assert.equal(joinJson.trustedForAccount, false);
      const bobId: string = joinJson.personId;
      const bob: Actor = { personId: bobId, keyPair: bobKp };

      // Sanity: Bob's guest key is a working group key but not account-trusted
      assert.equal((await signedFetch(baseUrl, 'GET', `/groups/${g1Id}/expenses`, bob)).status, 200);
      assert.equal((await signedFetch(baseUrl, 'GET', '/users/me/groups', bob)).status, 403);

      // 1. Group-only key cannot rename the global Person.name
      const bobRename = await signedFetch(baseUrl, 'PATCH', `/groups/${g1Id}/me`, bob, { name: 'Robert' });
      assert.equal(bobRename.status, 403);
      assert.equal(bobRename.json.email, undefined);
      const bobDoc: any = await Person.findById(bobId).lean();
      assert.equal(bobDoc.name, 'Bob');

      // 2. Cross-group uniqueness still enforced (Dave is only in group 2; rename goes through group 1)
      const dup = await signedFetch(baseUrl, 'PATCH', `/groups/${g1Id}/me`, alice, { name: ' dave ' });
      assert.equal(dup.status, 409);
      assert.match(dup.json.message, /Flat/);

      // 3. Trusted rename -> 200 with exactly {_id, name}
      const ok = await signedFetch(baseUrl, 'PATCH', `/groups/${g1Id}/me`, alice, { name: '  Alice Cooper  ' });
      assert.equal(ok.status, 200);
      assert.deepEqual(Object.keys(ok.json).sort(), ['_id', 'name']);
      assert.deepEqual(ok.json, { _id: alice.personId, name: 'Alice Cooper' });
      for (const secret of ['email', 'publicKeys', 'passkeys', 'recoveryCodes', 'recoveryCodesGeneratedAt']) {
        assert.equal((ok.json as any)[secret], undefined, `rename response must not include ${secret}`);
      }
      const aliceDoc: any = await Person.findById(alice.personId).lean();
      assert.equal(aliceDoc.name, 'Alice Cooper');

      // 4. The idempotency cache for this route never stores the full Person document
      const records: any[] = await IdempotencyRecord.find({ person: alice.personId }).lean();
      const renameRecords = records.filter((r) => typeof r.path === 'string' && r.path.endsWith('/me'));
      for (const r of renameRecords) {
        if (r.responseBody && r.statusCode === 200) {
          assert.deepEqual(Object.keys(r.responseBody).sort(), ['_id', 'name']);
        }
      }
      for (const r of records) {
        assert.equal(JSON.stringify(r.responseBody ?? null).includes('alice-rt@splitr.app'), false);
      }
    } finally {
      await close();
    }
  });

  it('GDPR deletion still anonymizes the email as deleted_<id>@deleted.splitr.local', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const erin = await signup(baseUrl, 'Erin', 'erin-rt@splitr.app');
      const del = await signedFetch(baseUrl, 'DELETE', '/users/me', erin, {
        confirmEmail: 'erin-rt@splitr.app',
        emailProofToken: await seedDeletionProof('erin-rt@splitr.app'),
      });
      assert.equal(del.status, 200);
      assert.deepEqual(del.json, { deleted: true });

      const scrubbed: any = await Person.findById(erin.personId).lean();
      assert.equal(scrubbed.email, `deleted_${erin.personId}@deleted.splitr.local`);
      assert.equal(scrubbed.email, buildDeletedEmail(erin.personId));
      assert.equal(isDeletedAccountEmail(scrubbed.email), true);
    } finally {
      await close();
    }
  });
});
