import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Person } from '@/models/user';
import { respondDeviceApprovalSchema } from '@/middleware/validate';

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

async function requestApproval(baseUrl: string, email: string, label = 'Your iPhone') {
  const kp = generateTestKeyPair();
  const res = await fetch(`${baseUrl}/users/device-auth/request`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, publicKeyJwk: kp.publicKeyJwk, deviceLabel: label }),
  });
  assert.equal(res.status, 200);
  const json: any = await res.json();
  assert.equal(json.requiresApproval, true);
  assert.match(json.code, /^\d{6}$/);
  return { kp, requestId: json.requestId as string, code: json.code as string };
}

const wrongCodeFor = (code: string) => String((Number(code) - 100000 + 1) % 900000 + 100000);

describe('respondDeviceApprovalSchema', () => {
  it('requires a 6-digit code for approve only', () => {
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve' }).success, false);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve', code: '12345' }).success, false);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve', code: '12345a' }).success, false);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve', code: '123456' }).success, true);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'deny' }).success, true);
  });
});

describe('device approval requires the code shown on the new device', () => {
  it('rejects missing/wrong codes, approves with the right code, hides the code from trusted devices, locks after 5 misses', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);
    const email = 'alice-code@splitr.app';

    try {
      const alice = await signup(baseUrl, 'Alice', email);
      const r1 = await requestApproval(baseUrl, email);
      const respondPath = (id: string) => `/users/device-auth/${id}/respond`;

      // Trusted-side listing never exposes the code
      const pending = await signedFetch(baseUrl, 'GET', '/users/device-auth/pending', alice);
      assert.equal(pending.status, 200);
      const item = pending.json.find((p: any) => String(p._id) === r1.requestId);
      assert.ok(item, 'pending list includes the request');
      assert.equal(item.code, undefined);
      assert.equal(JSON.stringify(pending.json).includes(r1.code), false);

      // Approve without a code -> 400 (validation), request untouched
      const noCode = await signedFetch(baseUrl, 'POST', respondPath(r1.requestId), alice, { action: 'approve' });
      assert.equal(noCode.status, 400);

      // Wrong code -> 400 with a clear message and an attempt recorded
      const wrong = await signedFetch(baseUrl, 'POST', respondPath(r1.requestId), alice, {
        action: 'approve',
        code: wrongCodeFor(r1.code),
      });
      assert.equal(wrong.status, 400);
      assert.equal(wrong.json.message, 'Incorrect code. Enter the 6-digit code shown on the new device.');
      let doc: any = await DeviceAuthRequest.findById(r1.requestId).lean();
      assert.equal(doc.status, 'pending');
      assert.equal(doc.failedCodeAttempts, 1);

      // Correct code -> approved, key authorized on Person
      const ok = await signedFetch(baseUrl, 'POST', respondPath(r1.requestId), alice, { action: 'approve', code: r1.code });
      assert.equal(ok.status, 200, JSON.stringify(ok.json));
      assert.equal(ok.json.status, 'approved');
      const person: any = await Person.findById(alice.personId).lean();
      assert.ok(person.publicKeys.some((k: any) => k.kid === r1.kp.kid));

      // Deny needs no code
      const r2 = await requestApproval(baseUrl, email, 'Spam 1');
      const deny = await signedFetch(baseUrl, 'POST', respondPath(r2.requestId), alice, { action: 'deny' });
      assert.equal(deny.status, 200);
      assert.equal(deny.json.status, 'denied');

      // 5 wrong codes -> request cancelled (denied); the right code no longer works
      const r3 = await requestApproval(baseUrl, email, 'Spam 2');
      for (let i = 1; i <= 5; i++) {
        const res = await signedFetch(baseUrl, 'POST', respondPath(r3.requestId), alice, {
          action: 'approve',
          code: wrongCodeFor(r3.code),
        });
        assert.equal(res.status, 400);
        if (i < 5) assert.match(res.json.message, /Incorrect code/);
        else assert.match(res.json.message, /Too many incorrect codes/);
      }
      doc = await DeviceAuthRequest.findById(r3.requestId).lean();
      assert.equal(doc.status, 'denied');
      assert.equal(doc.failedCodeAttempts, 5);
      const late = await signedFetch(baseUrl, 'POST', respondPath(r3.requestId), alice, { action: 'approve', code: r3.code });
      assert.equal(late.status, 404);
      const person3: any = await Person.findById(alice.personId).lean();
      assert.equal(person3.publicKeys.some((k: any) => k.kid === r3.kp.kid), false);

    } finally {
      await close();
    }
  });
});
