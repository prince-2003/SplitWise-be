import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import {
  createDecipheriv,
  createECDH,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  verify,
} from 'crypto';
import mongoose from 'mongoose';
import WebSocket from 'ws';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { Nudge } from '@/models/nudge';
import { RecurringTemplate } from '@/models/recurringTemplate';
import { Person } from '@/models/user';
import { revokeAccountDevice } from '@/services/deviceAuth/devices';
import { getBalances, getSettlements } from '@/services/expenses';
import { webPushTransport } from '@/utils/webPush';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { seedDeletionProof, seedEmailProof } from './helpers/emailProof';
import {
  generateTestKeyPair,
  newObjectId,
  TestKeyPair,
  waitFor,
} from './helpers/testUtils';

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
  const origReadyState = Object.getOwnPropertyDescriptor(
    mongoose.connection,
    'readyState'
  );
  Object.defineProperty(mongoose.connection, 'readyState', {
    value: 1,
    configurable: true,
  });

  const indexPath = require.resolve('@/index');
  delete require.cache[indexPath];
  require('@/index');

  for (let i = 0; i < 40 && (!capturedServer || !capturedServer.listening); i++) {
    await waitFor(15);
  }
  assert.ok(capturedServer?.listening, 'Expected Express + WS server to listen');
  const { port } = capturedServer!.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}/ws`;

  const close = async () => {
    if (prevPort === undefined) delete process.env.PORT;
    else process.env.PORT = prevPort;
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
  return { status: res.status, json, text };
}

async function createAccountAndGroup(
  baseUrl: string,
  aliceKp: TestKeyPair,
  bobKp: TestKeyPair,
  charlieKp?: TestKeyPair
) {
  const aliceRes = await fetch(`${baseUrl}/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: 'Alice',
      email: 'alice@example.com',
      emailProofToken: await seedEmailProof('alice@example.com'),
      publicKeyJwk: aliceKp.publicKeyJwk,
      deviceLabel: 'Alice Phone',
    }),
  });
  assert.equal(aliceRes.status, 201);
  const aliceId = ((await aliceRes.json()) as any)._id as string;

  const bobRes = await fetch(`${baseUrl}/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: 'Bob',
      email: 'bob@example.com',
      emailProofToken: await seedEmailProof('bob@example.com'),
      publicKeyJwk: bobKp.publicKeyJwk,
      deviceLabel: 'Bob Phone',
    }),
  });
  assert.equal(bobRes.status, 201);
  const bobId = ((await bobRes.json()) as any)._id as string;

  let charlieId: string | undefined;
  const membersInput = [
    { name: 'Alice', email: 'alice@example.com' },
    { name: 'Bob', email: 'bob@example.com' },
  ];
  if (charlieKp) {
    const charlieRes = await fetch(`${baseUrl}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Charlie',
        email: 'charlie@example.com',
        emailProofToken: await seedEmailProof('charlie@example.com'),
        publicKeyJwk: charlieKp.publicKeyJwk,
        deviceLabel: 'Charlie Phone',
      }),
    });
    assert.equal(charlieRes.status, 201);
    charlieId = ((await charlieRes.json()) as any)._id as string;
    membersInput.push({ name: 'Charlie', email: 'charlie@example.com' });
  }

  const grpRes = await signedFetch(
    baseUrl,
    'POST',
    '/groups',
    { personId: aliceId, keyPair: aliceKp },
    {
      name: 'Flat 4B',
      category: 'apartment',
      members: membersInput,
    }
  );
  assert.equal(grpRes.status, 201);
  const groupId = grpRes.json.group._id as string;
  const groupSecret = grpRes.json.groupSecret as string;

  // Bob and Charlie are registered accounts, so the creator is never handed claim tokens for
  // their slots (that would let the creator impersonate them). They unlock the group from their
  // own trusted devices instead — the same path the frontend takes on boot.
  assert.equal(grpRes.json.claimTokens[bobId], undefined);
  const bobUnlock = await signedFetch(
    baseUrl,
    'POST',
    '/users/device-auth/unlock-invited',
    { personId: bobId, keyPair: bobKp },
    { publicKeyJwk: bobKp.publicKeyJwk, deviceLabel: 'Bob Phone' }
  );
  assert.equal(bobUnlock.status, 200);

  if (charlieKp && charlieId) {
    assert.equal(grpRes.json.claimTokens[charlieId], undefined);
    const charlieUnlock = await signedFetch(
      baseUrl,
      'POST',
      '/users/device-auth/unlock-invited',
      { personId: charlieId, keyPair: charlieKp },
      { publicKeyJwk: charlieKp.publicKeyJwk, deviceLabel: 'Charlie Phone' }
    );
    assert.equal(charlieUnlock.status, 200);
  }

  return { aliceId, bobId, charlieId, groupId, groupSecret };
}

function decryptAes128GcmPayload(
  body: Uint8Array,
  receiverEcdh: ReturnType<typeof createECDH>,
  authSecret: Buffer
): any {
  const buf = Buffer.from(body);
  const salt = buf.subarray(0, 16);
  const idlen = buf.readUInt8(20);
  const asPublic = buf.subarray(21, 21 + idlen);
  const ciphertextWithTag = buf.subarray(21 + idlen);
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const authTag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);

  const uaPublic = receiverEcdh.getPublicKey();
  const ecdhSecret = receiverEcdh.computeSecret(asPublic);
  const keyInfo = Buffer.concat([
    Buffer.from('WebPush: info\0', 'utf8'),
    uaPublic,
    asPublic,
  ]);
  const ikm = Buffer.from(hkdfSync('sha256', ecdhSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(
    hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16)
  );
  const nonce = Buffer.from(
    hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12)
  );

  const decipher = createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(authTag);
  const padded = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  // Remove trailing 0x02 delimiter
  assert.equal(padded[padded.length - 1], 0x02);
  return JSON.parse(padded.subarray(0, padded.length - 1).toString('utf8'));
}

describe('Nudges, recurring templates, kitty pool and GDPR', () => {
  it('Nudge inbox: validates debts >= 100 paise, enforces 24h cooldown, dispatches privacy-safe VAPID push & prunes 404/410 subscriptions', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    const prevVapidPub = process.env.VAPID_PUBLIC_KEY;
    const prevVapidPriv = process.env.VAPID_PRIVATE_KEY;
    const prevVapidSub = process.env.VAPID_SUBJECT;
    delete process.env.VAPID_PUBLIC_KEY;
    delete process.env.VAPID_PRIVATE_KEY;
    delete process.env.VAPID_SUBJECT;

    try {
      const aliceKp = generateTestKeyPair();
      const bobKp = generateTestKeyPair();
      const { aliceId, bobId, groupId } = await createAccountAndGroup(
        baseUrl,
        aliceKp,
        bobKp
      );

      // VAPID disabled when env vars unset
      const vapidDisabled = await fetch(`${baseUrl}/users/push/vapid-key`);
      assert.equal(vapidDisabled.status, 200);
      assert.deepEqual(await vapidDisabled.json(), {
        enabled: false,
        publicKey: null,
      });

      // Configure VAPID keys dynamically
      const vapidKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const vapidJwk = vapidKp.privateKey.export({ format: 'jwk' }) as Record<string, any>;
      const vapidPubB64 = Buffer.concat([
        Buffer.from([0x04]),
        Buffer.from(vapidJwk.x, 'base64url'),
        Buffer.from(vapidJwk.y, 'base64url'),
      ]).toString('base64url');
      process.env.VAPID_PUBLIC_KEY = vapidPubB64;
      process.env.VAPID_PRIVATE_KEY = vapidJwk.d;
      process.env.VAPID_SUBJECT = 'mailto:ops@splitr.app';

      const vapidEnabled = await fetch(`${baseUrl}/users/push/vapid-key`);
      assert.equal(vapidEnabled.status, 200);
      assert.deepEqual(await vapidEnabled.json(), {
        enabled: true,
        publicKey: vapidPubB64,
      });

      // Bob subscribes two push endpoints (one healthy, one expired 410)
      const receiverEcdh = createECDH('prime256v1');
      const receiverPub = receiverEcdh.generateKeys().toString('base64url');
      const receiverAuth = randomBytes(16);
      const healthyEndpoint = 'https://push.example.test/sub-healthy';
      const expiredEndpoint = 'https://push.example.test/sub-expired';

      for (const ep of [healthyEndpoint, expiredEndpoint]) {
        const subRes = await signedFetch(
          baseUrl,
          'POST',
          '/users/me/push-subscribe',
          { personId: bobId, keyPair: bobKp },
          {
            endpoint: ep,
            keys: {
              p256dh: receiverPub,
              auth: receiverAuth.toString('base64url'),
            },
            deviceLabel: 'Bob Browser',
          }
        );
        assert.equal(subRes.status, 200);
        assert.equal(subRes.json.subscribed, true);
      }

      // SSRF endpoints must be rejected at subscription validation
      for (const unsafeEndpoint of [
        'http://push.example.test/sub',
        'https://127.0.0.1/hook',
        'https://localhost/hook',
        'https://169.254.169.254/latest/meta-data',
        'https://[::1]/hook',
        'https://user:pass@push.example.test/sub',
        'https://push.example.test:8443/sub',
      ]) {
        const unsafeRes = await signedFetch(
          baseUrl,
          'POST',
          '/users/me/push-subscribe',
          { personId: bobId, keyPair: bobKp },
          {
            endpoint: unsafeEndpoint,
            keys: {
              p256dh: receiverPub,
              auth: receiverAuth.toString('base64url'),
            },
          }
        );
        assert.equal(unsafeRes.status, 400, `Expected 400 for ${unsafeEndpoint}`);
      }

      // Person default projection must NEVER expose pushSubscriptions
      const bobPublicRead = await Person.findById(bobId).lean();
      assert.equal((bobPublicRead as any).pushSubscriptions, undefined);

      // Cannot nudge when recipient owes 0
      const zeroNudge = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: bobId, message: 'Hey settle up' }
      );
      assert.equal(zeroNudge.status, 400);

      // Cannot self-nudge or nudge non-member
      const selfNudge = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: aliceId }
      );
      assert.equal(selfNudge.status, 400);

      const nonMemberNudge = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: newObjectId() }
      );
      assert.equal(nonMemberNudge.status, 400);

      // Bob also hears about each new expense, on both endpoints; keep those pushes out of the reminder count.
      let expensePushes = 0;
      t.mock.method(webPushTransport, 'send', async () => {
        expensePushes++;
        return { status: 201 };
      });

      // Add a tiny expense where Bob owes 50 paise (< 100 paise threshold)
      const smallExp = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/expenses`,
        { personId: aliceId, keyPair: aliceKp },
        {
          description: 'Mint',
          amount: 1,
          paid_by: aliceId,
          split_details: [
            { id: aliceId, share: 0.5 },
            { id: bobId, share: 0.5 },
          ],
        }
      );
      assert.equal(smallExp.status, 201);

      const underThresholdNudge = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: bobId }
      );
      assert.equal(underThresholdNudge.status, 400);

      // Add real expense so Bob owes Alice 250.50 total
      const bigExp = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/expenses`,
        { personId: aliceId, keyPair: aliceKp },
        {
          description: 'Groceries',
          amount: 500,
          paid_by: aliceId,
          split_details: [
            { id: aliceId, share: 250 },
            { id: bobId, share: 250 },
          ],
        }
      );
      assert.equal(bigExp.status, 201);

      for (let i = 0; i < 100 && expensePushes < 4; i++) await waitFor(10);
      assert.equal(expensePushes, 4);

      // Intercept webPushTransport and trusted WS invalidations
      const pushCalls: { endpoint: string; headers: Record<string, string>; body: Uint8Array }[] =
        [];
      t.mock.method(
        webPushTransport,
        'send',
        async (
          endpoint: string,
          init: { headers: Record<string, string>; body: Uint8Array }
        ) => {
          pushCalls.push({ endpoint, headers: init.headers, body: init.body });
          if (endpoint === expiredEndpoint) return { status: 410 };
          return { status: 201 };
        }
      );

      const trustedInvalidations: any[] = [];
      const origTrusted = wsMod.notifyTrustedQueryInvalidation;
      t.mock.method(
        wsMod,
        'notifyTrustedQueryInvalidation',
        (ids: string[], keys: string[][], actor?: any) => {
          trustedInvalidations.push({ ids, keys, actor });
          return origTrusted(ids, keys, actor);
        }
      );

      const nudgeNonce = `nudge-${newObjectId()}`;
      const nudgeRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: bobId, message: 'Rent + groceries due!' },
        nudgeNonce
      );
      assert.equal(nudgeRes.status, 201);
      assert.equal(nudgeRes.json.amount, 250.5);
      assert.equal(nudgeRes.json.amountPaise, 25050);
      assert.equal(nudgeRes.json.message, 'Rent + groceries due!');

      // Idempotency replay returns same 201 without duplicate nudge
      const replayRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: bobId, message: 'Rent + groceries due!' },
        nudgeNonce
      );
      assert.equal(replayRes.status, 201);
      assert.equal(replayRes.json._id, nudgeRes.json._id);

      // Wait briefly for fire-and-forget push dispatch + pruning
      for (let i = 0; i < 20 && pushCalls.length < 2; i++) {
        await waitFor(10);
      }
      await waitFor(20);
      assert.equal(pushCalls.length, 2);

      // Verify real VAPID JWT signature & privacy-safe aes128gcm payload decryption
      const healthyCall = pushCalls.find((c) => c.endpoint === healthyEndpoint)!;
      assert.ok(healthyCall);
      assert.equal(healthyCall.headers['Content-Encoding'], 'aes128gcm');
      const authMatch = /^vapid t=([^,]+), k=(.+)$/.exec(healthyCall.headers.Authorization);
      assert.ok(authMatch);
      assert.equal(authMatch![2], vapidPubB64);
      const [jwtH, jwtP, jwtSig] = authMatch![1].split('.');
      const pubKeyObj = createPublicKey({
        key: { kty: 'EC', crv: 'P-256', x: vapidJwk.x, y: vapidJwk.y },
        format: 'jwk',
      });
      assert.equal(
        verify(
          'sha256',
          Buffer.from(`${jwtH}.${jwtP}`, 'utf8'),
          { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
          Buffer.from(jwtSig, 'base64url')
        ),
        true
      );
      const jwtClaims = JSON.parse(Buffer.from(jwtP, 'base64url').toString('utf8'));
      assert.equal(jwtClaims.aud, 'https://push.example.test');
      assert.equal(jwtClaims.sub, 'mailto:ops@splitr.app');

      const decryptedPush = decryptAes128GcmPayload(
        healthyCall.body,
        receiverEcdh,
        receiverAuth
      );
      assert.deepEqual(decryptedPush, {
        kind: 'nudge',
        groupId,
        title: 'Splitr',
        body: 'You have a new payment reminder',
        url: `/?group=${groupId}`,
      });

      // Expired 410 endpoint was auto-pruned from Person.pushSubscriptions
      const bobWithPush = await Person.findById(bobId)
        .select('+pushSubscriptions')
        .lean();
      assert.equal(bobWithPush!.pushSubscriptions!.length, 1);
      assert.equal(bobWithPush!.pushSubscriptions![0].endpoint, healthyEndpoint);

      // Trusted WS invalidation emitted for Bob's nudges
      assert.ok(
        trustedInvalidations.some(
          (ev) =>
            ev.ids.includes(bobId) &&
            ev.keys.some((k: string[]) => k.join(':') === `user:${bobId}:nudges`)
        )
      );

      // 24h cooldown blocks second nudge from Alice -> Bob in same group
      const cooldownRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/nudges`,
        { personId: aliceId, keyPair: aliceKp },
        { to: bobId, message: 'Ping again' }
      );
      assert.equal(cooldownRes.status, 429);

      // Bob lists his nudges (populated from.name & group.name)
      const inboxRes = await signedFetch(
        baseUrl,
        'GET',
        '/users/me/nudges',
        { personId: bobId, keyPair: bobKp }
      );
      assert.equal(inboxRes.status, 200);
      assert.equal(inboxRes.json.nudges.length, 1);
      assert.equal(inboxRes.json.nudges[0].from.name, 'Alice');
      assert.equal(inboxRes.json.nudges[0].group.name, 'Flat 4B');
      assert.equal(inboxRes.json.nudges[0].readAt, null);

      // Bob marks nudge read
      const nudgeId = inboxRes.json.nudges[0]._id;
      const readRes = await signedFetch(
        baseUrl,
        'PATCH',
        `/users/me/nudges/${nudgeId}/read`,
        { personId: bobId, keyPair: bobKp }
      );
      assert.equal(readRes.status, 200);
      assert.ok(readRes.json.readAt);

      // Alice cannot mark Bob's nudge read
      const otherReadRes = await signedFetch(
        baseUrl,
        'PATCH',
        `/users/me/nudges/${nudgeId}/read`,
        { personId: aliceId, keyPair: aliceKp }
      );
      assert.equal(otherReadRes.status, 404);

      // Unsubscribe removes healthyEndpoint; revokeAccountDevice also pulls by kid
      const unsubRes = await signedFetch(
        baseUrl,
        'DELETE',
        '/users/me/push-subscribe',
        { personId: bobId, keyPair: bobKp },
        { endpoint: healthyEndpoint }
      );
      assert.equal(unsubRes.status, 200);
      const bobAfterUnsub = await Person.findById(bobId)
        .select('+pushSubscriptions')
        .lean();
      assert.equal(bobAfterUnsub!.pushSubscriptions!.length, 0);

      // Re-subscribe and test revokeAccountDevice cleanup by kid
      await signedFetch(
        baseUrl,
        'POST',
        '/users/me/push-subscribe',
        { personId: bobId, keyPair: bobKp },
        {
          endpoint: healthyEndpoint,
          keys: { p256dh: receiverPub, auth: receiverAuth.toString('base64url') },
        }
      );
      await revokeAccountDevice(bobId, bobKp.kid, { personId: bobId, kid: bobKp.kid });
      const bobAfterRevoke = await Person.findById(bobId)
        .select('+pushSubscriptions')
        .lean();
      assert.equal(bobAfterRevoke!.pushSubscriptions!.length, 0);
    } finally {
      if (prevVapidPub === undefined) delete process.env.VAPID_PUBLIC_KEY;
      else process.env.VAPID_PUBLIC_KEY = prevVapidPub;
      if (prevVapidPriv === undefined) delete process.env.VAPID_PRIVATE_KEY;
      else process.env.VAPID_PRIVATE_KEY = prevVapidPriv;
      if (prevVapidSub === undefined) delete process.env.VAPID_SUBJECT;
      else process.env.VAPID_SUBJECT = prevVapidSub;
      await close();
    }
  });

  it('Recurring flatmate templates CRUD + advance cadence + Shared Trip Kitty Pool fields', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      const aliceKp = generateTestKeyPair();
      const bobKp = generateTestKeyPair();
      const { aliceId, bobId, groupId } = await createAccountAndGroup(
        baseUrl,
        aliceKp,
        bobKp
      );

      // Create monthly recurring template
      const createTpl = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/templates`,
        { personId: aliceId, keyPair: aliceKp },
        {
          title: 'Monthly Rent',
          amount: 20000,
          category: 'stay',
          notes: '1st of every month',
          splitMethod: 'equal',
          split_details: [
            { id: aliceId, share: 10000 },
            { id: bobId, share: 10000 },
          ],
          cadence: 'monthly',
          dayOfMonth: 5,
          nextDueDate: '2026-01-05T12:00:00.000Z',
        }
      );
      assert.equal(createTpl.status, 201);
      const monthlyId = createTpl.json._id as string;
      assert.equal(createTpl.json.title, 'Monthly Rent');
      assert.equal(createTpl.json.amountPaise, 2000000);
      assert.equal(createTpl.json.dayOfMonth, 5);
      assert.equal(createTpl.json.paused, false);

      // Create weekly recurring template by Bob
      const weeklyTpl = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/templates`,
        { personId: bobId, keyPair: bobKp },
        {
          title: 'Weekly Maid',
          amount: 500,
          category: 'other',
          splitMethod: 'percentage',
          split_details: [
            { id: aliceId, share: 50 },
            { id: bobId, share: 50 },
          ],
          cadence: 'weekly',
          nextDueDate: '2026-01-10T12:00:00.000Z',
        }
      );
      assert.equal(weeklyTpl.status, 201);
      const weeklyId = weeklyTpl.json._id as string;

      // List templates
      const listRes = await signedFetch(
        baseUrl,
        'GET',
        `/groups/${groupId}/templates`,
        { personId: bobId, keyPair: bobKp }
      );
      assert.equal(listRes.status, 200);
      assert.equal(listRes.json.templates.length, 2);

      // Advance monthly template -> moves 2026-01-05 -> 2026-02-05
      const advMonthly = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}/templates/${monthlyId}`,
        { personId: bobId, keyPair: bobKp },
        { action: 'advance' }
      );
      assert.equal(advMonthly.status, 200);
      assert.equal(
        new Date(advMonthly.json.nextDueDate).toISOString(),
        '2026-02-05T12:00:00.000Z'
      );

      // Advance weekly template -> moves 2026-01-10 -> 2026-01-17
      const advWeekly = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}/templates/${weeklyId}`,
        { personId: aliceId, keyPair: aliceKp },
        { action: 'advance' }
      );
      assert.equal(advWeekly.status, 200);
      assert.equal(
        new Date(advWeekly.json.nextDueDate).toISOString(),
        '2026-01-17T12:00:00.000Z'
      );

      // Pause/resume: Bob cannot pause Alice's template? Wait: Bob is NOT owner or createdBy of monthlyId!
      const bobPauseMonthly = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}/templates/${monthlyId}`,
        { personId: bobId, keyPair: bobKp },
        { action: 'pause' }
      );
      assert.equal(bobPauseMonthly.status, 403);

      // Alice (creator & owner) pauses and resumes monthly template
      const pauseRes = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}/templates/${monthlyId}`,
        { personId: aliceId, keyPair: aliceKp },
        { action: 'pause' }
      );
      assert.equal(pauseRes.status, 200);
      assert.equal(pauseRes.json.paused, true);

      const resumeRes = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}/templates/${monthlyId}`,
        { personId: aliceId, keyPair: aliceKp },
        { action: 'resume' }
      );
      assert.equal(resumeRes.status, 200);
      assert.equal(resumeRes.json.paused, false);

      // Bob cannot delete Alice's template; Alice (owner) can delete Bob's template
      const bobDelMonthly = await signedFetch(
        baseUrl,
        'DELETE',
        `/groups/${groupId}/templates/${monthlyId}`,
        { personId: bobId, keyPair: bobKp }
      );
      assert.equal(bobDelMonthly.status, 403);

      const aliceDelWeekly = await signedFetch(
        baseUrl,
        'DELETE',
        `/groups/${groupId}/templates/${weeklyId}`,
        { personId: aliceId, keyPair: aliceKp }
      );
      assert.equal(aliceDelWeekly.status, 204);
      assert.equal(await RecurringTemplate.countDocuments({ group: groupId }), 1);

      // Shared Trip Kitty Pool configuration via PATCH /groups/:groupId
      const badKittyHolder = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}`,
        { personId: aliceId, keyPair: aliceKp },
        { kittyEnabled: true, kittyHolder: newObjectId() }
      );
      assert.equal(badKittyHolder.status, 400);

      const patchKitty = await signedFetch(
        baseUrl,
        'PATCH',
        `/groups/${groupId}`,
        { personId: aliceId, keyPair: aliceKp },
        { kittyEnabled: true, kittyHolder: bobId }
      );
      assert.equal(patchKitty.status, 200);
      assert.equal(patchKitty.json.kittyEnabled, true);
      assert.equal(patchKitty.json.kittyHolder, bobId);

      // Returned in GET /groups/:groupId and GET /users/me/groups
      const getGrp = await signedFetch(
        baseUrl,
        'GET',
        `/groups/${groupId}`,
        { personId: aliceId, keyPair: aliceKp }
      );
      assert.equal(getGrp.status, 200);
      assert.equal(getGrp.json.kittyEnabled, true);
      assert.equal(getGrp.json.kittyHolder, bobId);

      const myGrps = await signedFetch(
        baseUrl,
        'GET',
        '/users/me/groups',
        { personId: bobId, keyPair: bobKp }
      );
      assert.equal(myGrps.status, 200);
      assert.equal(myGrps.json[0].kittyEnabled, true);
      assert.equal(myGrps.json[0].kittyHolder, bobId);

      // Kitty topup & kitty-sourced expense preserve standard balance math
      const topup = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/expenses`,
        { personId: aliceId, keyPair: aliceKp },
        {
          description: 'Kitty Topup',
          amount: 1000,
          paid_by: aliceId,
          kind: 'kitty_topup',
          source: 'personal',
          split_details: [{ id: bobId, share: 1000 }],
        }
      );
      assert.equal(topup.status, 201);
      assert.equal(topup.json.kind, 'kitty_topup');
      assert.equal(topup.json.source, 'personal');

      const kittySpend = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${groupId}/expenses`,
        { personId: bobId, keyPair: bobKp },
        {
          description: 'Group Lunch from Kitty',
          amount: 400,
          paid_by: bobId,
          kind: 'standard',
          source: 'kitty',
          split_details: [
            { id: aliceId, share: 200 },
            { id: bobId, share: 200 },
          ],
        }
      );
      assert.equal(kittySpend.status, 201);
      assert.equal(kittySpend.json.source, 'kitty');

      // Update expense source/kind
      const updateExp = await signedFetch(
        baseUrl,
        'PUT',
        `/groups/${groupId}/expenses/${kittySpend.json._id}`,
        { personId: bobId, keyPair: bobKp },
        {
          description: 'Group Lunch from Kitty Updated',
          amount: 400,
          paid_by: bobId,
          kind: 'kitty_refund',
          source: 'kitty',
          split_details: [
            { id: aliceId, share: 200 },
            { id: bobId, share: 200 },
          ],
        }
      );
      assert.equal(updateExp.status, 200);
      assert.equal(updateExp.json.kind, 'kitty_refund');

      const listExp = await signedFetch(
        baseUrl,
        'GET',
        `/groups/${groupId}/expenses`,
        { personId: aliceId, keyPair: aliceKp }
      );
      assert.equal(listExp.status, 200);
      assert.equal(listExp.json[0].kind, 'kitty_refund');
      assert.equal(listExp.json[0].source, 'kitty');

      // Net balances: Alice +1000 - 200 = +800; Bob -1000 + 200 = -800
      const balances = await getBalances(groupId);
      const aliceBal = balances.find((b: any) => b.person._id === aliceId);
      const bobBal = balances.find((b: any) => b.person._id === bobId);
      assert.equal(aliceBal!.balance, 800);
      assert.equal(bobBal!.balance, -800);
    } finally {
      await close();
    }
  });

  it('GDPR export omits co-member emails/secrets and DELETE /users/me enforces email + unsettled 409 guard + anonymization cascade', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, wsUrl, close } = await bootRealApp(t, db);

    try {
      const aliceKp = generateTestKeyPair();
      const bobKp = generateTestKeyPair();
      const charlieKp = generateTestKeyPair();

      // Group 1: Alice, Bob, Charlie (Alice will be unsettled here)
      const { aliceId, bobId, charlieId, groupId: unsettledGroupId } =
        await createAccountAndGroup(baseUrl, aliceKp, bobKp, charlieKp);

      // Group 2: Settled group owned by Alice with Bob & Charlie
      const grp2Res = await signedFetch(
        baseUrl,
        'POST',
        '/groups',
        { personId: aliceId, keyPair: aliceKp },
        {
          name: 'Settled Roommates',
          category: 'house',
          members: [
            { name: 'Alice', email: 'alice@example.com' },
            { name: 'Bob', email: 'bob@example.com' },
            { name: 'Charlie', email: 'charlie@example.com' },
          ],
        }
      );
      assert.equal(grp2Res.status, 201);
      const settledGroupId = grp2Res.json.group._id as string;
      const settledGroupSecret = grp2Res.json.groupSecret as string;
      void settledGroupSecret;
      await signedFetch(
        baseUrl,
        'POST',
        '/users/device-auth/unlock-invited',
        { personId: bobId, keyPair: bobKp },
        { publicKeyJwk: bobKp.publicKeyJwk }
      );

      // Group 3: Solo group owned by Alice (becomes empty -> auto-archived on delete)
      const grp3Res = await signedFetch(
        baseUrl,
        'POST',
        '/groups',
        { personId: aliceId, keyPair: aliceKp },
        {
          name: 'Solo Archive Test',
          category: 'default',
          members: [{ name: 'Alice', email: 'alice@example.com' }],
        }
      );
      assert.equal(grp3Res.status, 201);
      const soloGroupId = grp3Res.json.group._id as string;

      // Seed sensitive Person fields on Alice + Expense + Settlement + Nudge + DeviceAuthRequest
      await Person.updateOne(
        { _id: aliceId },
        {
          $set: {
            upiId: 'alice@okhdfc',
            recoveryCodes: [{ codeHash: 'secret-hash-never-export', usedAt: null }],
            pushSubscriptions: [
              {
                endpoint: 'https://push.example.test/alice',
                keys: { p256dh: 'secret-p256dh-key', auth: 'secret-auth' },
                kid: aliceKp.kid,
                createdAt: new Date(),
              },
            ],
          },
        }
      );
      await DeviceAuthRequest.create({
        person: aliceId,
        kind: 'approval',
        code: '123456',
        expiresAt: new Date(Date.now() + 60_000),
      });

      // Expense in unsettledGroupId: Bob pays 300 split evenly (Alice -100, Charlie -100, Bob +200)
      const expRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${unsettledGroupId}/expenses`,
        { personId: bobId, keyPair: bobKp },
        {
          description: 'Dinner',
          amount: 300,
          paid_by: bobId,
          split_details: [
            { id: aliceId, share: 100 },
            { id: bobId, share: 100 },
            { id: charlieId!, share: 100 },
          ],
        }
      );
      assert.equal(expRes.status, 201);

      // Partial settlement by Alice -> Bob of 40 (Alice balance is -60, Bob +160, Charlie -100)
      const setRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${unsettledGroupId}/settlements`,
        { personId: aliceId, keyPair: aliceKp },
        { to: bobId, amount: 40, note: 'Partial' }
      );
      assert.equal(setRes.status, 201);
      // Bob (the creditor) confirms the payment so it moves balances.
      const setConfirm = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${unsettledGroupId}/settlements/${setRes.json._id}/confirm`,
        { personId: bobId, keyPair: bobKp }
      );
      assert.equal(setConfirm.status, 200);

      // Bob nudges Alice
      const nudgeRes = await signedFetch(
        baseUrl,
        'POST',
        `/groups/${unsettledGroupId}/nudges`,
        { personId: bobId, keyPair: bobKp },
        { to: aliceId, message: 'Remaining 60' }
      );
      assert.equal(nudgeRes.status, 201);

      // 1. GDPR export check
      const exportRes = await signedFetch(
        baseUrl,
        'GET',
        '/users/me/export',
        { personId: aliceId, keyPair: aliceKp }
      );
      assert.equal(exportRes.status, 200);
      const exported = exportRes.json;
      assert.ok(exported.exportedAt);
      assert.equal(exported.profile.email, 'alice@example.com');
      assert.equal(exported.profile.upiId, 'alice@okhdfc');
      assert.ok(Array.isArray(exported.devices));
      assert.ok(Array.isArray(exported.passkeys));
      assert.equal(exported.groups.length, 3);
      assert.equal(exported.expenses.length, 1);
      assert.equal(exported.settlements.length, 1);

      const serialized = JSON.stringify(exported);
      assert.equal(serialized.includes('bob@example.com'), false);
      assert.equal(serialized.includes('charlie@example.com'), false);
      assert.equal(serialized.includes('secret-hash-never-export'), false);
      assert.equal(serialized.includes('secret-p256dh-key'), false);
      assert.equal(serialized.includes(settledGroupSecret), false);

      // Connect WS for Alice (user room) and Bob (to observe query:invalidate)
      const aliceWs = new WebSocket(wsUrl);
      const aliceWsEvents: any[] = [];
      let aliceCloseInfo: { code: number; reason: string } | null = null;
      aliceWs.on('message', (d) => aliceWsEvents.push(JSON.parse(d.toString())));
      aliceWs.on('close', (code, reason) => {
        aliceCloseInfo = { code, reason: reason.toString() };
      });
      await new Promise<void>((r) => aliceWs.once('open', r));
      const wsNonceA = `wsa-${newObjectId()}`;
      const wsTsA = String(Date.now());
      aliceWs.send(
        JSON.stringify({
          type: 'auth_device',
          personId: aliceId,
          nonce: wsNonceA,
          timestamp: wsTsA,
          signature: aliceKp.signWs(wsNonceA, wsTsA),
        })
      );
      for (let i = 0; i < 20 && !aliceWsEvents.some((m) => m.type === 'auth_ok'); i++) {
        await waitFor(15);
      }
      assert.ok(aliceWsEvents.some((m) => m.type === 'auth_ok'));

      const bobWs = new WebSocket(wsUrl);
      const bobWsEvents: any[] = [];
      bobWs.on('message', (d) => bobWsEvents.push(JSON.parse(d.toString())));
      await new Promise<void>((r) => bobWs.once('open', r));
      const wsNonceB = `wsb-${newObjectId()}`;
      const wsTsB = String(Date.now());
      bobWs.send(
        JSON.stringify({
          type: 'auth_device',
          personId: bobId,
          nonce: wsNonceB,
          timestamp: wsTsB,
          signature: bobKp.signWs(wsNonceB, wsTsB),
        })
      );
      for (let i = 0; i < 20 && !bobWsEvents.some((m) => m.type === 'auth_ok'); i++) {
        await waitFor(15);
      }
      assert.ok(bobWsEvents.some((m) => m.type === 'auth_ok'));

      try {
        // 2. Email confirmation guard
        const wrongEmailDel = await signedFetch(
          baseUrl,
          'DELETE',
          '/users/me',
          { personId: aliceId, keyPair: aliceKp },
          { confirmEmail: 'wrong@example.com' }
        );
        assert.equal(wrongEmailDel.status, 400);
        assert.equal(
          wrongEmailDel.json.message,
          'Please enter your exact account email to confirm deletion.'
        );

        // 3. Unsettled balances warning (409 UNSETTLED_BALANCES)
        const unsettledWarn = await signedFetch(
          baseUrl,
          'DELETE',
          '/users/me',
          { personId: aliceId, keyPair: aliceKp },
          { confirmEmail: 'ALICE@example.com' }
        );
        assert.equal(unsettledWarn.status, 409);
        assert.equal(unsettledWarn.json.code, 'UNSETTLED_BALANCES');
        assert.equal(unsettledWarn.json.unsettledGroups.length, 1);
        assert.equal(unsettledWarn.json.unsettledGroups[0].groupId, unsettledGroupId);
        assert.equal(unsettledWarn.json.unsettledGroups[0].amount, -60);

        // 4. Confirmed deletion cascade
        const confirmedDel = await signedFetch(
          baseUrl,
          'DELETE',
          '/users/me',
          { personId: aliceId, keyPair: aliceKp },
          {
            confirmEmail: 'alice@example.com',
            confirmUnsettled: true,
            emailProofToken: await seedDeletionProof('alice@example.com'),
          }
        );
        assert.equal(confirmedDel.status, 200);
        assert.deepEqual(confirmedDel.json, { deleted: true });

        // Person record scrubbed
        const scrubbedPerson = await Person.findById(aliceId)
          .select('+pushSubscriptions')
          .lean();
        assert.equal(scrubbedPerson!.name, 'Deleted user');
        assert.equal(
          scrubbedPerson!.email,
          `deleted_${aliceId}@deleted.splitr.local`
        );
        assert.equal(scrubbedPerson!.upiId, null);
        assert.deepEqual(scrubbedPerson!.publicKeys, []);
        assert.deepEqual(scrubbedPerson!.passkeys, []);
        assert.deepEqual(scrubbedPerson!.recoveryCodes, []);
        assert.equal(scrubbedPerson!.recoveryCodesGeneratedAt, null);
        assert.deepEqual(scrubbedPerson!.pushSubscriptions, []);

        // Unsettled group keeps Alice's balance (-60) for friend accuracy, clears keys
        const unsettledBal = await Balance.findOne({
          person: aliceId,
          group: unsettledGroupId,
        }).lean();
        assert.equal(unsettledBal!.amount, -60);
        assert.equal(unsettledBal!.amountPaise, -6000);
        assert.deepEqual(unsettledBal!.publicKeys, []);
        assert.equal(unsettledBal!.claimToken, null);
        assert.equal(unsettledBal!.deviceLinkToken, null);

        // Friend balances & settlements remain completely accurate
        const unsettledGrpBalances = await getBalances(unsettledGroupId);
        assert.equal(
          unsettledGrpBalances.find((b: any) => b.person._id === bobId)!.balance,
          160
        );
        const settlements = await getSettlements(unsettledGroupId);
        assert.equal(settlements.length, 2);

        const unsettledGrpAfter = await Group.findById(unsettledGroupId).lean();
        assert.equal(unsettledGrpAfter!.owner!.toString(), bobId);

        // Settled group: Alice removed, Bob (verified) promoted to owner, groupSecret rotated
        const settledGrpAfter = await Group.findById(settledGroupId)
          .select('+groupSecret')
          .lean();
        assert.equal(
          settledGrpAfter!.members.some((m: any) => m.toString() === aliceId),
          false
        );
        assert.equal(settledGrpAfter!.owner!.toString(), bobId);
        assert.notEqual(settledGrpAfter!.groupSecret, settledGroupSecret);

        // Solo group: empty -> archived
        const soloGrpAfter = await Group.findById(soloGroupId).lean();
        assert.equal(soloGrpAfter!.members.length, 0);
        assert.ok(soloGrpAfter!.archivedAt);

        // DeviceAuthRequest & Nudge docs cleaned up
        assert.equal(await DeviceAuthRequest.countDocuments({ person: aliceId }), 0);
        assert.equal(
          await Nudge.countDocuments({ $or: [{ from: aliceId }, { to: aliceId }] }),
          0
        );

        // Alice WS closed with 4001 'Account deleted' & Bob received query:invalidate
        for (let i = 0; i < 20 && !aliceCloseInfo; i++) {
          await waitFor(15);
        }
        assert.deepEqual(aliceCloseInfo, {
          code: 4001,
          reason: 'Account deleted',
        });
        assert.ok(
          bobWsEvents.some(
            (ev) =>
              ev.type === 'query:invalidate' &&
              ev.keys.some((k: string[]) => k[0] === 'group' && k[1] === unsettledGroupId)
          )
        );
      } finally {
        aliceWs.terminate();
        bobWs.terminate();
      }
    } finally {
      await close();
    }
  });
});
