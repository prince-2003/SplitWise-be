import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createApp } from '@/app';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { createMockReq, createMockRes, generateTestKeyPair, newObjectId } from './helpers/testUtils';
import { verifyPollToken } from '@/middleware/auth/groupAccess';
import { getDeviceApprovalStatus, requestDeviceApproval } from '@/services/deviceAuth';
import { resetCoordinationAdapter } from '@/utils/coordination';
import { overEmailLimit } from '@/utils/rateLimitStore';
import * as wsMod from '@/ws/deviceAuthWs';

const REAL = 'alice@limits.test';
const UNKNOWN = 'nobody@limits.test';

async function setup(t: any) {
  const db = new InMemoryMongoStore();
  db.install(t);
  await resetCoordinationAdapter();
  t.after(() => resetCoordinationAdapter());
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyNewApprovalRequest', () => true);
  const owner = generateTestKeyPair();
  db.collections.persons.push({
    _id: newObjectId(),
    name: 'Alice',
    email: REAL,
    publicKeys: [{ kid: owner.kid, jwk: owner.publicKeyJwk, label: 'Phone' }],
  });
  const ask = async (email: string, ip: string, kp = generateTestKeyPair()) =>
    (await requestDeviceApproval(email, kp.publicKeyJwk, 'Laptop', ip)) as {
      requestId: string;
      code: string;
      pollToken: string;
    };
  const isReal = (requestId: string) =>
    db.collections.deviceAuthRequests.some((r) => String(r._id) === requestId);
  return { db, ask, isReal };
}

const statusOf = (err: any) => err?.statusCode;

describe('sign-in requests: one stranger cannot use up everyone’s allowance', () => {
  it('counts per email and IP, so another network still gets a real request', async (t) => {
    const { ask, isReal } = await setup(t);
    for (let i = 0; i < 10; i++) assert.ok(isReal((await ask(REAL, '198.51.100.1')).requestId));
    await assert.rejects(ask(REAL, '198.51.100.1'), (e: any) => statusOf(e) === 429);
    assert.ok(isReal((await ask(REAL, '203.0.113.9')).requestId));
  });

  it('still stops at a much higher total per email, the same for unknown addresses', async (t) => {
    const { ask } = await setup(t);
    for (const email of [REAL, UNKNOWN]) {
      const messages: string[] = [];
      let accepted = 0;
      for (let i = 0; i < 130; i++) {
        try {
          await ask(email, `198.51.100.${i}`);
          accepted += 1;
        } catch (err: any) {
          assert.equal(err.statusCode, 429);
          messages.push(err.message);
        }
      }
      assert.equal(accepted, 100);
      assert.equal(new Set(messages).size, 1);
    }
  });

  it('treats one IPv6 network as one address, and a blocked address uses up none of the total', async (t) => {
    await setup(t);
    const over = (ip: string) => overEmailLimit('test', 'x@limits.test', ip, 3, 60_000);
    for (let i = 1; i <= 3; i++) assert.equal(await over(`2001:db8:1:1::${i}`), false);
    for (let i = 0; i < 200; i++) assert.equal(await over(`2001:db8:1:1::f${i}`), true);
    assert.equal(await over('203.0.113.9'), false);
  });
});

describe('backup codes and sign-in requests over HTTP', () => {
  it('wrong backup codes and requests from one network do not block another', async (t) => {
    await setup(t);
    const hops = process.env.TRUST_PROXY_HOPS;
    process.env.TRUST_PROXY_HOPS = '1';
    const server = http.createServer(createApp());
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    t.after(() => {
      server.close();
      if (hops === undefined) delete process.env.TRUST_PROXY_HOPS;
      else process.env.TRUST_PROXY_HOPS = hops;
    });
    const { port } = server.address() as { port: number };
    const post = async (path: string, ip: string, body: object) =>
      (
        await fetch(`http://127.0.0.1:${port}${path}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip },
          body: JSON.stringify({ email: REAL, publicKeyJwk: generateTestKeyPair().publicKeyJwk, ...body }),
        })
      ).status;

    const recover = (ip: string) => post('/users/recovery-codes/recover', ip, { code: 'NNNN-NNNN-NNNN' });
    for (let i = 0; i < 8; i++) assert.equal(await recover('198.51.100.1'), 401);
    assert.equal(await recover('198.51.100.1'), 429);
    assert.equal(await recover('203.0.113.9'), 401);

    const ask = (ip: string) => post('/users/device-auth/request', ip, {});
    for (let i = 0; i < 10; i++) assert.equal(await ask('198.51.100.1'), 200);
    assert.equal(await ask('198.51.100.1'), 429);
    assert.equal(await ask('203.0.113.9'), 200);
  });
});

describe('sign-in requests: the answer never says whether the email has an account', () => {
  it('asking again with the same key behaves the same for a known and an unknown email', async (t) => {
    const { ask, isReal } = await setup(t);
    for (const email of [REAL, UNKNOWN]) {
      const kp = generateTestKeyPair();
      const first = await ask(email, '203.0.113.1', kp);
      const again = await ask(email, '203.0.113.1', kp);
      assert.equal(isReal(first.requestId), email === REAL);
      assert.equal(again.requestId, first.requestId);
      assert.equal(again.code, first.code);
      assert.notEqual(again.pollToken, first.pollToken);

      for (const token of [first.pollToken, again.pollToken]) {
        assert.deepEqual(await getDeviceApprovalStatus(first.requestId, token), { status: 'pending' });
        let passed = false;
        await verifyPollToken(
          createMockReq({ params: { requestId: first.requestId }, headers: { 'x-poll-token': token } }),
          createMockRes() as any,
          () => { passed = true; }
        );
        assert.equal(passed, true);
      }
      await assert.rejects(getDeviceApprovalStatus(first.requestId, 'wrong'), (e: any) => statusOf(e) === 403);
      assert.notEqual((await ask(email, '203.0.113.1')).requestId, first.requestId);
    }
  });

  it('asking again keeps the request alive the same way for both', async (t) => {
    const { ask } = await setup(t);
    let now = Date.now();
    t.mock.method(Date, 'now', () => now);
    for (const email of [REAL, UNKNOWN]) {
      const kp = generateTestKeyPair();
      const { requestId } = await ask(email, '203.0.113.2', kp);
      now += 4 * 60_000;
      const again = await ask(email, '203.0.113.2', kp);
      now += 4 * 60_000;
      assert.equal(again.requestId, requestId);
      assert.deepEqual(await getDeviceApprovalStatus(requestId, again.pollToken), { status: 'pending' }, email);
    }
  });

  it('past the pending cap a request becomes real, unchanged, once there is room', async (t) => {
    const { db, ask, isReal } = await setup(t);
    for (let i = 0; i < 30; i++) await ask(REAL, `198.51.100.${i}`);
    const kp = generateTestKeyPair();
    const first = await ask(REAL, '203.0.113.3', kp);
    assert.equal(isReal(first.requestId), false);

    db.collections.deviceAuthRequests.length = 0;
    const again = await ask(REAL, '203.0.113.3', kp);
    assert.equal(isReal(first.requestId), true);
    assert.equal(again.requestId, first.requestId);
    assert.equal(again.code, first.code);
    for (const token of [first.pollToken, again.pollToken]) {
      assert.deepEqual(await getDeviceApprovalStatus(first.requestId, token), { status: 'pending' });
    }
  });
});
