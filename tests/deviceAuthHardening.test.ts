import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { authenticateAccountDevice, authenticateGroupDevice } from '@/middleware/auth';
import { parseDeviceHeaders } from '@/middleware/auth/deviceSignature';
import { Person } from '@/models/user';
import { resetCoordinationAdapter } from '@/utils/coordination';
import { resetSignatureFailures } from '@/utils/signatureFailureLimiter';
import { verifyWsDeviceAuth } from '@/ws/auth';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { createMockReq, createMockRes, generateTestKeyPair, newObjectId } from './helpers/testUtils';

const NONCE = 'abcdefgh-1234-5678-abcd-0123456789ab';

function req(personId: string, nonce: string, sig = 'sig', extra: Record<string, unknown> = {}) {
  return createMockReq({
    method: 'GET',
    baseUrl: '/users',
    path: '/me',
    headers: { 'x-person-id': personId, 'x-nonce': nonce, 'x-timestamp': String(Date.now()), 'x-signature': sig },
    ...extra,
  });
}

describe('device auth hardening', () => {
  it('rejects malformed nonces with 400 and accepts UUID-style nonces', () => {
    const personId = newObjectId();
    for (const bad of ['n1', 'x'.repeat(129), 'has space 0123456789', 'a'.repeat(15)]) {
      const res = createMockRes();
      assert.equal(parseDeviceHeaders(req(personId, bad), res as any), null);
      assert.equal(res.statusCode, 400);
    }
    const ok = createMockRes();
    assert.ok(parseDeviceHeaders(req(personId, NONCE), ok as any));
    assert.ok(parseDeviceHeaders(req(personId, crypto.randomUUID()), createMockRes() as any));
  });

  it('403 device failures carry a machine-readable code', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    resetSignatureFailures();
    const kp = generateTestKeyPair();
    const personId = newObjectId();

    // No keys at all (revoked / never registered).
    const noKeys = createMockRes();
    await authenticateAccountDevice(req(personId, NONCE), noKeys as any, () => {});
    assert.equal(noKeys.statusCode, 403);
    assert.equal((noKeys.body as any).code, 'DEVICE_REVOKED');

    const groupId = newObjectId();
    const noBalance = createMockRes();
    await authenticateGroupDevice(
      req(personId, NONCE, 'sig', { params: { groupId } }),
      noBalance as any,
      () => {}
    );
    assert.equal(noBalance.statusCode, 403);
    assert.equal((noBalance.body as any).code, 'DEVICE_REVOKED');

    // Keys exist but the signature is wrong.
    db.collections.persons.push({
      _id: personId,
      name: 'P',
      email: 'p@test.dev',
      publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'x', addedAt: new Date() }],
    });
    const badSig = createMockRes();
    await authenticateAccountDevice(
      req(personId, NONCE, generateTestKeyPair().signHttp('GET', '/users/me', NONCE, '')),
      badSig as any,
      () => {}
    );
    assert.equal(badSig.statusCode, 403);
    assert.equal((badSig.body as any).code, 'INVALID_SIGNATURE');
    resetSignatureFailures();
  });

  it('WS auth is capped at 30 attempts per IP per minute before any DB lookup', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    await resetCoordinationAdapter();
    resetSignatureFailures();
    let lookups = 0;
    const orig = Person.findById.bind(Person);
    t.mock.method(Person, 'findById', (...a: any[]) => {
      lookups++;
      return (orig as any)(...a);
    });
    const msg = () => ({
      personId: newObjectId(),
      nonce: NONCE,
      timestamp: String(Date.now()),
      signature: 'sig',
    });
    for (let i = 0; i < 30; i++) assert.equal(await verifyWsDeviceAuth(msg(), '9.9.9.9'), null);
    assert.equal(lookups, 30);
    assert.equal(await verifyWsDeviceAuth(msg(), '9.9.9.9'), null);
    assert.equal(lookups, 30, 'the 31st attempt from the same IP must not reach the DB');
    await verifyWsDeviceAuth(msg(), '8.8.8.8');
    assert.equal(lookups, 31, 'another IP is unaffected');
    await resetCoordinationAdapter();
    resetSignatureFailures();
  });
});
