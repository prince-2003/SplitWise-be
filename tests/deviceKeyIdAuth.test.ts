import { beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { authenticateAccountDevice, authenticateGroupDevice } from '@/middleware/auth';
import * as cryptoUtils from '@/utils/crypto';
import { computeKid } from '@/utils/crypto';
import { MAX_LEGACY_VERIFY_CANDIDATES } from '@/utils/deviceKeys';
import {
  MAX_SIGNATURE_FAILURES,
  resetSignatureFailures,
} from '@/utils/signatureFailureLimiter';
import { verifyWsDeviceAuth } from '@/ws/auth';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import {
  createMockReq,
  createMockRes,
  generateTestKeyPair,
  newObjectId,
  type TestKeyPair,
} from './helpers/testUtils';

const MANY_KEYS = 200;

interface Seed {
  personId: string;
  groupId: string;
  kpPerson: TestKeyPair;
  kpBalance: TestKeyPair;
  /** A key not stored anywhere. */
  kpStranger: TestKeyPair;
  db: InMemoryMongoStore;
}

/** Person with 1 Person key and MANY_KEYS balance keys (spread over a few groups) plus one target key. */
function seed(t: any): Seed {
  const db = new InMemoryMongoStore();
  db.install(t);
  const personId = newObjectId();
  const groupId = newObjectId();
  const kpPerson = generateTestKeyPair();
  const kpBalance = generateTestKeyPair();
  const kpStranger = generateTestKeyPair();

  const filler = Array.from({ length: MANY_KEYS }, (_, i) => {
    const k = generateTestKeyPair();
    return {
      kid: k.kid,
      jwk: k.publicKeyJwk,
      label: `f${i}`,
      trustedForAccount: true,
      addedAt: new Date(2020, 0, 1, 0, 0, i),
    };
  });
  const groupIds = [groupId, newObjectId(), newObjectId(), newObjectId()];
  db.collections.persons.push({
    _id: personId,
    name: 'Many',
    email: 'many@test.dev',
    publicKeys: [{ kid: kpPerson.kid, jwk: kpPerson.publicKeyJwk, label: 'P', addedAt: new Date() }],
  });
  groupIds.forEach((gid, gi) => {
    db.collections.groups.push({ _id: gid, name: `G${gi}`, owner: personId, members: [personId] });
    const keys = filler.slice(gi * 50, gi * 50 + 50);
    if (gi === 0) {
      keys.push({
        kid: kpBalance.kid,
        jwk: kpBalance.publicKeyJwk,
        label: 'B',
        trustedForAccount: true,
        addedAt: new Date(2021, 0, 1),
      });
    }
    db.collections.balances.push({
      _id: newObjectId(),
      person: personId,
      group: gid,
      amount: 0,
      amountPaise: 0,
      publicKeys: keys,
    });
  });
  return { personId, groupId, kpPerson, kpBalance, kpStranger, db };
}

function accountReq(
  personId: string,
  kp: TestKeyPair,
  opts: { kid?: string | null; badSig?: boolean; nonce?: string } = {}
) {
  const nonce = opts.nonce ?? `n-${newObjectId()}`;
  const ts = String(Date.now());
  const signature = kp.signHttp('GET', '/users/me/groups', nonce, '', ts);
  const headers: Record<string, string> = {
    'x-person-id': personId,
    'x-nonce': nonce,
    'x-timestamp': ts,
    'x-signature': opts.badSig ? generateTestKeyPair().signHttp('GET', '/users/me/groups', nonce, '', ts) : signature,
  };
  if (opts.kid !== null) headers['x-key-id'] = opts.kid ?? kp.kid;
  return createMockReq({ method: 'GET', baseUrl: '/users', path: '/me/groups', headers });
}

async function runAccount(req: any) {
  const res = createMockRes();
  let nexted = false;
  await authenticateAccountDevice(req, res as any, () => {
    nexted = true;
  });
  return { res, nexted };
}

function countVerifications(t: any) {
  const calls = { n: 0 };
  const original = cryptoUtils.verifyEcdsaSignature;
  t.mock.method(cryptoUtils, 'verifyEcdsaSignature', (...args: Parameters<typeof original>) => {
    calls.n += 1;
    return original(...args);
  });
  return calls;
}

describe('device auth key-id (kid) lookup, legacy cap and per-person failure limiter', () => {
  beforeEach(() => resetSignatureFailures());

  it('HTTP account auth: valid signature with kid passes for a Person key and for a balance-fallback key', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);

    const a = await runAccount(accountReq(s.personId, s.kpPerson));
    assert.equal(a.nexted, true);
    assert.equal(a.res.locals.verifiedKeyKid, s.kpPerson.kid);
    assert.equal(calls.n, 1);

    calls.n = 0;
    const b = await runAccount(accountReq(s.personId, s.kpBalance));
    assert.equal(b.nexted, true);
    assert.equal(b.res.locals.verifiedKeyKid, s.kpBalance.kid);
    assert.equal(b.res.locals.auth.scope, 'account');
    assert.equal(calls.n, 1);
  });

  it('HTTP account auth: bad signature with a kid does at most one verification despite 200+ stored keys', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);

    // kid of the balance key, signature from a different key
    const r1 = await runAccount(accountReq(s.personId, s.kpBalance, { badSig: true }));
    assert.equal(r1.nexted, false);
    assert.equal(r1.res.statusCode, 403);
    assert.equal(calls.n, 1);

    // kid of the person key, bad signature: one verification, no balance fallback
    calls.n = 0;
    const r2 = await runAccount(accountReq(s.personId, s.kpPerson, { badSig: true }));
    assert.equal(r2.res.statusCode, 403);
    assert.equal(calls.n, 1);
  });

  it('HTTP account auth: unknown kid -> 403 with zero verifications', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);
    const r = await runAccount(accountReq(s.personId, s.kpStranger));
    assert.equal(r.nexted, false);
    assert.equal(r.res.statusCode, 403);
    assert.equal(calls.n, 0);
  });

  it('HTTP account auth: malformed kid -> 401 with zero verifications', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);
    for (const bad of ['xyz', 'ABCDEF0123456789', '0123456789abcde', '0123456789abcdef0', '']) {
      const r = await runAccount(accountReq(s.personId, s.kpPerson, { kid: bad }));
      assert.equal(r.res.statusCode, 401, `kid=${JSON.stringify(bad)}`);
    }
    assert.equal(calls.n, 0);
  });

  it('HTTP account auth: legacy client without kid is capped at MAX_LEGACY_VERIFY_CANDIDATES verifications', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);
    const r = await runAccount(accountReq(s.personId, s.kpStranger, { kid: null }));
    assert.equal(r.res.statusCode, 403);
    assert.ok(calls.n >= 1 && calls.n <= MAX_LEGACY_VERIFY_CANDIDATES, `verifications=${calls.n}`);

    // A legacy client's valid Person-key signature still authenticates
    const ok = await runAccount(accountReq(s.personId, s.kpPerson, { kid: null }));
    assert.equal(ok.nexted, true);
  });

  it('HTTP group auth: kid selects the single matching key; wrong kid -> 403 without verification', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);
    const mk = (kp: TestKeyPair, kid: string | null, bad = false) => {
      const nonce = `g-${newObjectId()}`;
      const ts = String(Date.now());
      const sig = (bad ? generateTestKeyPair() : kp).signHttp('GET', `/groups/${s.groupId}/expenses`, nonce, '', ts);
      const headers: Record<string, string> = {
        'x-person-id': s.personId,
        'x-nonce': nonce,
        'x-timestamp': ts,
        'x-signature': sig,
      };
      if (kid) headers['x-key-id'] = kid;
      return createMockReq({
        method: 'GET',
        baseUrl: `/groups/${s.groupId}`,
        path: '/expenses',
        params: { groupId: s.groupId },
        headers,
      });
    };
    const run = async (req: any) => {
      const res = createMockRes();
      let nexted = false;
      await authenticateGroupDevice(req, res as any, () => {
        nexted = true;
      });
      return { res, nexted };
    };

    const ok = await run(mk(s.kpBalance, s.kpBalance.kid));
    assert.equal(ok.nexted, true);
    assert.equal(calls.n, 1);

    calls.n = 0;
    const bad = await run(mk(s.kpBalance, s.kpBalance.kid, true));
    assert.equal(bad.res.statusCode, 403);
    assert.equal(calls.n, 1);

    calls.n = 0;
    const wrong = await run(mk(s.kpStranger, s.kpStranger.kid));
    assert.equal(wrong.res.statusCode, 403);
    assert.equal(calls.n, 0);
  });

  it('limiter: after 10 failures the person gets 429 with no verification; others and later windows are unaffected', async (t) => {
    const s = seed(t);
    const otherPersonId = newObjectId();
    const kpOther = generateTestKeyPair();
    s.db.collections.persons.push({
      _id: otherPersonId,
      name: 'Other',
      email: 'other@test.dev',
      publicKeys: [{ kid: kpOther.kid, jwk: kpOther.publicKeyJwk, label: 'O', addedAt: new Date() }],
    });
    const calls = countVerifications(t);

    for (let i = 0; i < MAX_SIGNATURE_FAILURES; i++) {
      const r = await runAccount(accountReq(s.personId, s.kpPerson, { badSig: true }));
      assert.equal(r.res.statusCode, 403, `attempt ${i}`);
    }
    assert.equal(calls.n, MAX_SIGNATURE_FAILURES);

    calls.n = 0;
    // Even a valid signature is rejected without verification while blocked
    const blocked = await runAccount(accountReq(s.personId, s.kpPerson));
    assert.equal(blocked.res.statusCode, 429);
    assert.ok(Number(blocked.res.headers['retry-after']) > 0);
    const blocked2 = await runAccount(accountReq(s.personId, s.kpPerson, { badSig: true }));
    assert.equal(blocked2.res.statusCode, 429);
    assert.equal(calls.n, 0);

    // WS auth for the same person is blocked too (shared limiter)
    const nonce = `ws-${newObjectId()}`;
    const ts = String(Date.now());
    const wsBlocked = await verifyWsDeviceAuth({
      personId: s.personId,
      nonce,
      timestamp: ts,
      signature: s.kpPerson.signWs(nonce, ts),
      kid: s.kpPerson.kid,
    });
    assert.equal(wsBlocked, null);
    assert.equal(calls.n, 0);

    // Unrelated person is not blocked
    const fine = await runAccount(accountReq(otherPersonId, kpOther));
    assert.equal(fine.nexted, true);

    // After the window passes the person may authenticate again
    const realNow = Date.now;
    t.mock.method(Date, 'now', () => realNow() + 61_000);
    const nonce2 = `acc-${newObjectId()}`;
    const ts2 = String(Date.now());
    const after = await runAccount(
      createMockReq({
        method: 'GET',
        baseUrl: '/users',
        path: '/me/groups',
        headers: {
          'x-person-id': s.personId,
          'x-nonce': nonce2,
          'x-timestamp': ts2,
          'x-signature': s.kpPerson.signHttp('GET', '/users/me/groups', nonce2, '', ts2),
          'x-key-id': s.kpPerson.kid,
        },
      })
    );
    assert.equal(after.nexted, true);
  });

  it('limiter: failures from one IP do not lock the same person out from another IP', async (t) => {
    const s = seed(t);
    const withIp = (req: any, ip: string) => Object.assign(req, { ip });

    for (let i = 0; i < MAX_SIGNATURE_FAILURES; i++) {
      const r = await runAccount(withIp(accountReq(s.personId, s.kpPerson, { badSig: true }), '203.0.113.9'));
      assert.equal(r.res.statusCode, 403, `attempt ${i}`);
    }
    const attackerBlocked = await runAccount(withIp(accountReq(s.personId, s.kpPerson), '203.0.113.9'));
    assert.equal(attackerBlocked.res.statusCode, 429);

    const victim = await runAccount(withIp(accountReq(s.personId, s.kpPerson), '198.51.100.7'));
    assert.equal(victim.nexted, true);

    const nonce = `ws-${newObjectId()}`;
    const ts = String(Date.now());
    const victimWs = await verifyWsDeviceAuth(
      { personId: s.personId, nonce, timestamp: ts, signature: s.kpPerson.signWs(nonce, ts), kid: s.kpPerson.kid },
      '198.51.100.7'
    );
    assert.ok(victimWs);
  });

  it('limiter: successful requests never count toward the failure limit', async (t) => {
    const s = seed(t);
    for (let i = 0; i < MAX_SIGNATURE_FAILURES + 5; i++) {
      const r = await runAccount(accountReq(s.personId, s.kpPerson));
      assert.equal(r.nexted, true);
    }
  });

  it('WS auth: kid works for Person and balance keys with one verification; bad/unknown/malformed kid fail', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);
    const msgFor = (kp: TestKeyPair, extra: Record<string, unknown> = {}) => {
      const nonce = `ws-${newObjectId()}`;
      const timestamp = String(Date.now());
      return { personId: s.personId, nonce, timestamp, signature: kp.signWs(nonce, timestamp), ...extra };
    };

    const person = await verifyWsDeviceAuth(msgFor(s.kpPerson, { kid: s.kpPerson.kid }));
    assert.equal(person?.kid, s.kpPerson.kid);
    assert.equal(person?.trustedForAccount, true);
    assert.equal(calls.n, 1);

    calls.n = 0;
    const balance = await verifyWsDeviceAuth(msgFor(s.kpBalance, { kid: s.kpBalance.kid }));
    assert.equal(balance?.kid, s.kpBalance.kid);
    assert.equal(calls.n, 1);

    // Group scope with kid
    calls.n = 0;
    const group = await verifyWsDeviceAuth(
      msgFor(s.kpBalance, { kid: s.kpBalance.kid, groupId: s.groupId })
    );
    assert.equal(group?.groupId, s.groupId);
    assert.equal(calls.n, 1);

    // Bad signature, correct kid: single verification
    calls.n = 0;
    const m = msgFor(s.kpBalance, { kid: s.kpBalance.kid });
    m.signature = generateTestKeyPair().signWs(m.nonce, m.timestamp);
    assert.equal(await verifyWsDeviceAuth(m), null);
    assert.equal(calls.n, 1);

    // Unknown kid: zero verifications
    calls.n = 0;
    assert.equal(await verifyWsDeviceAuth(msgFor(s.kpStranger, { kid: s.kpStranger.kid })), null);
    assert.equal(calls.n, 0);

    // Malformed kid: rejected up front
    assert.equal(await verifyWsDeviceAuth(msgFor(s.kpPerson, { kid: 'NOPE' })), null);
    assert.equal(await verifyWsDeviceAuth(msgFor(s.kpPerson, { kid: 12345 })), null);
    assert.equal(calls.n, 0);
  });

  it('WS auth: legacy message without kid is capped; revocation lookup is filtered by kid', async (t) => {
    const s = seed(t);
    const calls = countVerifications(t);
    const revoked = generateTestKeyPair();
    // 30 unrelated pending revocations plus the real one
    for (let i = 0; i < 30; i++) {
      const k = generateTestKeyPair();
      s.db.collections.deviceAuthRequests.push({
        _id: newObjectId(),
        person: s.personId,
        kind: 'revocation',
        status: 'pending',
        kid: k.kid,
        publicKeyJwk: k.publicKeyJwk,
        expiresAt: new Date(Date.now() + 3600_000),
      });
    }
    const revId = newObjectId();
    s.db.collections.deviceAuthRequests.push({
      _id: revId,
      person: s.personId,
      kind: 'revocation',
      status: 'pending',
      kid: revoked.kid,
      publicKeyJwk: revoked.publicKeyJwk,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const nonce = `ws-${newObjectId()}`;
    const timestamp = String(Date.now());
    const withKid = await verifyWsDeviceAuth({
      personId: s.personId,
      nonce,
      timestamp,
      signature: revoked.signWs(nonce, timestamp),
      kid: revoked.kid,
    });
    assert.equal(withKid?.trustedForAccount, false);
    assert.equal(withKid?.revokedRequestId, String(revId));
    assert.equal(calls.n, 1);

    calls.n = 0;
    const n2 = `ws-${newObjectId()}`;
    const legacy = await verifyWsDeviceAuth({
      personId: s.personId,
      nonce: n2,
      timestamp,
      signature: s.kpStranger.signWs(n2, timestamp),
    });
    assert.equal(legacy, null);
    assert.ok(calls.n <= MAX_LEGACY_VERIFY_CANDIDATES, `verifications=${calls.n}`);
  });

  it('kid is the same canonical id the backend computes', () => {
    const kp = generateTestKeyPair();
    assert.equal(kp.kid, computeKid(kp.publicKeyJwk));
    assert.match(kp.kid, /^[0-9a-f]{16}$/);
  });
});
