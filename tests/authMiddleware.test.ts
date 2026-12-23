import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  allowMemberOrInviteSecret,
  authenticateAccountDevice,
  authenticateGroupDevice,
  authenticateGroupDeviceWithGroup,
  enforceIdempotency,
  requireGroupMember,
  requireGroupOwner,
  requireTrustedDevice,
  saveIdempotencyResult,
  verifyInviteSecret,
  verifyPollToken,
} from '@/middleware/auth';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { Person } from '@/models/user';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { persistIdempotency } from '@/controllers/helpers';
import { IdempotencyRecord } from '@/models/idempotency';
import { sha256Hex } from '@/utils/crypto';
import {
  createMockReq,
  createMockRes,
  createQueryMock,
  createQueryRejectMock,
  generateTestKeyPair,
  newObjectId,
} from './helpers/testUtils';

describe('middleware/auth — verifyInviteSecret', () => {
  it('returns 400 when groupId param is missing', async () => {
    const req = createMockReq({ params: {} });
    const res = createMockRes();
    let nextCalled = false;

    await verifyInviteSecret(req, res as any, () => {
      nextCalled = true;
    });

    assert.equal(nextCalled, false);
    assert.equal(res.statusCode, 400);
  });

  it('returns 401 when x-group-secret header is missing', async () => {
    const req = createMockReq({ params: { groupId: newObjectId() } });
    const res = createMockRes();
    let nextCalled = false;

    await verifyInviteSecret(req, res as any, () => {
      nextCalled = true;
    });

    assert.equal(nextCalled, false);
    assert.equal(res.statusCode, 401);
  });

  it('returns 404 when group does not exist', async (t) => {
    t.mock.method(Group, 'findById', () => createQueryMock(null));
    const req = createMockReq({
      params: { groupId: newObjectId() },
      headers: { 'x-group-secret': 'some-secret' },
    });
    const res = createMockRes();

    await verifyInviteSecret(req, res as any, () => {});
    assert.equal(res.statusCode, 404);
  });

  it('returns 403 when secret mismatches (both different length and same length)', async (t) => {
    const groupId = newObjectId();
    t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, groupSecret: 'secret-1234' }));

    for (const badSecret of ['short', 'secret-9999']) {
      const req = createMockReq({
        params: { groupId },
        headers: { 'x-group-secret': badSecret },
      });
      const res = createMockRes();
      let nextCalled = false;

      await verifyInviteSecret(req, res as any, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, false);
      assert.equal(res.statusCode, 403);
    }
  });

  it('calls next(), strips groupSecret from res.locals.group, and returns 500 on DB error', async (t) => {
    const groupId = newObjectId();
    t.mock.method(Group, 'findById', () =>
      createQueryMock({
        _id: groupId,
        name: 'Trip',
        groupSecret: 'valid-secret',
        groupSecretExpiresAt: new Date(Date.now() + 86_400_000),
      })
    );

    const req = createMockReq({
      params: { groupId },
      headers: { 'x-group-secret': 'valid-secret' },
    });
    const res = createMockRes();
    let nextCalled = false;

    await verifyInviteSecret(req, res as any, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(res.locals.inviteSecretVerified, true);
    assert.equal('groupSecret' in res.locals.group, false);

    t.mock.method(Group, 'findById', () => createQueryRejectMock(new Error('DB down')));
    const resErr = createMockRes();
    await verifyInviteSecret(req, resErr as any, () => {});
    assert.equal(resErr.statusCode, 500);
  });
});

describe('middleware/auth — authenticateGroupDevice, authenticateAccountDevice & enforceIdempotency', () => {
  it('authenticateGroupDevice returns 401 for missing headers or malformed x-person-id', async () => {
    const reqMissing = createMockReq({ params: { groupId: newObjectId() } });
    const resMissing = createMockRes();
    await authenticateGroupDevice(reqMissing, resMissing as any, () => {});
    assert.equal(resMissing.statusCode, 401);

    const reqBadId = createMockReq({
      params: { groupId: newObjectId() },
      headers: { 'x-person-id': 'bad-id', 'x-nonce': 'nonce-n1-0123456789', 'x-signature': 'sig' },
    });
    const resBadId = createMockRes();
    await authenticateGroupDevice(reqBadId, resBadId as any, () => {});
    assert.equal(resBadId.statusCode, 401);
  });

  it('authenticateGroupDevice returns 403 when balance has no publicKeys[] or signature is invalid (no legacy publicKeyJwk fallback)', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp1 = generateTestKeyPair();
    const kp2 = generateTestKeyPair();

    t.mock.method(Balance, 'findOne', () => createQueryMock(null));
    const reqNoBal = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-n1-0123456789', 'x-timestamp': String(Date.now()), 'x-signature': 'sig' },
    });
    const resNoBal = createMockRes();
    await authenticateGroupDevice(reqNoBal, resNoBal as any, () => {});
    assert.equal(resNoBal.statusCode, 403);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp1.kid, jwk: kp1.publicKeyJwk }] })
    );
    const ts = String(Date.now());
    const badSig = kp2.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-n1-0123456789', '{}', ts);
    const reqBadSig = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      body: {},
      rawBody: Buffer.from('{}'),
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-n1-0123456789', 'x-timestamp': ts, 'x-signature': badSig },
    });
    const resBadSig = createMockRes();
    await authenticateGroupDevice(reqBadSig, resBadSig as any, () => {});
    assert.equal(resBadSig.statusCode, 403);

    // Expired timestamp (>5 min) is rejected with 401
    const oldTs = String(Date.now() - 10 * 60_000);
    const expiredSig = kp1.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-old-0123456789', '{}', oldTs);
    const reqExpired = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      body: {},
      rawBody: Buffer.from('{}'),
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-old-0123456789', 'x-timestamp': oldTs, 'x-signature': expiredSig },
    });
    const resExpired = createMockRes();
    await authenticateGroupDevice(reqExpired, resExpired as any, () => {});
    assert.equal(resExpired.statusCode, 401);
  });

  it('authenticateGroupDevice verifies trusted and untrusted Balance.publicKeys[] entries', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kpTrusted = generateTestKeyPair();
    const kpUntrusted = generateTestKeyPair();

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({
        group: groupId,
        person: personId,
        publicKeys: [
          { kid: kpTrusted.kid, jwk: kpTrusted.publicKeyJwk, trustedForAccount: true },
          { kid: kpUntrusted.kid, jwk: kpUntrusted.publicKeyJwk, trustedForAccount: false },
        ],
      })
    );

    const rawBody = Buffer.from(JSON.stringify({ description: 'Lunch' }), 'utf8');

    const ts1 = String(Date.now());
    const sigTrusted = kpTrusted.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-t-0123456789', rawBody, ts1);
    const req1 = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses/',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-t-0123456789', 'x-timestamp': ts1, 'x-signature': sigTrusted },
    });
    const res1 = createMockRes();
    let next1 = false;
    await authenticateGroupDevice(req1, res1 as any, () => {
      next1 = true;
    });
    assert.equal(next1, true);
    assert.deepEqual(res1.locals.auth, {
      personId,
      kid: kpTrusted.kid,
      legacyKid: undefined,
      trustedForAccount: true,
      scope: 'group',
    });
    assert.equal(res1.locals.verifiedPersonId, personId);
    assert.equal(res1.locals.verifiedKeyTrusted, true);
    assert.equal(res1.locals.verifiedKeyKid, kpTrusted.kid);
    assert.equal(res1.locals.idempotencyKey, 'nonce-t-0123456789');

    const ts2 = String(Date.now());
    const sigUntrusted = kpUntrusted.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-u-0123456789', rawBody, ts2);
    const req2 = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-u-0123456789', 'x-timestamp': ts2, 'x-signature': sigUntrusted },
    });
    const res2 = createMockRes();
    let next2 = false;
    await authenticateGroupDevice(req2, res2 as any, () => {
      next2 = true;
    });
    assert.equal(next2, true);
    assert.equal(res2.locals.verifiedKeyTrusted, false);
    assert.equal(res2.locals.auth.trustedForAccount, false);
    assert.equal(res2.locals.verifiedKeyKid, kpUntrusted.kid);
  });

  it('authenticateAccountDevice verifies against Person.publicKeys[] and trusted Balance.publicKeys[] fallback', async (t) => {
    const personId = newObjectId();
    const groupId = newObjectId();
    const kpPerson = generateTestKeyPair();
    const kpBalanceTrusted = generateTestKeyPair();
    const kpBalanceUntrusted = generateTestKeyPair();

    // 1. Matches Person.publicKeys[] directly without needing groups
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: personId,
        publicKeys: [{ kid: kpPerson.kid, jwk: kpPerson.publicKeyJwk, label: 'Mac' }],
      })
    );

    const tsP = String(Date.now());
    const accNonce1 = `acc-1-${newObjectId()}`;
    const sigPerson = kpPerson.signHttp('GET', '/users/me/groups', accNonce1, '', tsP);
    const req1 = createMockReq({
      method: 'GET',
      baseUrl: '/users',
      path: '/me/groups',
      headers: { 'x-person-id': personId, 'x-nonce': accNonce1, 'x-timestamp': tsP, 'x-signature': sigPerson },
    });
    const res1 = createMockRes();
    let next1 = false;
    await authenticateAccountDevice(req1, res1 as any, () => {
      next1 = true;
    });
    assert.equal(next1, true);

    // Capturing & replaying the exact same GET nonce within 5m is blocked with 401
    const res1Replay = createMockRes();
    await authenticateAccountDevice(req1, res1Replay as any, () => {});
    assert.equal(res1Replay.statusCode, 401);
    assert.equal(res1.locals.auth.scope, 'account');
    assert.equal(res1.locals.auth.trustedForAccount, true);
    assert.equal(res1.locals.verifiedKeyTrusted, true);
    assert.equal(res1.locals.verifiedKeyKid, kpPerson.kid);

    // 2. Fallback to Balance.publicKeys[] where trustedForAccount !== false
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [] }));
    t.mock.method(Group, 'find', () => createQueryMock([{ _id: groupId }]));
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        {
          person: personId,
          group: groupId,
          publicKeys: [
            { kid: kpBalanceTrusted.kid, jwk: kpBalanceTrusted.publicKeyJwk, trustedForAccount: true },
            { kid: kpBalanceUntrusted.kid, jwk: kpBalanceUntrusted.publicKeyJwk, trustedForAccount: false },
          ],
        },
      ])
    );

    const tsBalT = String(Date.now());
    const accNonce2 = `acc-2-${newObjectId()}`;
    const sigTrustedBal = kpBalanceTrusted.signHttp('GET', '/users/me/groups', accNonce2, '', tsBalT);
    const req2 = createMockReq({
      method: 'GET',
      baseUrl: '/users',
      path: '/me/groups',
      headers: { 'x-person-id': personId, 'x-nonce': accNonce2, 'x-timestamp': tsBalT, 'x-signature': sigTrustedBal },
    });
    const res2 = createMockRes();
    let next2 = false;
    await authenticateAccountDevice(req2, res2 as any, () => {
      next2 = true;
    });
    assert.equal(next2, true);
    assert.equal(res2.locals.verifiedKeyKid, kpBalanceTrusted.kid);

    // 3. Untrusted Balance key is rejected with 403
    const tsBalU = String(Date.now());
    const accNonce3 = `acc-3-${newObjectId()}`;
    const sigUntrustedBal = kpBalanceUntrusted.signHttp('GET', '/users/me/groups', accNonce3, '', tsBalU);
    const req3 = createMockReq({
      method: 'GET',
      baseUrl: '/users',
      path: '/me/groups',
      headers: { 'x-person-id': personId, 'x-nonce': accNonce3, 'x-timestamp': tsBalU, 'x-signature': sigUntrustedBal },
    });
    const res3 = createMockRes();
    await authenticateAccountDevice(req3, res3 as any, () => {});
    assert.equal(res3.statusCode, 403);
  });

  it('enforceIdempotency returns 409 on in-flight lock or race, replays 200/201/204, and supports account scope (group: null)', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{"a":1}');
    const tsRace = String(Date.now());
    const sig = kp.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-race-0123456789', rawBody, tsRace);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );

    const runGroupMw = async (req: any, res: any, next: () => void) => {
      let ok = false;
      await authenticateGroupDevice(req, res, () => {
        ok = true;
      });
      if (ok) await enforceIdempotency(req, res, next);
    };

    // Case A: findOne sees statusCode: 0 immediately
    t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock({ statusCode: 0 }));
    const reqA = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-race-0123456789', 'x-timestamp': tsRace, 'x-signature': sig },
    });
    const resA = createMockRes();
    let nextA = false;
    await runGroupMw(reqA, resA as any, () => {
      nextA = true;
    });
    assert.equal(nextA, false);
    assert.equal(resA.statusCode, 409);

    // Case B: E11000 race -> concurrent findOne returns statusCode: 0
    let findCalls = 0;
    t.mock.method(IdempotencyRecord, 'findOne', () => {
      findCalls += 1;
      return createQueryMock(findCalls === 1 ? null : { statusCode: 0 });
    });
    t.mock.method(IdempotencyRecord, 'create', async () => {
      const err: any = new Error('Duplicate key');
      err.code = 11000;
      throw err;
    });
    const resB = createMockRes();
    await runGroupMw(reqA, resB as any, () => {});
    assert.equal(resB.statusCode, 409);

    // Case C: Account-scoped idempotency uses group: null
    let capturedLock: any;
    let capturedFindFilter: any;
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );
    t.mock.method(IdempotencyRecord, 'findOne', (filter: any) => {
      capturedFindFilter = filter;
      return createQueryMock(null);
    });
    t.mock.method(IdempotencyRecord, 'create', async (doc: any) => {
      capturedLock = doc;
      return doc;
    });
    t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));
    let persistedFilter: any;
    t.mock.method(IdempotencyRecord, 'updateOne', async (filter: any) => {
      persistedFilter = filter;
      return {};
    });

    const tsAcc = String(Date.now());
    const accMutNonce = `nonce-acc-${newObjectId()}`;
    const accBody = Buffer.from('{}');
    const sigAcc = kp.signHttp('POST', '/users/device-auth/account-link', accMutNonce, accBody, tsAcc);
    const reqAcc = createMockReq({
      method: 'POST',
      baseUrl: '/users',
      path: '/device-auth/account-link',
      params: {},
      rawBody: accBody,
      headers: { 'x-person-id': personId, 'x-nonce': accMutNonce, 'x-timestamp': tsAcc, 'x-signature': sigAcc },
    });
    const resAcc = createMockRes();
    await authenticateAccountDevice(reqAcc, resAcc as any, () => {});
    await enforceIdempotency(reqAcc, resAcc as any, () => {
      resAcc.status(200).json([]);
    });
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(capturedFindFilter.group, null);
    assert.equal(capturedLock.group, null);
    assert.equal(persistedFilter.group, null);
  });

  it('replays cached 200, 201, and 204 responses and rejects mismatched x-nonce reuse with 409', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{"x":1}');
    const bodyHash = sha256Hex(rawBody);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );

    for (const statusCode of [200, 201, 204] as const) {
      const method = statusCode === 204 ? 'DELETE' : 'POST';
      const path = statusCode === 204 ? '/expenses/123' : '/expenses';
      const nonce = `replay-nonce-${statusCode}`;
      const tsRep = String(Date.now());
      const sig = kp.signHttp(method, `/groups/${groupId}${path}`, nonce, rawBody, tsRep);

      t.mock.method(IdempotencyRecord, 'findOne', () =>
        createQueryMock({
          statusCode,
          method,
          path: `/groups/${groupId}${path}`,
          bodyHash,
          responseBody: statusCode === 204 ? null : { ok: statusCode },
        })
      );

      const req = createMockReq({
        method,
        baseUrl: `/groups/${groupId}`,
        path,
        params: { groupId },
        rawBody,
        headers: { 'x-person-id': personId, 'x-nonce': nonce, 'x-timestamp': tsRep, 'x-signature': sig },
      });
      const res = createMockRes();
      let nextCalled = false;
      await authenticateGroupDevice(req, res as any, () => {});
      await enforceIdempotency(req, res as any, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, false);
      assert.equal(res.statusCode, statusCode);
    }

    const tsMis = String(Date.now());
    const sigMismatch = kp.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-reuse-0123456789', rawBody, tsMis);
    t.mock.method(IdempotencyRecord, 'findOne', () =>
      createQueryMock({
        statusCode: 201,
        method: 'PUT',
        path: `/groups/${groupId}/expenses`,
        bodyHash,
        responseBody: { id: '1' },
      })
    );
    const reqMis = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-reuse-0123456789', 'x-timestamp': tsMis, 'x-signature': sigMismatch },
    });
    const resMis = createMockRes();
    await authenticateGroupDevice(reqMis, resMis as any, () => {});
    await enforceIdempotency(reqMis, resMis as any, () => {});
    assert.equal(resMis.statusCode, 409);
  });

  it('releases in-flight lock on 4xx/5xx error finish or releaseIdempotencyLock, preserves lock on premature close, and flushes persistIdempotency synchronously', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{}');
    const tsFail = String(Date.now());
    const sig = kp.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-fail-0123456789', rawBody, tsFail);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );
    t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock(null));
    t.mock.method(IdempotencyRecord, 'create', async (doc: any) => doc);
    const deleteCalls: any[] = [];
    t.mock.method(IdempotencyRecord, 'deleteOne', async (filter: any) => {
      deleteCalls.push(filter);
      return { deletedCount: 1 };
    });
    let updateCalls = 0;
    t.mock.method(IdempotencyRecord, 'updateOne', async () => {
      updateCalls += 1;
      return { matchedCount: 1, modifiedCount: 1 };
    });

    const req1 = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-fail-0123456789', 'x-timestamp': tsFail, 'x-signature': sig },
    });
    const res1 = createMockRes();
    await authenticateGroupDevice(req1, res1 as any, () => {});
    await enforceIdempotency(req1, res1 as any, () => {
      res1.status(400).json({ message: 'Validation failed' });
    });

    assert.equal(deleteCalls.length, 1);
    assert.deepEqual(deleteCalls[0], {
      key: 'nonce-fail-0123456789',
      group: groupId,
      person: personId,
      statusCode: 0,
    });

    // Premature socket close while handler is in-flight must NOT delete active lock
    const res2 = createMockRes();
    await authenticateGroupDevice(req1, res2 as any, () => {});
    await enforceIdempotency(req1, res2 as any, () => {
      res2.emit('close');
    });
    assert.equal(deleteCalls.length, 1);

    // Explicit releaseIdempotencyLock callback (uncaught error path) DOES release the lock
    await res2.locals.releaseIdempotencyLock();
    assert.equal(deleteCalls.length, 2);

    // persistIdempotency flushes synchronously before res.json and prevents duplicate updateOne
    const res3 = createMockRes();
    await authenticateGroupDevice(req1, res3 as any, () => {});
    await enforceIdempotency(req1, res3 as any, async () => {
      await persistIdempotency(groupId, personId, res3 as any, 201, { id: 'sync-1' });
      assert.equal(updateCalls, 1);
      assert.equal(res3.locals.idempotencyPersisted, true);
      res3.status(201).json({ id: 'sync-1' });
    });
    assert.equal(updateCalls, 1);
    assert.equal(deleteCalls.length, 2);
  });

  it('requireTrustedDevice, saveIdempotencyResult, requireGroupMember, requireGroupOwner, allowMemberOrInviteSecret, and verifyPollToken work as expected', async (t) => {
    const resUntrusted = createMockRes();
    resUntrusted.locals.verifiedKeyTrusted = false;
    let nextUntrusted = false;
    requireTrustedDevice(createMockReq(), resUntrusted as any, () => {
      nextUntrusted = true;
    });
    assert.equal(nextUntrusted, false);
    assert.equal(resUntrusted.statusCode, 403);

    const resTrusted = createMockRes();
    resTrusted.locals.verifiedKeyTrusted = true;
    let nextTrusted = false;
    requireTrustedDevice(createMockReq(), resTrusted as any, () => {
      nextTrusted = true;
    });
    assert.equal(nextTrusted, true);

    const groupId = newObjectId();
    const ownerId = newObjectId();
    const memberId = newObjectId();
    const outsiderId = newObjectId();
    const kp = generateTestKeyPair();

    const calls: any[] = [];
    t.mock.method(IdempotencyRecord, 'updateOne', async (filter: any, update: any, opts: any) => {
      calls.push({ filter, update, opts });
      return {};
    });
    await saveIdempotencyResult(null, ownerId, 'n-acc', 200, []);
    assert.equal(calls[0].filter.group, null);

    t.mock.method(Group, 'findById', () =>
      createQueryMock({
        _id: groupId,
        owner: ownerId,
        groupSecret: 'inv-sec',
        groupSecretExpiresAt: new Date(Date.now() + 86_400_000),
        members: [ownerId, memberId],
      })
    );
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: memberId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );

    const resOut = createMockRes();
    resOut.locals.verifiedPersonId = outsiderId;
    await requireGroupMember(createMockReq({ params: { groupId } }), resOut as any, () => {});
    assert.equal(resOut.statusCode, 403);

    const reqMem = createMockReq({ params: { groupId } });
    const resMem = createMockRes();
    resMem.locals.verifiedPersonId = memberId;
    let nextMem = false;
    await requireGroupMember(reqMem, resMem as any, () => {
      nextMem = true;
    });
    assert.equal(nextMem, true);

    await requireGroupOwner(reqMem, resMem as any, () => {});
    assert.equal(resMem.statusCode, 403);

    // allowMemberOrInviteSecret supports invite secret and ECDSA member auth
    const resSec = createMockRes();
    let nextSec = false;
    await allowMemberOrInviteSecret(
      createMockReq({ params: { groupId }, headers: { 'x-group-secret': 'inv-sec' } }),
      resSec as any,
      () => {
        nextSec = true;
      }
    );
    assert.equal(nextSec, true);
    assert.equal(resSec.locals.inviteSecretVerified, true);

    const tsRead = String(Date.now());
    const nRead = `n-read-${newObjectId()}`;
    const sig = kp.signHttp('GET', `/groups/${groupId}`, nRead, '', tsRead);
    const resSig = createMockRes();
    let nextSig = false;
    await allowMemberOrInviteSecret(
      createMockReq({
        method: 'GET',
        baseUrl: `/groups/${groupId}`,
        path: '/',
        params: { groupId },
        headers: { 'x-person-id': memberId, 'x-nonce': nRead, 'x-timestamp': tsRead, 'x-signature': sig },
      }),
      resSig as any,
      () => {
        nextSig = true;
      }
    );
    assert.equal(nextSig, true);

    // Stripping or tampering ?expectedVersion= on DELETE breaks ECDSA signature verification
    const tsDel = String(Date.now());
    const nDel = `n-del-${newObjectId()}`;
    const sigDel = kp.signHttp('DELETE', `/groups/${groupId}/expenses/exp1?expectedVersion=2`, nDel, '', tsDel);
    const resStripped = createMockRes();
    await authenticateGroupDevice(
      createMockReq({
        method: 'DELETE',
        baseUrl: `/groups/${groupId}`,
        path: '/expenses/exp1',
        params: { groupId },
        query: {},
        headers: { 'x-person-id': memberId, 'x-nonce': nDel, 'x-timestamp': tsDel, 'x-signature': sigDel },
      }),
      resStripped as any,
      () => {}
    );
    assert.equal(resStripped.statusCode, 403);

    const resSignedQs = createMockRes();
    let nextSignedQs = false;
    await authenticateGroupDevice(
      createMockReq({
        method: 'DELETE',
        baseUrl: `/groups/${groupId}`,
        path: '/expenses/exp1',
        params: { groupId },
        query: { expectedVersion: '2' },
        headers: { 'x-person-id': memberId, 'x-nonce': nDel, 'x-timestamp': tsDel, 'x-signature': sigDel },
      }),
      resSignedQs as any,
      () => {
        nextSignedQs = true;
      }
    );
    assert.equal(nextSignedQs, true);

    const reqId = newObjectId();
    const pollToken = 'my-poll-token';
    t.mock.method(DeviceAuthRequest, 'findById', () =>
      createQueryMock({
        _id: reqId,
        kind: 'approval',
        status: 'pending',
        pollTokenHash: sha256Hex(pollToken),
        expiresAt: new Date(Date.now() + 60_000),
      })
    );
    const resBadPoll = createMockRes();
    await verifyPollToken(
      createMockReq({ params: { requestId: reqId }, headers: { 'x-poll-token': 'bad' } }),
      resBadPoll as any,
      () => {}
    );
    assert.equal(resBadPoll.statusCode, 403);

    // query.pollToken fallback is rejected — only x-poll-token header is accepted
    const resQueryPoll = createMockRes();
    await verifyPollToken(
      createMockReq({ params: { requestId: reqId }, query: { pollToken }, headers: {} }),
      resQueryPoll as any,
      () => {}
    );
    assert.equal(resQueryPoll.statusCode, 403);
  });

  it('enforceIdempotency accepts Idempotency-Key fallback and cleans stale >30s pending locks', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    let staleCleanedFilter: any = null;
    let createdLock: any = null;
    let savedPayload: any = null;

    t.mock.method(IdempotencyRecord, 'findOne', () =>
      createQueryMock({
        key: 'idem-fallback-1',
        group: groupId,
        person: personId,
        statusCode: 0,
        createdAt: new Date(Date.now() - 35_000),
      })
    );
    t.mock.method(IdempotencyRecord, 'deleteOne', async (filter: any) => {
      staleCleanedFilter = filter;
      return { deletedCount: 1 };
    });
    t.mock.method(IdempotencyRecord, 'create', async (doc: any) => {
      createdLock = doc;
      return doc;
    });
    t.mock.method(IdempotencyRecord, 'updateOne', async (_f: any, upd: any) => {
      savedPayload = upd.$set;
      return {};
    });

    const req = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody: Buffer.from('{"a":1}'),
      headers: { 'idempotency-key': 'idem-fallback-1' },
    });
    const res = createMockRes();
    res.locals.verifiedPersonId = personId;

    let nextCalled = false;
    await enforceIdempotency(req, res as any, () => {
      nextCalled = true;
      res.status(201).json({ ok: true });
    });
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(nextCalled, true);
    assert.equal(staleCleanedFilter.statusCode, 0);
    assert.ok(staleCleanedFilter.createdAt.$lt instanceof Date);
    assert.equal(createdLock.key, 'idem-fallback-1');
    assert.equal(savedPayload.statusCode, 201);
  });
});

describe('middleware/auth — authenticateGroupDeviceWithGroup', () => {
  const groupId = newObjectId();
  const personId = newObjectId();
  const key = generateTestKeyPair();
  const path = `/groups/${groupId}/expenses`;

  const run = async (nonce: string, signer = key) => {
    const ts = String(Date.now());
    const req = createMockReq({
      method: 'GET',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      headers: {
        'x-person-id': personId,
        'x-nonce': nonce,
        'x-timestamp': ts,
        'x-signature': signer.signHttp('GET', path, nonce, '', ts),
      },
    });
    const res = createMockRes();
    let passed = false;
    await authenticateGroupDeviceWithGroup(req, res as any, () => {
      passed = true;
    });
    return { req, res, passed };
  };

  const mockKey = (t: any) =>
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: key.kid, jwk: key.publicKeyJwk }] })
    );

  it('exposes the group only when signature and nonce pass', async (t) => {
    mockKey(t);
    const group = { _id: groupId, members: [personId] };
    t.mock.method(Group, 'findById', () => createQueryMock(group));

    const bad = await run('nonce-bad-0123456789', generateTestKeyPair());
    assert.equal(bad.res.statusCode, 403);
    assert.equal(bad.res.locals.group, undefined);

    const ok = await run('nonce-ok-0123456789');
    assert.equal(ok.passed, true);
    assert.deepEqual(ok.res.locals.group, group);

    const replay = await run('nonce-ok-0123456789');
    assert.equal(replay.res.statusCode, 401);
    assert.equal(replay.res.locals.group, undefined);
  });

  it('still rejects a non-member', async (t) => {
    mockKey(t);
    t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, members: [newObjectId()] }));
    const { req, res, passed } = await run('nonce-outsider-0123456789');
    assert.equal(passed, true);
    let member = false;
    await requireGroupMember(req, res as any, () => {
      member = true;
    });
    assert.equal(member, false);
    assert.equal(res.statusCode, 403);
  });

  it('keeps the auth answer when the group read fails, and 404s a missing group', async (t) => {
    mockKey(t);
    t.mock.method(Group, 'findById', () => createQueryRejectMock(new Error('db down')));
    const bad = await run('nonce-down-0123456789', generateTestKeyPair());
    assert.equal(bad.res.statusCode, 403);

    t.mock.method(Group, 'findById', () => createQueryMock(null));
    const { req, res } = await run('nonce-gone-0123456789');
    await requireGroupMember(req, res as any, () => {});
    assert.equal(res.statusCode, 404);
  });
});
