import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  requireTrustedDevice,
  saveIdempotencyResult,
  verifyDeviceSignature,
  verifyGroupSecret,
} from '@/middleware/auth';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { IdempotencyRecord } from '@/models/idempotency';
import {
  createMockReq,
  createMockRes,
  createQueryMock,
  createQueryRejectMock,
  generateTestKeyPair,
  newObjectId,
} from './helpers/testUtils';

describe('middleware/auth — verifyGroupSecret', () => {
  it('returns 400 when groupId param is missing', async () => {
    const req = createMockReq({ params: {} });
    const res = createMockRes();
    let nextCalled = false;

    await verifyGroupSecret(req, res as any, () => {
      nextCalled = true;
    });

    assert.equal(nextCalled, false);
    assert.equal(res.statusCode, 400);
  });

  it('returns 401 when x-group-secret header is missing', async () => {
    const req = createMockReq({ params: { groupId: newObjectId() } });
    const res = createMockRes();
    let nextCalled = false;

    await verifyGroupSecret(req, res as any, () => {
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

    await verifyGroupSecret(req, res as any, () => {});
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

      await verifyGroupSecret(req, res as any, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, false);
      assert.equal(res.statusCode, 403);
    }
  });

  it('calls next() when groupSecret matches and returns 500 on DB error', async (t) => {
    const groupId = newObjectId();
    t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, groupSecret: 'valid-secret' }));

    const req = createMockReq({
      params: { groupId },
      headers: { 'x-group-secret': 'valid-secret' },
    });
    const res = createMockRes();
    let nextCalled = false;

    await verifyGroupSecret(req, res as any, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    t.mock.method(Group, 'findById', () => createQueryRejectMock(new Error('DB down')));
    const resErr = createMockRes();
    await verifyGroupSecret(req, resErr as any, () => {});
    assert.equal(resErr.statusCode, 500);
  });
});

describe('middleware/auth — verifyDeviceSignature & Idempotency', () => {
  it('returns 401 for missing headers or malformed x-person-id', async () => {
    const reqMissing = createMockReq({ params: { groupId: newObjectId() } });
    const resMissing = createMockRes();
    await verifyDeviceSignature(reqMissing, resMissing as any, () => {});
    assert.equal(resMissing.statusCode, 401);

    const reqBadId = createMockReq({
      params: { groupId: newObjectId() },
      headers: { 'x-person-id': 'bad-id', 'x-nonce': 'n1', 'x-signature': 'sig' },
    });
    const resBadId = createMockRes();
    await verifyDeviceSignature(reqBadId, resBadId as any, () => {});
    assert.equal(resBadId.statusCode, 401);
  });

  it('returns 403 when balance is absent or has no registered keys, or signature is invalid', async (t) => {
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
      headers: { 'x-person-id': personId, 'x-nonce': 'n1', 'x-signature': 'sig' },
    });
    const resNoBal = createMockRes();
    await verifyDeviceSignature(reqNoBal, resNoBal as any, () => {});
    assert.equal(resNoBal.statusCode, 403);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp1.kid, jwk: kp1.publicKeyJwk }] })
    );
    const badSig = kp2.signHttp('POST', `/groups/${groupId}/expenses`, 'n1', '{}');
    const reqBadSig = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      body: {},
      rawBody: Buffer.from('{}'),
      headers: { 'x-person-id': personId, 'x-nonce': 'n1', 'x-signature': badSig },
    });
    const resBadSig = createMockRes();
    await verifyDeviceSignature(reqBadSig, resBadSig as any, () => {});
    assert.equal(resBadSig.statusCode, 403);
  });

  it('verifies canonical signature for legacy publicKeyJwk and multi-device trusted/untrusted keys', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kpTrusted = generateTestKeyPair();
    const kpUntrusted = generateTestKeyPair();
    const kpLegacy = generateTestKeyPair();

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({
        group: groupId,
        person: personId,
        publicKeyJwk: kpLegacy.publicKeyJwk,
        publicKeys: [
          { kid: kpTrusted.kid, jwk: kpTrusted.publicKeyJwk, trustedForAccount: true },
          { kid: kpUntrusted.kid, jwk: kpUntrusted.publicKeyJwk, trustedForAccount: false },
        ],
      })
    );
    t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock(null));
    t.mock.method(IdempotencyRecord, 'create', async (doc: any) => doc);
    t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));

    const rawBody = Buffer.from(JSON.stringify({ description: 'Lunch' }), 'utf8');

    // 1. Trusted multi-device key (also test trailing slash normalization)
    const sigTrusted = kpTrusted.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-t', rawBody);
    const req1 = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses/',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-t', 'x-signature': sigTrusted },
    });
    const res1 = createMockRes();
    let next1 = false;
    await verifyDeviceSignature(req1, res1 as any, () => {
      next1 = true;
    });
    assert.equal(next1, true);
    assert.equal(res1.locals.verifiedPersonId, personId);
    assert.equal(res1.locals.verifiedKeyTrusted, true);
    assert.equal(res1.locals.verifiedKeyKid, kpTrusted.kid);
    assert.equal(res1.locals.idempotencyKey, 'nonce-t');

    // 2. Untrusted multi-device key (e.g. group-only or owner-recovered)
    const sigUntrusted = kpUntrusted.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-u', rawBody);
    const req2 = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-u', 'x-signature': sigUntrusted },
    });
    const res2 = createMockRes();
    let next2 = false;
    await verifyDeviceSignature(req2, res2 as any, () => {
      next2 = true;
    });
    assert.equal(next2, true);
    assert.equal(res2.locals.verifiedKeyTrusted, false);
    assert.equal(res2.locals.verifiedKeyKid, kpUntrusted.kid);

    // 3. Legacy publicKeyJwk
    const sigLegacy = kpLegacy.signHttp('GET', `/groups/${groupId}/invite`, 'nonce-l', '');
    const req3 = createMockReq({
      method: 'GET',
      baseUrl: `/groups/${groupId}`,
      path: '/invite',
      params: { groupId },
      rawBody: Buffer.from(''),
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-l', 'x-signature': sigLegacy },
    });
    const res3 = createMockRes();
    let next3 = false;
    await verifyDeviceSignature(req3, res3 as any, () => {
      next3 = true;
    });
    assert.equal(next3, true);
    assert.equal(res3.locals.verifiedKeyTrusted, true);
    assert.equal(res3.locals.verifiedKeyKid, kpLegacy.kid);
  });

  it('returns 409 when concurrent in-flight lock (statusCode: 0) exists directly or via 11000 race', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{"a":1}');
    const sig = kp.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-race', rawBody);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );

    // Case A: findOne sees statusCode: 0 immediately
    t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock({ statusCode: 0 }));
    const reqA = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-race', 'x-signature': sig },
    });
    const resA = createMockRes();
    let nextA = false;
    await verifyDeviceSignature(reqA, resA as any, () => {
      nextA = true;
    });
    assert.equal(nextA, false);
    assert.equal(resA.statusCode, 409);
    assert.match(resA.body.message, /already in progress/);

    // Case B: initial findOne returns null, create throws E11000, concurrent findOne returns statusCode: 0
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
    await verifyDeviceSignature(reqA, resB as any, () => {});
    assert.equal(resB.statusCode, 409);
    assert.match(resB.body.message, /already in progress/);

    // Case C: create hits E11000, first lock is released before findOne runs (returns null), retry succeeds
    let findCallsC = 0;
    let createCallsC = 0;
    t.mock.method(IdempotencyRecord, 'findOne', () => {
      findCallsC += 1;
      return createQueryMock(null);
    });
    t.mock.method(IdempotencyRecord, 'create', async (doc: any) => {
      createCallsC += 1;
      if (createCallsC === 1) {
        const err: any = new Error('Duplicate key');
        err.code = 11000;
        throw err;
      }
      return doc;
    });
    t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));
    const resC = createMockRes();
    let nextC = false;
    await verifyDeviceSignature(reqA, resC as any, () => {
      nextC = true;
    });
    assert.equal(createCallsC, 2);
    assert.equal(findCallsC, 2);
    assert.equal(nextC, true);
  });

  it('replays cached 200, 201, and 204 responses without invoking next()', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{"x":1}');
    const bodyHash = require('@/utils/crypto').sha256Hex(rawBody);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );

    for (const statusCode of [200, 201, 204] as const) {
      const method = statusCode === 204 ? 'DELETE' : 'POST';
      const path = statusCode === 204 ? '/expenses/123' : '/expenses';
      const nonce = `replay-${statusCode}`;
      const sig = kp.signHttp(method, `/groups/${groupId}${path}`, nonce, rawBody);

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
        headers: { 'x-person-id': personId, 'x-nonce': nonce, 'x-signature': sig },
      });
      const res = createMockRes();
      let nextCalled = false;
      await verifyDeviceSignature(req, res as any, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, false);
      assert.equal(res.statusCode, statusCode);
      if (statusCode === 204) {
        assert.equal(res.body, undefined);
      } else {
        assert.deepEqual(res.body, { ok: statusCode });
      }
    }
  });

  it('returns 409 when x-nonce is reused with mismatched method, path, or bodyHash', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{"amount":10}');
    const sig = kp.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-reuse', rawBody);

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ group: groupId, person: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );

    const baseRecord = {
      statusCode: 201,
      method: 'POST',
      path: `/groups/${groupId}/expenses`,
      bodyHash: require('@/utils/crypto').sha256Hex(rawBody),
      responseBody: { id: '1' },
    };

    const mismatches = [
      { ...baseRecord, method: 'PUT' },
      { ...baseRecord, path: `/groups/${groupId}/settlements` },
      { ...baseRecord, bodyHash: 'deadbeef' },
    ];

    for (const rec of mismatches) {
      t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock(rec));
      const req = createMockReq({
        method: 'POST',
        baseUrl: `/groups/${groupId}`,
        path: '/expenses',
        params: { groupId },
        rawBody,
        headers: { 'x-person-id': personId, 'x-nonce': 'nonce-reuse', 'x-signature': sig },
      });
      const res = createMockRes();
      await verifyDeviceSignature(req, res as any, () => {});
      assert.equal(res.statusCode, 409);
      assert.match(res.body.message, /reused with a different/);
    }
  });

  it('releases in-flight lock on 4xx/5xx error finish or premature close', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const rawBody = Buffer.from('{}');
    const sig = kp.signHttp('POST', `/groups/${groupId}/expenses`, 'nonce-fail', rawBody);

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

    // Finish via 400 error response
    const req1 = createMockReq({
      method: 'POST',
      baseUrl: `/groups/${groupId}`,
      path: '/expenses',
      params: { groupId },
      rawBody,
      headers: { 'x-person-id': personId, 'x-nonce': 'nonce-fail', 'x-signature': sig },
    });
    const res1 = createMockRes();
    await verifyDeviceSignature(req1, res1 as any, () => {
      res1.status(400).json({ message: 'Validation failed' });
    });

    assert.equal(deleteCalls.length, 1);
    assert.deepEqual(deleteCalls[0], {
      key: 'nonce-fail',
      group: groupId,
      person: personId,
      statusCode: 0,
    });

    // Premature close before writableEnded
    const res2 = createMockRes();
    await verifyDeviceSignature(req1, res2 as any, () => {
      res2.emit('close');
    });
    assert.equal(deleteCalls.length, 2);
  });

  it('requireTrustedDevice blocks untrusted devices with 403 and allows trusted devices', () => {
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
  });

  it('saveIdempotencyResult upserts result and ignores missing nonce or DB duplicate race', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const calls: any[] = [];
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async (filter: any, update: any, opts: any) => {
      calls.push({ filter, update, opts });
      return {};
    });

    await saveIdempotencyResult(groupId, personId, undefined, 200, { ok: true });
    assert.equal(calls.length, 0);

    await saveIdempotencyResult(groupId, personId, 'n-save', 201, { id: 'e1' }, {
      method: 'POST',
      path: `/groups/${groupId}/expenses`,
      bodyHash: 'abc',
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].update.$set.statusCode, 201);
    assert.deepEqual(calls[0].opts, { upsert: true });

    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => {
      throw new Error('E11000');
    });
    await assert.doesNotReject(() =>
      saveIdempotencyResult(groupId, personId, 'n-save', 201, { id: 'e1' })
    );
  });
});
