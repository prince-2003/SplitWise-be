import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeKid,
  generateToken,
  hashIp,
  sha256Hex,
  validatePublicKeyJwk,
  verifyEcdsaSignature,
} from '@/utils/crypto';
import {
  claimTokenSchema,
  createGroupSchema,
  createUserSchema,
  deviceAuthRequestSchema,
  createTemplateSchema,
  expenseSchema,
  joinGroupSchema,
  respondDeviceApprovalSchema,
  settlementSchema,
  validateBody,
  validateObjectIdParams,
} from '@/middleware/validate';
import {
  InMemoryCoordinationAdapter,
  MAX_MEM_ENTRIES,
} from '@/utils/coordination';
import { sendErrorResponse } from '@/utils/errors';
import { createMockReq, createMockRes, generateTestKeyPair, newObjectId, waitFor } from './helpers/testUtils';

describe('utils/crypto', () => {
  it('generateToken produces unique 64-char hex tokens', () => {
    const t1 = generateToken();
    const t2 = generateToken();
    assert.match(t1, /^[a-f0-9]{64}$/);
    assert.match(t2, /^[a-f0-9]{64}$/);
    assert.notEqual(t1, t2);
  });

  it('sha256Hex hashes both strings and Buffers identically', () => {
    const strHash = sha256Hex('splitr-test');
    const bufHash = sha256Hex(Buffer.from('splitr-test', 'utf8'));
    assert.equal(strHash, bufHash);
    assert.equal(strHash.length, 64);
    assert.equal(
      sha256Hex(''),
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
  });

  it('computeKid returns 16-char hex digest of x:y', () => {
    const kp = generateTestKeyPair();
    const expected = sha256Hex(`${kp.publicKeyJwk.x}:${kp.publicKeyJwk.y}`).slice(0, 16);
    assert.equal(computeKid(kp.publicKeyJwk), expected);
    assert.match(computeKid(kp.publicKeyJwk), /^[a-f0-9]{16}$/);
  });

  it('validatePublicKeyJwk sanitizes valid P-256 JWK and computes kid', () => {
    const kp = generateTestKeyPair();
    const dirty = {
      ...kp.publicKeyJwk,
      d: 'should-be-stripped',
      key_ops: ['verify'],
    };
    const { safeJwk, kid } = validatePublicKeyJwk(dirty);
    assert.deepEqual(safeJwk, {
      kty: 'EC',
      crv: 'P-256',
      x: kp.publicKeyJwk.x,
      y: kp.publicKeyJwk.y,
      ext: true,
    });
    assert.equal(kid, kp.kid);
  });

  it('validatePublicKeyJwk rejects invalid kty, crv, missing coordinates, or invalid curve points', () => {
    const kp = generateTestKeyPair();
    assert.throws(() => validatePublicKeyJwk(null as any), /Invalid ECDSA P-256/);
    assert.throws(
      () => validatePublicKeyJwk({ ...kp.publicKeyJwk, kty: 'RSA' }),
      /Invalid ECDSA P-256/
    );
    assert.throws(
      () => validatePublicKeyJwk({ ...kp.publicKeyJwk, crv: 'P-384' }),
      /Invalid ECDSA P-256/
    );
    assert.throws(
      () => validatePublicKeyJwk({ ...kp.publicKeyJwk, x: '' }),
      /Invalid ECDSA P-256/
    );
    assert.throws(
      () =>
        validatePublicKeyJwk({
          kty: 'EC',
          crv: 'P-256',
          x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          y: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        }),
      /Invalid ECDSA P-256 curve point/
    );
  });

  it('verifyEcdsaSignature verifies valid IEEE P1363 signatures and rejects tampering/wrong key', () => {
    const kp1 = generateTestKeyPair();
    const kp2 = generateTestKeyPair();
    const msg = 'POST:/groups/123/expenses:nonce-1:abc';
    const sig = kp1.signCanonical(msg);

    assert.equal(verifyEcdsaSignature(kp1.publicKeyJwk, msg, sig), true);
    assert.equal(verifyEcdsaSignature(kp1.publicKeyJwk, `${msg}-tampered`, sig), false);
    assert.equal(verifyEcdsaSignature(kp2.publicKeyJwk, msg, sig), false);
    assert.equal(verifyEcdsaSignature(kp1.publicKeyJwk, msg, 'not-valid-b64'), false);
    assert.equal(verifyEcdsaSignature({ kty: 'EC' } as any, msg, sig), false);
  });
});

describe('middleware/validate', () => {
  it('validateObjectIdParams allows valid 24-hex params and rejects invalid ones with 400', () => {
    const mw = validateObjectIdParams('groupId', 'expenseId');

    const validReq = createMockReq({
      params: { groupId: newObjectId(), expenseId: newObjectId() },
    });
    const validRes = createMockRes();
    let nextCalled = false;
    mw(validReq, validRes as any, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(validRes.sent, false);

    for (const bad of ['', '123', 'zzzzzzzzzzzzzzzzzzzzzzzz', '65a1b2c3d4e5f6a7b8c9d0e']) {
      const badReq = createMockReq({
        params: { groupId: newObjectId(), expenseId: bad },
      });
      const badRes = createMockRes();
      let badNext = false;
      mw(badReq, badRes as any, () => {
        badNext = true;
      });
      assert.equal(badNext, false);
      assert.equal(badRes.statusCode, 400);
      assert.match(badRes.body.message, /Invalid expenseId format/);
    }
  });

  it('validateBody transforms parsed data onto req.body and returns 400 on failure', () => {
    const mw = validateBody(createUserSchema);

    const reqOk = createMockReq({ body: { name: '  Alice  ', email: '  ALICE@Example.COM ' } });
    const resOk = createMockRes();
    let nextOk = false;
    mw(reqOk, resOk as any, () => {
      nextOk = true;
    });
    assert.equal(nextOk, true);
    assert.deepEqual(reqOk.body, { name: 'Alice', email: 'alice@example.com' });

    const reqBad = createMockReq({ body: { name: '   ', email: 'not-an-email' } });
    const resBad = createMockRes();
    let nextBad = false;
    mw(reqBad, resBad as any, () => {
      nextBad = true;
    });
    assert.equal(nextBad, false);
    assert.equal(resBad.statusCode, 400);
    assert.match(resBad.body.message, /^name:/);
  });

  it('expenseSchema enforces min(0.01) and at most 2 decimal places on amount and shares', () => {
    const p1 = newObjectId();
    const p2 = newObjectId();

    const ok = expenseSchema.safeParse({
      description: '  Coffee ',
      amount: 0.01,
      paid_by: p1,
      expectedVersion: 1,
      split_details: [
        { id: p1, share: 0 },
        { id: p2, share: 0.01 },
      ],
    });
    assert.equal(ok.success, true);

    const tooSmall = expenseSchema.safeParse({
      description: 'Dust',
      amount: 0.009,
      split_details: [{ id: p1, share: 0 }],
    });
    assert.equal(tooSmall.success, false);

    const threeDecimalsAmount = expenseSchema.safeParse({
      description: 'Precision',
      amount: 10.123,
      split_details: [{ id: p1, share: 10.12 }],
    });
    assert.equal(threeDecimalsAmount.success, false);

    const threeDecimalsShare = expenseSchema.safeParse({
      description: 'Precision',
      amount: 10.12,
      split_details: [{ id: p1, share: 10.125 }],
    });
    assert.equal(threeDecimalsShare.success, false);

    const negativeShare = expenseSchema.safeParse({
      description: 'Negative',
      amount: 5,
      split_details: [{ id: p1, share: -1 }],
    });
    assert.equal(negativeShare.success, false);

    const emptySplits = expenseSchema.safeParse({
      description: 'Empty',
      amount: 5,
      split_details: [],
    });
    assert.equal(emptySplits.success, false);
  });

  it('expenses and templates refuse the same person twice in split_details', () => {
    const p1 = `a${newObjectId().slice(1)}`;
    const split_details = (second: string) => [{ id: p1, share: 4 }, { id: second, share: 6 }];
    const expense = (second: string) =>
      expenseSchema.safeParse({ description: 'x', amount: 10, split_details: split_details(second) });
    const template = (second: string) =>
      createTemplateSchema.safeParse({
        title: 't', amount: 10, splitMethod: 'exact', cadence: 'monthly', split_details: split_details(second),
      });
    for (const parse of [expense, template]) {
      assert.equal(parse(newObjectId()).success, true);
      // An ObjectId is the same person in either case.
      for (const same of [p1, p1.toUpperCase()]) {
        const res = parse(same);
        assert.equal(res.success, false);
        assert.match(res.error!.issues[0].message, /only be in the split once/);
      }
    }
  });

  it('split_details is capped at 50 and template shares need at most 2 decimals', () => {
    const splits = (n: number, share = 1) => Array.from({ length: n }, () => ({ id: newObjectId(), share }));
    assert.equal(expenseSchema.safeParse({ description: 'x', amount: 51, split_details: splits(50) }).success, true);
    assert.equal(expenseSchema.safeParse({ description: 'x', amount: 51, split_details: splits(51) }).success, false);
    const tpl = (split_details: any[]) => ({
      title: 't',
      amount: 10,
      splitMethod: 'equal',
      cadence: 'monthly',
      split_details,
    });
    assert.equal(createTemplateSchema.safeParse(tpl(splits(50))).success, true);
    assert.equal(createTemplateSchema.safeParse(tpl(splits(51))).success, false);
    assert.equal(createTemplateSchema.safeParse(tpl(splits(1, 1.005))).success, false);
  });

  it('hashIp is a keyed HMAC, stable per IP, not the plain SHA-256', () => {
    assert.equal(hashIp('1.2.3.4'), hashIp('1.2.3.4'));
    assert.notEqual(hashIp('1.2.3.4'), hashIp('1.2.3.5'));
    assert.notEqual(hashIp('1.2.3.4'), sha256Hex('1.2.3.4'));
    assert.equal(hashIp(undefined), 'unknown');
  });

  it('hashIp counts one IPv6 /64 as one visitor', () => {
    assert.equal(hashIp('2001:db8:1:2::1'), hashIp('2001:db8:1:2:aaaa:bbbb:cccc:dddd'));
    assert.notEqual(hashIp('2001:db8:1:2::1'), hashIp('2001:db8:1:3::1'));
  });

  it('settlementSchema enforces min(0.01), at most 2 decimal places, and valid ObjectId', () => {
    const to = newObjectId();
    const ok = settlementSchema.safeParse({ to, amount: 0.01, note: '  penny  ' });
    assert.equal(ok.success, true);
    if (ok.success) {
      assert.equal(ok.data.note, 'penny');
    }

    assert.equal(settlementSchema.safeParse({ to, amount: 0 }).success, false);
    assert.equal(settlementSchema.safeParse({ to, amount: 0.005 }).success, false);
    assert.equal(settlementSchema.safeParse({ to, amount: 12.345 }).success, false);
    assert.equal(settlementSchema.safeParse({ to: 'bad-id', amount: 10 }).success, false);
  });

  it('validates group, claim, device-auth request, and approval response schemas', () => {
    const kp = generateTestKeyPair();

    const g = createGroupSchema.safeParse({
      name: 'Trip',
      members: [{ name: 'Bob', email: 'BOB@test.com' }],
    });
    assert.equal(g.success, true);
    if (g.success) {
      assert.equal(g.data.category, 'default');
      assert.equal(g.data.members[0].email, 'bob@test.com');
    }

    assert.equal(
      claimTokenSchema.safeParse({
        claimToken: 'a'.repeat(32),
        publicKeyJwk: kp.publicKeyJwk,
      }).success,
      true
    );
    assert.equal(
      claimTokenSchema.safeParse({
        claimToken: 'short',
        publicKeyJwk: kp.publicKeyJwk,
      }).success,
      false
    );

    assert.equal(
      deviceAuthRequestSchema.safeParse({
        email: 'Alice@Example.com',
        publicKeyJwk: kp.publicKeyJwk,
      }).success,
      true
    );

    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve', code: '123456' }).success, true);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve' }).success, false);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'deny' }).success, true);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'ignore' }).success, false);

    assert.equal(
      createUserSchema.safeParse({
        name: 'Alice',
        email: 'alice@example.com',
        publicKeyJwk: kp.publicKeyJwk,
        deviceLabel: 'Laptop',
      }).success,
      true
    );

    assert.equal(
      joinGroupSchema.safeParse({
        name: 'Bob',
        email: 'BOB@example.com',
        publicKeyJwk: kp.publicKeyJwk,
        deviceLabel: 'Phone',
      }).success,
      true
    );
    assert.equal(
      joinGroupSchema.safeParse({
        name: 'Bob',
        email: 'bob@example.com',
      }).success,
      false
    );
  });
});

describe('utils/coordination & utils/errors', () => {
  it('InMemoryCoordinationAdapter caps size', async () => {
    assert.equal(MAX_MEM_ENTRIES, 50_000);
    const mem = new InMemoryCoordinationAdapter(50);
    for (let i = 0; i < 20; i++) {
      await mem.consumeNonce(`exp-${i}`, 1);
    }
    await waitFor(10);
    for (let i = 0; i < 65; i++) {
      await mem.consumeNonce(`k-${i}`, 60_000);
      await mem.incrementWindow(`w-${i}`, 60_000);
    }
    assert.ok((mem as any).nonces.size <= 50);
    assert.ok((mem as any).counters.size <= 50);
    assert.equal(await mem.consumeNonce('k-0', 60_000), true);
    assert.equal(await mem.consumeNonce('k-64', 60_000), false);
    await mem.close();
  });

  it('sendErrorResponse maps PayloadTooLargeError -> 413, SyntaxError -> 400, and CastError -> 400', () => {
    const res413 = createMockRes();
    const ptlErr: any = new Error('request entity too large');
    ptlErr.type = 'entity.too.large';
    ptlErr.status = 413;
    sendErrorResponse(res413 as any, ptlErr);
    assert.equal(res413.statusCode, 413);

    const resSyntax = createMockRes();
    const synErr: any = new SyntaxError('Unexpected token');
    synErr.status = 400;
    sendErrorResponse(resSyntax as any, synErr);
    assert.equal(resSyntax.statusCode, 400);

    const resCast = createMockRes();
    const castErr = new Error('Cast to ObjectId failed');
    castErr.name = 'CastError';
    sendErrorResponse(resCast as any, castErr);
    assert.equal(resCast.statusCode, 400);
  });
});
