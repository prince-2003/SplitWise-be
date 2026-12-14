import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createHash, generateKeyPairSync, sign } from 'crypto';
import mongoose from 'mongoose';
import { Person } from '@/models/user';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { IdempotencyRecord } from '@/models/idempotency';
import { WebAuthnChallenge, WEBAUTHN_CHALLENGE_TTL_MS } from '@/models/webauthnChallenge';
import * as wsMod from '@/ws/deviceAuthWs';
import {
  RECOVERY_CODE_ALPHABET,
  RECOVERY_CODE_COUNT,
  generateFormattedRecoveryCode,
  hashRecoveryCode,
  generateRecoveryCodesForPerson,
  getRecoveryCodesStatus,
  normalizeRecoveryCode,
  recoverWithCode,
} from '@/services/recoveryCodes';
import {
  MAX_PASSKEYS,
  createPasskeyLoginOptions,
  createPasskeyRegistrationOptions,
  getWebAuthnConfig,
  listPasskeys,
  removePasskey,
  toPublicKeyBytes,
  verifyPasskeyLogin,
  verifyPasskeyRegistration,
  webauthnAdapter,
} from '@/services/passkey';
import { sha256Hex } from '@/utils/crypto';
import { BadRequestError, ConflictError, NotFoundError, UnauthorizedError } from '@/utils/errors';
import {
  createMockSession,
  createQueryMock,
  generateTestKeyPair,
  newObjectId,
  waitFor,
} from './helpers/testUtils';

function toBase64Url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Encodes an ECDSA P-256 public key JWK into a minimal COSE EC2 ES256 key buffer
 * accepted by @simplewebauthn/server v14 for real cryptographic WebAuthn verification.
 */
function encodeP256CosePublicKey(jwk: Record<string, any>): Buffer {
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  // CBOR map(5): { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
  return Buffer.concat([
    Buffer.from([0xa5]),
    Buffer.from([0x01, 0x02]),
    Buffer.from([0x03, 0x26]),
    Buffer.from([0x20, 0x01]),
    Buffer.from([0x21, 0x58, x.length]),
    x,
    Buffer.from([0x22, 0x58, y.length]),
    y,
  ]);
}

function derToConcatSignature(derSig: Buffer): Buffer {
  // ASN.1 SEQUENCE { INTEGER r, INTEGER s } -> 64-byte IEEE P1363
  let offset = 2;
  if (derSig[1] & 0x80) offset = 2 + (derSig[1] & 0x7f);
  const rLen = derSig[offset + 1];
  const rRaw = derSig.subarray(offset + 2, offset + 2 + rLen);
  const sOffset = offset + 2 + rLen;
  const sLen = derSig[sOffset + 1];
  const sRaw = derSig.subarray(sOffset + 2, sOffset + 2 + sLen);

  const pad32 = (b: Buffer) => {
    const trimmed = b.length > 32 ? b.subarray(b.length - 32) : b;
    const out = Buffer.alloc(32);
    trimmed.copy(out, 32 - trimmed.length);
    return out;
  };
  return Buffer.concat([pad32(rRaw), pad32(sRaw)]);
}

function buildRealSignedAssertion(opts: {
  credentialId: string;
  challenge: string;
  origin: string;
  rpId: string;
  counter: number;
  backedUp?: boolean;
  userVerified?: boolean;
}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as Record<string, any>;
  const cosePublicKey = encodeP256CosePublicKey(jwk);

  const clientDataObj = {
    type: 'webauthn.get',
    challenge: opts.challenge,
    origin: opts.origin,
    crossOrigin: false,
  };
  const clientDataJSONBuf = Buffer.from(JSON.stringify(clientDataObj), 'utf8');
  const clientDataHash = createHash('sha256').update(clientDataJSONBuf).digest();

  const rpIdHash = createHash('sha256').update(opts.rpId, 'utf8').digest();
  const uvBit = opts.userVerified === false ? 0x00 : 0x04;
  const beBsBits = opts.backedUp ? 0x18 : 0x00;
  const flags = Buffer.from([0x01 | uvBit | beBsBits]); // UP (0x01) + optional UV (0x04) + optional BE/BS
  const signCount = Buffer.alloc(4);
  signCount.writeUInt32BE(opts.counter, 0);
  const authenticatorDataBuf = Buffer.concat([rpIdHash, flags, signCount]);

  const signatureBase = Buffer.concat([authenticatorDataBuf, clientDataHash]);
  const derSig = sign('sha256', signatureBase, privateKey);

  const assertion = {
    id: opts.credentialId,
    rawId: opts.credentialId,
    type: 'public-key' as const,
    clientExtensionResults: {},
    response: {
      clientDataJSON: toBase64Url(clientDataJSONBuf),
      authenticatorData: toBase64Url(authenticatorDataBuf),
      signature: toBase64Url(derSig),
    },
  };

  // Sanity check that our helper generates valid P1363 length if needed
  assert.equal(derToConcatSignature(derSig).length, 64);

  return { cosePublicKey, assertion };
}


/** Mongo `codeHash` matcher in recovery mocks: a plain value or `{ $in: [...] }`. */
function hashMatcher(m: any): string[] {
  if (m && typeof m === 'object' && Array.isArray(m.$in)) return m.$in;
  return m === undefined ? [] : [m];
}

describe('services/recoveryCodes', () => {
  it('generates 8 unambiguous Crockford Base32 XXXX-XXXX-XXXX codes and normalizes inputs', () => {
    const allowedChars = new Set(RECOVERY_CODE_ALPHABET.split(''));
    const forbidden = ['I', 'L', 'O', 'U', '0', '1'];

    for (let i = 0; i < 25; i++) {
      const code = generateFormattedRecoveryCode();
      assert.match(code, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      const raw = code.replace(/-/g, '');
      assert.equal(raw.length, 12);
      for (const ch of raw) {
        assert.ok(allowedChars.has(ch), `Unexpected char ${ch}`);
        assert.ok(!forbidden.includes(ch), `Ambiguous char ${ch}`);
      }
    }

    assert.equal(normalizeRecoveryCode('  ab23 - cd45_ef67! '), 'AB23CD45EF67');
  });

  it('generateRecoveryCodesForPerson atomically replaces hashes, emits invalidation, and status omits codeHash', async (t) => {
    const personId = newObjectId();
    let savedSet: any = null;
    const invEvents: any[] = [];

    t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });
    t.mock.method(Person, 'findByIdAndUpdate', (_id: string, update: any) => {
      savedSet = update.$set;
      return createQueryMock({ _id: personId });
    });

    const genRes = await generateRecoveryCodesForPerson(personId, { personId, kid: 'k1' });
    assert.equal(genRes.codes.length, RECOVERY_CODE_COUNT);
    assert.equal(genRes.totalCount, 8);
    assert.ok(genRes.generatedAt instanceof Date);
    assert.equal(new Set(genRes.codes).size, 8);
    assert.equal(savedSet.recoveryCodes.length, 8);
    for (let i = 0; i < 8; i++) {
      assert.equal(
        savedSet.recoveryCodes[i].codeHash,
        hashRecoveryCode(normalizeRecoveryCode(genRes.codes[i]))
      );
      assert.ok(savedSet.recoveryCodes[i].codeHash.startsWith('h2:'));
      assert.equal(savedSet.recoveryCodes[i].usedAt, null);
    }
    assert.equal(invEvents.length, 1);
    assert.deepEqual(invEvents[0].ids, [personId]);
    assert.deepEqual(invEvents[0].keys, [['account', 'recoveryCodes']]);

    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: personId,
        recoveryCodes: [
          { usedAt: new Date() },
          { usedAt: null },
          { usedAt: null },
        ],
        recoveryCodesGeneratedAt: genRes.generatedAt,
      })
    );

    const status = await getRecoveryCodesStatus(personId);
    assert.equal(status.hasCodes, true);
    assert.equal(status.remainingCount, 2);
    assert.equal(status.totalCount, 8);
    assert.equal('codeHash' in (status as any), false);
  });

  it('recoverWithCode validates JWK BEFORE burning code, enforces single-use atomic burn, and rejects reuse/wrong email', async (t) => {
    const personId = newObjectId();
    const gid = newObjectId();
    const kp = generateTestKeyPair();
    const plaintextCode = 'ABCD-EF23-GH45';
    const expectedHash = sha256Hex(normalizeRecoveryCode(plaintextCode));

    let burnAttemptCount = 0;
    const storedCodes: { codeHash: string; usedAt: Date | null }[] = [
      { codeHash: expectedHash, usedAt: null },
      { codeHash: sha256Hex('ZZZZZZZZZZZZ'), usedAt: null },
    ];

    t.mock.method(Person, 'findOneAndUpdate', (filter: any, update: any) => {
      burnAttemptCount += 1;
      if (filter.email !== 'alice@example.com') {
        return createQueryMock(null);
      }
      const targetHashes = hashMatcher(filter.recoveryCodes?.$elemMatch?.codeHash);
      const entry = storedCodes.find((c) => targetHashes.includes(c.codeHash) && c.usedAt === null);
      if (!entry) {
        return createQueryMock(null);
      }
      entry.usedAt = update.$set['recoveryCodes.$.usedAt'];
      return createQueryMock({
        _id: personId,
        name: 'Alice',
        email: 'alice@example.com',
        recoveryCodes: storedCodes.map((c) => ({ usedAt: c.usedAt })),
      });
    });

    // 1. Invalid / off-curve JWK must reject with 400 BEFORE touching DB
    await assert.rejects(
      () =>
        recoverWithCode({
          email: 'alice@example.com',
          code: plaintextCode,
          publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'invalid', y: 'invalid' },
        }),
      (err: any) => err instanceof BadRequestError && err.statusCode === 400
    );
    assert.equal(burnAttemptCount, 0, 'Invalid JWK must never attempt to burn a recovery code');

    // 2. Wrong email -> 401 generic error, code stays unburned
    await assert.rejects(
      () =>
        recoverWithCode({
          email: 'wrong@example.com',
          code: plaintextCode,
          publicKeyJwk: kp.publicKeyJwk,
        }),
      (err: any) =>
        err instanceof UnauthorizedError &&
        err.statusCode === 401 &&
        err.message === 'Invalid email or recovery code.'
    );
    assert.equal(storedCodes[0].usedAt, null);

    // 3. Valid recovery code (with messy casing/spaces) succeeds and authorizes device key
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [], emailVerifiedAt: new Date() }));
    t.mock.method(Person, 'updateOne', async () => ({ modifiedCount: 1 }));
    t.mock.method(Group, 'find', () =>
      createQueryMock([{ _id: gid, groupSecret: 'sec-1', members: [personId] }])
    );
    t.mock.method(Balance, 'find', () => createQueryMock([]));
    t.mock.method(Balance, 'bulkWrite', async () => ({ modifiedCount: 1 }));

    const invEvents: any[] = [];
    const approvalResolvedEvents: any[] = [];
    const pendingReqId = newObjectId();
    let updatedApprovalFilter: any = null;
    t.mock.method(DeviceAuthRequest, 'find', () => createQueryMock([{ _id: pendingReqId }]));
    t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', (filter: any) => {
      updatedApprovalFilter = filter;
      return createQueryMock({ _id: pendingReqId });
    });
    t.mock.method(wsMod, 'notifyApprovalResolved', (requestId: string, payload: any) => {
      approvalResolvedEvents.push({ requestId, payload });
      return true;
    });
    t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });

    const recovered = await recoverWithCode({
      email: '  Alice@Example.com ',
      code: ' abcd ef23-gh45 ',
      publicKeyJwk: kp.publicKeyJwk,
      deviceLabel: 'Recovered Phone',
    });
    assert.equal(recovered.personId, personId);
    assert.equal(recovered.name, 'Alice');
    assert.equal(recovered.email, 'alice@example.com');
    assert.equal(recovered.remainingRecoveryCodes, 1);
    assert.deepEqual(recovered.groups, [{ groupId: gid, groupSecret: 'sec-1' }]);
    assert.ok((storedCodes[0].usedAt as unknown) instanceof Date);
    assert.ok(updatedApprovalFilter, 'Pending OTP approval must be marked completed after recovery');
    assert.equal(approvalResolvedEvents.length, 1);
    assert.equal(approvalResolvedEvents[0].requestId, pendingReqId);
    assert.ok(
      invEvents.some(
        (e) =>
          e.ids[0] === personId &&
          JSON.stringify(e.keys) === JSON.stringify([['account', 'approvals']])
      )
    );
    assert.ok(
      invEvents.some(
        (e) =>
          e.ids[0] === personId &&
          JSON.stringify(e.keys) === JSON.stringify([['account', 'devices'], ['account', 'recoveryCodes']])
      )
    );

    // 4. Reusing the exact same burned code fails with 401
    await assert.rejects(
      () =>
        recoverWithCode({
          email: 'alice@example.com',
          code: plaintextCode,
          publicKeyJwk: kp.publicKeyJwk,
        }),
      (err: any) =>
        err instanceof UnauthorizedError &&
        err.statusCode === 401 &&
        err.message === 'Invalid email or recovery code.'
    );
  });
});

describe('models & services/passkey', () => {
  it('defines TTL index on WebAuthnChallenge and sparse unique index + hidden fields on Person', () => {
    const challengeIndexes = WebAuthnChallenge.schema.indexes();
    const ttlIdx = challengeIndexes.find(([fields]) => fields.expiresAt === 1);
    assert.ok(ttlIdx, 'WebAuthnChallenge must have expiresAt index');
    assert.equal(ttlIdx[1].expireAfterSeconds, 0);
    assert.equal(WEBAUTHN_CHALLENGE_TTL_MS, 5 * 60 * 1000);

    const personIndexes = Person.schema.indexes();
    const credIdx = personIndexes.find(([fields]) => fields['passkeys.credentialId'] === 1);
    assert.ok(credIdx, 'Person must index passkeys.credentialId');
    assert.equal(credIdx[1].unique, true);
    assert.equal(credIdx[1].sparse, true);

    const passkeysPath: any = Person.schema.path('passkeys');
    assert.equal(passkeysPath.schema.path('publicKey').options.select, false);
    const recoveryPath: any = Person.schema.path('recoveryCodes');
    assert.equal(recoveryPath.schema.path('codeHash').options.select, false);
  });

  it('resolves multi-RP ID and origins dynamically from env + incoming Origin header', () => {
    const prevName = process.env.WEBAUTHN_RP_NAME;
    const prevRpId = process.env.WEBAUTHN_RP_ID;
    const prevOrigins = process.env.WEBAUTHN_ORIGINS;
    const prevCors = process.env.CORS_ORIGINS;

    try {
      delete process.env.WEBAUTHN_RP_NAME;
      delete process.env.WEBAUTHN_RP_ID;
      delete process.env.WEBAUTHN_ORIGINS;
      delete process.env.CORS_ORIGINS;

      const defCfg = getWebAuthnConfig();
      assert.equal(defCfg.rpName, 'Splitr');
      assert.equal(defCfg.rpId, 'localhost');
      assert.deepEqual(defCfg.rpIds, ['localhost']);
      assert.deepEqual(defCfg.origins, ['http://localhost:5173']);

      process.env.WEBAUTHN_RP_ID = 'localhost, splitr-gray.vercel.app';
      process.env.WEBAUTHN_ORIGINS = 'http://localhost:5173/, https://splitr-gray.vercel.app/';

      const prodCfg = getWebAuthnConfig('https://splitr-gray.vercel.app');
      assert.equal(prodCfg.rpId, 'splitr-gray.vercel.app');
      assert.deepEqual(prodCfg.rpIds, ['localhost', 'splitr-gray.vercel.app']);
      assert.deepEqual(prodCfg.origins, ['http://localhost:5173', 'https://splitr-gray.vercel.app']);

      const unknownOriginCfg = getWebAuthnConfig('https://evil.example');
      assert.equal(unknownOriginCfg.rpId, 'localhost');
    } finally {
      if (prevName === undefined) delete process.env.WEBAUTHN_RP_NAME;
      else process.env.WEBAUTHN_RP_NAME = prevName;
      if (prevRpId === undefined) delete process.env.WEBAUTHN_RP_ID;
      else process.env.WEBAUTHN_RP_ID = prevRpId;
      if (prevOrigins === undefined) delete process.env.WEBAUTHN_ORIGINS;
      else process.env.WEBAUTHN_ORIGINS = prevOrigins;
      if (prevCors === undefined) delete process.env.CORS_ORIGINS;
      else process.env.CORS_ORIGINS = prevCors;
    }
  });

  it('enforces max-10 passkey limit, atomic registration challenge consumption, duplicate rejection, and list/delete', async (t) => {
    const personId = newObjectId();
    const existing10 = Array.from({ length: MAX_PASSKEYS }, (_, i) => ({
      credentialId: `cred-${i}`,
      transports: ['hybrid', 'internal'],
    }));

    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: personId, email: 'alice@example.com', name: 'Alice', passkeys: existing10 })
    );

    await assert.rejects(
      () => createPasskeyRegistrationOptions(personId, 'http://localhost:5173'),
      (err: any) => err instanceof BadRequestError && err.message.includes('10')
    );

    // Fewer than 10 -> creates challenge and excludes existing credentials with transports
    let createdChallenge: any = null;
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: personId,
        email: 'alice@example.com',
        name: 'Alice',
        passkeys: [{ credentialId: 'existing-cred', transports: ['hybrid', 'internal'] }],
      })
    );
    t.mock.method(WebAuthnChallenge, 'create', async (doc: any) => {
      createdChallenge = doc;
      return doc;
    });

    const regOpts = await createPasskeyRegistrationOptions(personId, 'http://localhost:5173');
    assert.ok(regOpts.challengeId);
    assert.equal(regOpts.options.rp.id, 'localhost');
    assert.equal(regOpts.options.user.name, 'alice@example.com');
    assert.equal(regOpts.options.authenticatorSelection?.residentKey, 'required');
    assert.equal(regOpts.options.authenticatorSelection?.userVerification, 'required');
    assert.deepEqual(regOpts.options.excludeCredentials, [
      { id: 'existing-cred', type: 'public-key', transports: ['hybrid', 'internal'] },
    ]);
    assert.equal(createdChallenge.purpose, 'register');
    assert.equal(createdChallenge.person, personId);

    // Verify registration atomically consumes challenge & stores sanitized passkey
    let challengeConsumed = false;
    t.mock.method(WebAuthnChallenge, 'findOneAndDelete', (filter: any) => {
      if (challengeConsumed || filter.challengeId !== regOpts.challengeId) {
        return createQueryMock(null);
      }
      challengeConsumed = true;
      return createQueryMock(createdChallenge);
    });
    t.mock.method(webauthnAdapter, 'verifyRegistrationResponse', async () => ({
      verified: true,
      registrationInfo: {
        fmt: 'none' as const,
        aaguid: '00000000-0000-0000-0000-000000000000',
        credential: {
          id: 'new-cred-id',
          publicKey: new Uint8Array([1, 2, 3, 4]),
          counter: 1,
          transports: ['hybrid', 'internal'],
        },
        credentialType: 'public-key' as const,
        attestationObject: new Uint8Array([1]),
        userVerified: true,
        credentialDeviceType: 'multiDevice' as const,
        credentialBackedUp: true,
        origin: 'http://localhost:5173',
        rpID: 'localhost',
      },
    }));

    let pushedPasskey: any = null;
    t.mock.method(Person, 'findOneAndUpdate', (_filter: any, update: any) => {
      if (update.$push?.passkeys) {
        pushedPasskey = update.$push.passkeys;
        return createQueryMock({ _id: personId });
      }
      if (update.$pull?.passkeys?.credentialId === 'new-cred-id') {
        return createQueryMock({ _id: personId });
      }
      return createQueryMock(null);
    });

    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });

    const regVerifyRes = await verifyPasskeyRegistration(
      personId,
      {
        challengeId: regOpts.challengeId,
        label: 'iPhone Hybrid',
        response: {
          id: 'new-cred-id',
          rawId: 'new-cred-id',
          type: 'public-key',
          clientExtensionResults: {},
          response: {
            clientDataJSON: 'e30',
            attestationObject: 'e30',
            transports: ['hybrid', 'internal'],
          },
        },
      },
      'http://localhost:5173'
    );

    assert.equal(regVerifyRes.verified, true);
    assert.equal(regVerifyRes.passkey.credentialId, 'new-cred-id');
    assert.equal(regVerifyRes.passkey.label, 'iPhone Hybrid');
    assert.equal(regVerifyRes.passkey.backedUp, true);
    assert.equal('publicKey' in (regVerifyRes.passkey as any), false);
    assert.ok(Buffer.isBuffer(pushedPasskey.publicKey));
    assert.deepEqual(pushedPasskey.transports, ['hybrid', 'internal']);
    assert.equal(invEvents.length, 1);

    // Reusing consumed challenge fails
    await assert.rejects(
      () =>
        verifyPasskeyRegistration(personId, {
          challengeId: regOpts.challengeId,
          response: {
            id: 'new-cred-id',
            rawId: 'new-cred-id',
            type: 'public-key',
            clientExtensionResults: {},
            response: { clientDataJSON: 'e30', attestationObject: 'e30' },
          },
        }),
      (err: any) => err instanceof BadRequestError
    );

    // Duplicate credentialId -> 409 ConflictError
    challengeConsumed = false;
    t.mock.method(Person, 'findOneAndUpdate', () => {
      const err: any = new Error('E11000');
      err.code = 11000;
      throw err;
    });
    await assert.rejects(
      () =>
        verifyPasskeyRegistration(personId, {
          challengeId: regOpts.challengeId,
          response: {
            id: 'new-cred-id',
            rawId: 'new-cred-id',
            type: 'public-key',
            clientExtensionResults: {},
            response: { clientDataJSON: 'e30', attestationObject: 'e30' },
          },
        }),
      (err: any) => err instanceof ConflictError && err.statusCode === 409
    );

    // @simplewebauthn internals (origin/RP/challenge details) never reach the client
    challengeConsumed = false;
    t.mock.method(webauthnAdapter, 'verifyRegistrationResponse', async () => {
      throw new Error('Unexpected registration response origin "https://evil.example", expected "http://localhost:5173"');
    });
    await assert.rejects(
      () =>
        verifyPasskeyRegistration(personId, {
          challengeId: regOpts.challengeId,
          response: {
            id: 'new-cred-id',
            rawId: 'new-cred-id',
            type: 'public-key',
            clientExtensionResults: {},
            response: { clientDataJSON: 'e30', attestationObject: 'e30' },
          },
        }),
      (err: any) =>
        err instanceof BadRequestError &&
        err.message === 'Passkey verification failed.' &&
        !err.message.includes('evil')
    );

    // listPasskeys & removePasskey
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: personId,
        passkeys: [
          {
            credentialId: 'new-cred-id',
            label: 'iPhone Hybrid',
            backedUp: true,
            deviceType: 'multiDevice',
            createdAt: new Date(),
            lastUsedAt: new Date(),
          },
        ],
      })
    );
    const listRes = await listPasskeys(personId);
    assert.equal(listRes.count, 1);
    assert.equal(listRes.max, 10);
    assert.equal('publicKey' in (listRes.passkeys[0] as any), false);

    t.mock.method(Person, 'findOneAndUpdate', (filter: any) => {
      if (filter['passkeys.credentialId'] === 'new-cred-id') {
        return createQueryMock({ _id: personId });
      }
      return createQueryMock(null);
    });
    const delOk = await removePasskey(personId, 'new-cred-id');
    assert.deepEqual(delOk, { removed: true, credentialId: 'new-cred-id' });
    await assert.rejects(
      () => removePasskey(personId, 'missing-cred'),
      (err: any) => err instanceof NotFoundError && err.statusCode === 404
    );
  });

  it('performs real @simplewebauthn/server login verification, preserves hybrid transport, and validates JWK before burning challenge', async (t) => {
    const personId = newObjectId();
    const gid = newObjectId();
    const kp = generateTestKeyPair();
    const credentialId = toBase64Url(Buffer.from('real-test-cred-id-12345'));

    // 1. Discoverable login (no email or unknown email) -> empty allowCredentials, person: null
    const savedChallenges: Record<string, any> = {};
    t.mock.method(WebAuthnChallenge, 'create', async (doc: any) => {
      savedChallenges[doc.challengeId] = doc;
      return doc;
    });
    t.mock.method(Person, 'findOne', () => createQueryMock(null));

    const discOpts = await createPasskeyLoginOptions('unknown@example.com', 'http://localhost:5173');
    assert.deepEqual(discOpts.options.allowCredentials, []);
    assert.equal(savedChallenges[discOpts.challengeId].person, null);

    // 2. Email-targeted login -> empty allowCredentials (anti-enumeration) while challenge binds personId
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({
        _id: personId,
        passkeys: [{ credentialId, transports: ['hybrid', 'internal'] }],
      })
    );
    const targetedOpts = await createPasskeyLoginOptions('alice@example.com', 'http://localhost:5173');
    assert.deepEqual(targetedOpts.options.allowCredentials, []);
    assert.equal(savedChallenges[targetedOpts.challengeId].person, personId);

    // 3. Build a REAL WebAuthn assertion signed with an ECDSA P-256 key
    const { cosePublicKey, assertion } = buildRealSignedAssertion({
      credentialId,
      challenge: targetedOpts.options.challenge,
      origin: 'http://localhost:5173',
      rpId: 'localhost',
      counter: 4,
    });

    let deleteCalls = 0;
    t.mock.method(WebAuthnChallenge, 'findOneAndDelete', (filter: any) => {
      deleteCalls += 1;
      const doc = savedChallenges[filter.challengeId];
      if (!doc || doc.purpose !== filter.purpose) return createQueryMock(null);
      delete savedChallenges[filter.challengeId];
      return createQueryMock(doc);
    });

    // Invalid JWK must fail BEFORE consuming the challenge
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          {
            challengeId: targetedOpts.challengeId,
            assertion,
            publicKeyJwk: { kty: 'RSA' },
          },
          'http://localhost:5173'
        ),
      (err: any) => err instanceof BadRequestError && err.statusCode === 400
    );
    assert.equal(deleteCalls, 0, 'Invalid JWK must not consume login challenge');

    // Valid assertion + BSON Binary (.lean() return shape on real MongoDB) + valid JWK
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
    const bsonBinaryPk = new mongoose.mongo.BSON.Binary(cosePublicKey);
    assert.deepEqual(toPublicKeyBytes(bsonBinaryPk), new Uint8Array(cosePublicKey));
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({
        _id: personId,
        email: 'alice@example.com',
        name: 'Alice',
        passkeys: [
          {
            credentialId,
            publicKey: bsonBinaryPk,
            counter: 3,
            transports: ['hybrid', 'internal'],
            backedUp: false,
            deviceType: 'multiDevice',
            label: 'Pixel',
          },
        ],
      })
    );
    let updatedPasskeyFields: any = null;
    t.mock.method(Person, 'updateOne', async (_filter: any, update: any) => {
      if (update.$set?.['passkeys.$.counter'] !== undefined) {
        updatedPasskeyFields = update.$set;
      }
      return { modifiedCount: 1 };
    });
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [], emailVerifiedAt: new Date() }));
    t.mock.method(Group, 'find', () =>
      createQueryMock([{ _id: gid, groupSecret: 'group-sec-passkey', members: [personId] }])
    );
    t.mock.method(Balance, 'find', () => createQueryMock([]));
    t.mock.method(Balance, 'bulkWrite', async () => ({ modifiedCount: 1 }));

    const passkeyPendingReqId = newObjectId();
    const passkeyResolvedEvents: any[] = [];
    const passkeyInvEvents: any[] = [];
    t.mock.method(DeviceAuthRequest, 'find', () => createQueryMock([{ _id: passkeyPendingReqId }]));
    t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', () =>
      createQueryMock({ _id: passkeyPendingReqId })
    );
    t.mock.method(wsMod, 'notifyApprovalResolved', (requestId: string, payload: any) => {
      passkeyResolvedEvents.push({ requestId, payload });
      return true;
    });
    t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', (ids: string[], keys: string[][]) => {
      passkeyInvEvents.push({ ids, keys });
      return true;
    });

    const loginRes = await verifyPasskeyLogin(
      {
        challengeId: targetedOpts.challengeId,
        assertion,
        publicKeyJwk: kp.publicKeyJwk,
        deviceLabel: 'New Laptop',
      },
      'http://localhost:5173'
    );

    assert.equal(loginRes.personId, personId);
    assert.equal(loginRes.name, 'Alice');
    assert.equal(loginRes.email, 'alice@example.com');
    assert.deepEqual(loginRes.groups, [{ groupId: gid, groupSecret: 'group-sec-passkey' }]);
    assert.equal(updatedPasskeyFields['passkeys.$.counter'], 4);
    assert.ok(updatedPasskeyFields['passkeys.$.lastUsedAt'] instanceof Date);
    assert.equal(passkeyResolvedEvents.length, 1);
    assert.equal(passkeyResolvedEvents[0].requestId, passkeyPendingReqId);
    assert.ok(
      passkeyInvEvents.some(
        (e) => e.ids[0] === personId && JSON.stringify(e.keys) === JSON.stringify([['account', 'approvals']])
      )
    );

    // Replaying the same challenge fails because it was atomically deleted
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          {
            challengeId: targetedOpts.challengeId,
            assertion,
            publicKeyJwk: kp.publicKeyJwk,
          },
          'http://localhost:5173'
        ),
      (err: any) => err instanceof BadRequestError
    );

    // 4. Presence-only (uv: false) assertion is rejected when requireUserVerification is true
    const uvOpts = await createPasskeyLoginOptions('alice@example.com', 'http://localhost:5173');
    assert.equal(uvOpts.options.userVerification, 'required');
    const { cosePublicKey: uvPk, assertion: uvFalseAssertion } = buildRealSignedAssertion({
      credentialId,
      challenge: uvOpts.options.challenge,
      origin: 'http://localhost:5173',
      rpId: 'localhost',
      counter: 5,
      userVerified: false,
    });
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({
        _id: personId,
        email: 'alice@example.com',
        name: 'Alice',
        passkeys: [{ credentialId, publicKey: uvPk, counter: 1, transports: ['internal'] }],
      })
    );
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          {
            challengeId: uvOpts.challengeId,
            assertion: uvFalseAssertion,
            publicKeyJwk: kp.publicKeyJwk,
          },
          'http://localhost:5173'
        ),
      (err: any) =>
        err instanceof UnauthorizedError &&
        err.message === 'Passkey verification failed.' &&
        !/user could not be verified/i.test(err.message)
    );

    // 5. If completeTrustedDeviceRecovery throws unexpectedly, verifyPasskeyLogin restores challenge & recoverWithCode refunds code
    const refundOpts = await createPasskeyLoginOptions('alice@example.com', 'http://localhost:5173');
    const { cosePublicKey: refPk, assertion: refAssertion } = buildRealSignedAssertion({
      credentialId,
      challenge: refundOpts.options.challenge,
      origin: 'http://localhost:5173',
      rpId: 'localhost',
      counter: 6,
      userVerified: true,
    });
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({
        _id: personId,
        email: 'alice@example.com',
        name: 'Alice',
        passkeys: [{ credentialId, publicKey: refPk, counter: 1, transports: ['internal'] }],
      })
    );
    t.mock.method(Balance, 'bulkWrite', async () => {
      throw new Error('DB outage during recovery');
    });
    await assert.rejects(
      () =>
        verifyPasskeyLogin(
          {
            challengeId: refundOpts.challengeId,
            assertion: refAssertion,
            publicKeyJwk: kp.publicKeyJwk,
          },
          'http://localhost:5173'
        ),
      /DB outage/
    );
    assert.ok(savedChallenges[refundOpts.challengeId], 'Challenge must be restored on recovery failure');

    const refCode = 'WXYZ-2345-6789';
    const refHash = sha256Hex(normalizeRecoveryCode(refCode));
    const refCodes = [{ codeHash: refHash, usedAt: null as Date | null }];
    t.mock.method(Person, 'findOneAndUpdate', (_filter: any, update: any) => {
      refCodes[0].usedAt = update.$set['recoveryCodes.$.usedAt'];
      return createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com', recoveryCodes: refCodes });
    });
    t.mock.method(Person, 'updateOne', async (filter: any, update: any) => {
      if (hashMatcher(filter.recoveryCodes?.$elemMatch?.codeHash).includes(refHash) && update.$set?.['recoveryCodes.$.usedAt'] === null) {
        refCodes[0].usedAt = null;
      }
      return { modifiedCount: 1 };
    });
    await assert.rejects(
      () =>
        recoverWithCode({
          email: 'alice@example.com',
          code: refCode,
          publicKeyJwk: kp.publicKeyJwk,
        }),
      /DB outage/
    );
    assert.equal(refCodes[0].usedAt, null, 'Recovery code must be refunded on recovery failure');
  });
});

describe('HTTP Express wiring for /users/passkeys and /users/recovery-codes', () => {
  it('enforces auth/trust/idempotency, executes passkey & recovery flows, and enforces 10/15min recovery rate limit', async (t) => {
    const prevPort = process.env.PORT;
    const prevOrigins = process.env.WEBAUTHN_ORIGINS;
    process.env.PORT = '0';
    process.env.WEBAUTHN_ORIGINS = 'http://localhost:5173';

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
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);

    const indexPath = require.resolve('@/index');
    delete require.cache[indexPath];
    require('@/index');

    try {
      for (let i = 0; i < 30 && (!capturedServer || !capturedServer.listening); i++) {
        await waitFor(15);
      }
      assert.ok(capturedServer?.listening);
      const { port } = capturedServer!.address() as { port: number };
      const baseUrl = `http://127.0.0.1:${port}`;

      const personId = newObjectId();
      const gid = newObjectId();
      const trustedKp = generateTestKeyPair();
      const untrustedKp = generateTestKeyPair();
      const newDeviceKp = generateTestKeyPair();

      // Untrusted group-only key (not on Person.publicKeys[], trustedForAccount: false on Balance)
      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: personId,
          email: 'alice@example.com',
          name: 'Alice',
          publicKeys: [{ kid: trustedKp.kid, jwk: trustedKp.publicKeyJwk, label: 'Primary' }],
          emailVerifiedAt: new Date(),
          passkeys: [],
          recoveryCodes: [],
          recoveryCodesGeneratedAt: null,
        })
      );
      t.mock.method(Group, 'find', () => createQueryMock([]));
      t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock(null));
      t.mock.method(IdempotencyRecord, 'create', async (doc: any) => doc);
      t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));
      t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

      // 1. Unauthenticated protected route -> 401
      const unauthPasskeys = await fetch(`${baseUrl}/users/passkeys`);
      assert.equal(unauthPasskeys.status, 401);

      // 2. Authenticated trusted device -> GET /users/passkeys (200) and GET /users/recovery-codes/status (200)
      const n1 = `n1-${newObjectId()}`;
      const ts1 = String(Date.now());
      const sig1 = trustedKp.signHttp('GET', '/users/passkeys', n1, '', ts1);
      const passkeysRes = await fetch(`${baseUrl}/users/passkeys`, {
        headers: { 'x-person-id': personId, 'x-nonce': n1, 'x-timestamp': ts1, 'x-signature': sig1 },
      });
      assert.equal(passkeysRes.status, 200);
      assert.deepEqual(await passkeysRes.json(), { count: 0, max: 10, passkeys: [] });

      const n2 = `n2-${newObjectId()}`;
      const ts2 = String(Date.now());
      const sig2 = trustedKp.signHttp('GET', '/users/recovery-codes/status', n2, '', ts2);
      const statusRes = await fetch(`${baseUrl}/users/recovery-codes/status`, {
        headers: { 'x-person-id': personId, 'x-nonce': n2, 'x-timestamp': ts2, 'x-signature': sig2 },
      });
      assert.equal(statusRes.status, 200);
      assert.deepEqual(await statusRes.json(), {
        hasCodes: false,
        remainingCount: 0,
        totalCount: 8,
        generatedAt: null,
      });

      // 3. Untrusted key rejected with 403 by authenticateAccountDevice
      const n3 = `n3-${newObjectId()}`;
      const ts3 = String(Date.now());
      const sig3 = untrustedKp.signHttp('POST', '/users/recovery-codes/generate', n3, '', ts3);
      const untrustedRes = await fetch(`${baseUrl}/users/recovery-codes/generate`, {
        method: 'POST',
        headers: { 'x-person-id': personId, 'x-nonce': n3, 'x-timestamp': ts3, 'x-signature': sig3 },
      });
      assert.equal(untrustedRes.status, 403);

      // 4. Trusted key generates 8 recovery codes via POST /users/recovery-codes/generate
      let storedCodes: { codeHash: string; usedAt: Date | null }[] = [];
      t.mock.method(Person, 'findByIdAndUpdate', (_id: string, update: any) => {
        storedCodes = update.$set.recoveryCodes;
        return createQueryMock({ _id: personId });
      });

      const n4 = `n4-${newObjectId()}`;
      const ts4 = String(Date.now());
      const sig4 = trustedKp.signHttp('POST', '/users/recovery-codes/generate', n4, '', ts4);
      const genRes = await fetch(`${baseUrl}/users/recovery-codes/generate`, {
        method: 'POST',
        headers: { 'x-person-id': personId, 'x-nonce': n4, 'x-timestamp': ts4, 'x-signature': sig4 },
      });
      assert.equal(genRes.status, 200);
      const genBody: any = await genRes.json();
      assert.equal(genBody.codes.length, 8);
      assert.equal(genBody.totalCount, 8);

      // 5. Recovery flow over HTTP: invalid JWK -> 400 (does not burn), valid code -> 200, reuse -> 401, >10 attempts -> 429
      t.mock.method(Person, 'findOneAndUpdate', (filter: any, update: any) => {
        if (filter.email !== 'alice@example.com') return createQueryMock(null);
        const targetHashes = hashMatcher(filter.recoveryCodes?.$elemMatch?.codeHash);
        const entry = storedCodes.find((c) => targetHashes.includes(c.codeHash) && c.usedAt === null);
        if (!entry) return createQueryMock(null);
        entry.usedAt = update.$set['recoveryCodes.$.usedAt'];
        return createQueryMock({
          _id: personId,
          name: 'Alice',
          email: 'alice@example.com',
          recoveryCodes: storedCodes.map((c) => ({ usedAt: c.usedAt })),
        });
      });
      t.mock.method(Person, 'updateOne', async () => ({ modifiedCount: 1 }));
      t.mock.method(Group, 'find', () =>
        createQueryMock([{ _id: gid, groupSecret: 'http-sec', members: [personId] }])
      );
      t.mock.method(Balance, 'find', () => createQueryMock([]));
      t.mock.method(Balance, 'bulkWrite', async () => ({ modifiedCount: 1 }));

      const badJwkRes = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice@example.com',
          code: genBody.codes[0],
          publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'bad', y: 'bad' },
        }),
      });
      assert.equal(badJwkRes.status, 400);
      const badJwkBody: any = await badJwkRes.json();
      assert.ok(typeof badJwkBody.message === 'string');

      const okRecoverRes = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice@example.com',
          code: genBody.codes[0],
          publicKeyJwk: newDeviceKp.publicKeyJwk,
          deviceLabel: 'Recovered Browser',
        }),
      });
      assert.equal(okRecoverRes.status, 200);
      const okRecoverBody: any = await okRecoverRes.json();
      assert.equal(okRecoverBody.personId, personId);
      assert.equal(okRecoverBody.remainingRecoveryCodes, 7);
      assert.deepEqual(okRecoverBody.groups, [{ groupId: gid, groupSecret: 'http-sec' }]);

      const reuseRecoverRes = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice@example.com',
          code: genBody.codes[0],
          publicKeyJwk: newDeviceKp.publicKeyJwk,
        }),
      });
      assert.equal(reuseRecoverRes.status, 401);

      // 5 more attempts for alice@example.com reach 8 total for this email (3 prior + 5 = 8 -> 401),
      // 9th attempt for alice@example.com hits per-email 8/15m limit (429),
      // 10th IP attempt for bob@example.com succeeds (401), 11th IP attempt hits 10/15m IP limit (429).
      for (let i = 0; i < 5; i++) {
        const r = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: 'alice@example.com',
            code: 'WRONG-CODE-1234',
            publicKeyJwk: newDeviceKp.publicKeyJwk,
          }),
        });
        assert.equal(r.status, 401);
      }
      const emailRateLimitedRes = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice@example.com',
          code: 'WRONG-CODE-1234',
          publicKeyJwk: newDeviceKp.publicKeyJwk,
        }),
      });
      assert.equal(emailRateLimitedRes.status, 429);

      const otherEmailRes = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'bob-ip-check@example.com',
          code: 'WRONG-CODE-1234',
          publicKeyJwk: newDeviceKp.publicKeyJwk,
        }),
      });
      assert.equal(otherEmailRes.status, 401);

      const rateLimitedRes = await fetch(`${baseUrl}/users/recovery-codes/recover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'carol-ip-check@example.com',
          code: 'WRONG-CODE-1234',
          publicKeyJwk: newDeviceKp.publicKeyJwk,
        }),
      });
      assert.equal(rateLimitedRes.status, 429);

      // 6. Passkey login options & verify over HTTP
      const credId = toBase64Url(Buffer.from('http-passkey-cred-1'));
      const savedChallengeMap: Record<string, any> = {};
      t.mock.method(Person, 'findOne', (filter: any) => {
        if (filter.email === 'alice@example.com') {
          return createQueryMock({
            _id: personId,
            passkeys: [{ credentialId: credId, transports: ['hybrid'] }],
          });
        }
        return createQueryMock(null);
      });
      t.mock.method(WebAuthnChallenge, 'create', async (doc: any) => {
        savedChallengeMap[doc.challengeId] = doc;
        return doc;
      });

      const loginOptsRes = await fetch(`${baseUrl}/users/passkeys/login/options`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:5173' },
        body: JSON.stringify({ email: 'alice@example.com' }),
      });
      assert.equal(loginOptsRes.status, 200);
      const loginOptsBody: any = await loginOptsRes.json();
      assert.deepEqual(loginOptsBody.options.allowCredentials, []);

      const { cosePublicKey, assertion } = buildRealSignedAssertion({
        credentialId: credId,
        challenge: loginOptsBody.options.challenge,
        origin: 'http://localhost:5173',
        rpId: 'localhost',
        counter: 2,
        backedUp: true,
      });

      t.mock.method(WebAuthnChallenge, 'findOneAndDelete', (filter: any) => {
        const doc = savedChallengeMap[filter.challengeId];
        if (!doc) return createQueryMock(null);
        delete savedChallengeMap[filter.challengeId];
        return createQueryMock(doc);
      });
      t.mock.method(Person, 'findOne', (filter: any) => {
        if (filter['passkeys.credentialId'] === credId) {
          return createQueryMock({
            _id: personId,
            email: 'alice@example.com',
            name: 'Alice',
            passkeys: [
              {
                credentialId: credId,
                publicKey: cosePublicKey,
                counter: 1,
                transports: ['hybrid'],
                backedUp: true,
              },
            ],
          });
        }
        return createQueryMock(null);
      });

      const loginVerifyRes = await fetch(`${baseUrl}/users/passkeys/login/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:5173' },
        body: JSON.stringify({
          challengeId: loginOptsBody.challengeId,
          assertion,
          publicKeyJwk: newDeviceKp.publicKeyJwk,
          deviceLabel: 'Passkey Phone',
        }),
      });
      assert.equal(loginVerifyRes.status, 200);
      const loginVerifyBody: any = await loginVerifyRes.json();
      assert.equal(loginVerifyBody.personId, personId);
      assert.equal(loginVerifyBody.passkeyBackedUp, true);
      assert.deepEqual(loginVerifyBody.groups, [{ groupId: gid, groupSecret: 'http-sec' }]);

      // 7. Replay of signed POST /users/passkeys/register/options & POST /users/recovery-codes/generate via enforceIdempotency
      const idempStore = new Map<string, any>();
      const keyOf = (f: any) => `${f.key}:${f.group ?? 'null'}:${f.person}`;
      t.mock.method(IdempotencyRecord, 'findOne', (filter: any) =>
        createQueryMock(idempStore.get(keyOf(filter)) ?? null)
      );
      t.mock.method(IdempotencyRecord, 'create', async (doc: any) => {
        const k = keyOf(doc);
        if (idempStore.has(k)) {
          const err: any = new Error('E11000');
          err.code = 11000;
          throw err;
        }
        const stored = { ...doc, createdAt: new Date() };
        idempStore.set(k, stored);
        return stored;
      });
      t.mock.method(IdempotencyRecord, 'deleteOne', async (filter: any) => {
        idempStore.delete(keyOf(filter));
        return { deletedCount: 1 };
      });
      t.mock.method(IdempotencyRecord, 'updateOne', async (filter: any, update: any) => {
        const k = keyOf(filter);
        const existing = idempStore.get(k) || { ...filter };
        idempStore.set(k, { ...existing, ...(update.$set || {}) });
        return idempStore.get(k);
      });

      let regOptCreates = 0;
      t.mock.method(WebAuthnChallenge, 'create', async (doc: any) => {
        regOptCreates += 1;
        return doc;
      });
      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: personId,
          email: 'alice@example.com',
          name: 'Alice',
          publicKeys: [{ kid: trustedKp.kid, jwk: trustedKp.publicKeyJwk, label: 'Primary' }],
          emailVerifiedAt: new Date(),
          passkeys: [],
        })
      );

      const repNonce1 = `rep-reg-${newObjectId()}`;
      const rTs1 = String(Date.now());
      const rSig1 = trustedKp.signHttp('POST', '/users/passkeys/register/options', repNonce1, '', rTs1);
      const repReg1 = await fetch(`${baseUrl}/users/passkeys/register/options`, {
        method: 'POST',
        headers: {
          Origin: 'http://localhost:5173',
          'x-person-id': personId,
          'x-nonce': repNonce1,
          'x-timestamp': rTs1,
          'x-signature': rSig1,
        },
      });
      assert.equal(repReg1.status, 200);
      const repRegBody1: any = await repReg1.json();
      await waitFor(25);

      const rTs2 = String(Date.now());
      const rSig2 = trustedKp.signHttp('POST', '/users/passkeys/register/options', repNonce1, '', rTs2);
      const repReg2 = await fetch(`${baseUrl}/users/passkeys/register/options`, {
        method: 'POST',
        headers: {
          Origin: 'http://localhost:5173',
          'x-person-id': personId,
          'x-nonce': repNonce1,
          'x-timestamp': rTs2,
          'x-signature': rSig2,
        },
      });
      assert.equal(repReg2.status, 200);
      assert.equal(((await repReg2.json()) as any).challengeId, repRegBody1.challengeId);
      assert.equal(regOptCreates, 1);

      let genUpdates = 0;
      t.mock.method(Person, 'findByIdAndUpdate', () => {
        genUpdates += 1;
        return createQueryMock({ _id: personId });
      });
      const repNonce2 = `rep-gen-${newObjectId()}`;
      const gTs1 = String(Date.now());
      const gSig1 = trustedKp.signHttp('POST', '/users/recovery-codes/generate', repNonce2, '', gTs1);
      const repGen1 = await fetch(`${baseUrl}/users/recovery-codes/generate`, {
        method: 'POST',
        headers: { 'x-person-id': personId, 'x-nonce': repNonce2, 'x-timestamp': gTs1, 'x-signature': gSig1 },
      });
      assert.equal(repGen1.status, 200);
      const repGenBody1: any = await repGen1.json();
      await waitFor(25);

      const gTs2 = String(Date.now());
      const gSig2 = trustedKp.signHttp('POST', '/users/recovery-codes/generate', repNonce2, '', gTs2);
      const repGen2 = await fetch(`${baseUrl}/users/recovery-codes/generate`, {
        method: 'POST',
        headers: { 'x-person-id': personId, 'x-nonce': repNonce2, 'x-timestamp': gTs2, 'x-signature': gSig2 },
      });
      // Plaintext recovery codes are never cached for replay: same-nonce reuse → 409, no regeneration.
      assert.ok(Array.isArray(repGenBody1.codes) && repGenBody1.codes.length > 0);
      assert.equal(repGen2.status, 409);
      assert.equal(((await repGen2.json()) as any).reason, 'replay_unavailable');
      assert.equal(genUpdates, 1);
      for (const rec of idempStore.values()) {
        for (const code of repGenBody1.codes) {
          assert.equal(JSON.stringify(rec.responseBody ?? null).includes(code), false);
        }
      }
    } finally {
      if (prevPort === undefined) delete process.env.PORT;
      else process.env.PORT = prevPort;
      if (prevOrigins === undefined) delete process.env.WEBAUTHN_ORIGINS;
      else process.env.WEBAUTHN_ORIGINS = prevOrigins;

      if (capturedWss) {
        for (const c of capturedWss.clients) c.terminate();
        await new Promise<void>((resolve) => capturedWss.close(() => resolve()));
      }
      if (capturedServer) {
        await new Promise<void>((resolve) => capturedServer!.close(() => resolve()));
      }
    }
  });

  it('recovery codes: new hashes are peppered HMAC (h2:), legacy SHA-256 hashes still verify', async (t) => {
    const prevPepper = process.env.RECOVERY_CODE_PEPPER;
    try {
      process.env.RECOVERY_CODE_PEPPER = 'pepper-A-0123456789-abcdefghijklmnopqrstuv';
      const normalized = normalizeRecoveryCode('ABCD-EF23-GH45');
      const h2 = hashRecoveryCode(normalized);
      assert.match(h2, /^h2:[a-f0-9]{64}$/);
      assert.notEqual(h2.slice(3), sha256Hex(normalized), 'must not be plain SHA-256');
      process.env.RECOVERY_CODE_PEPPER = 'pepper-B-0123456789-abcdefghijklmnopqrstuv';
      assert.notEqual(hashRecoveryCode(normalized), h2, 'hash depends on the server pepper');
      process.env.RECOVERY_CODE_PEPPER = 'pepper-A-0123456789-abcdefghijklmnopqrstuv';

      const personId = newObjectId();
      const kp = generateTestKeyPair();
      t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
      t.mock.method(wsMod, 'notifyApprovalResolved', () => true);
      t.mock.method(Group, 'find', () => createQueryMock([]));
      t.mock.method(Balance, 'find', () => createQueryMock([]));
      t.mock.method(DeviceAuthRequest, 'find', () => createQueryMock([]));
      t.mock.method(Person, 'updateOne', async () => ({ modifiedCount: 1 }));

      const stored = [
        { codeHash: h2, usedAt: null as Date | null }, // new-format code
        { codeHash: sha256Hex(normalizeRecoveryCode('WXYZ-2345-6789')), usedAt: null as Date | null }, // legacy
      ];
      const seenFilters: any[] = [];
      t.mock.method(Person, 'findOneAndUpdate', (filter: any, update: any) => {
        if (filter.recoveryCodes) seenFilters.push(filter.recoveryCodes.$elemMatch.codeHash);
        if (!filter.recoveryCodes) {
          return createQueryMock({ _id: personId, publicKeys: [] });
        }
        const hashes = hashMatcher(filter.recoveryCodes.$elemMatch.codeHash);
        const entry = stored.find((c) => hashes.includes(c.codeHash) && c.usedAt === null);
        if (!entry) return createQueryMock(null);
        entry.usedAt = update.$set['recoveryCodes.$.usedAt'];
        return createQueryMock({
          _id: personId,
          name: 'Alice',
          email: 'alice@example.com',
          recoveryCodes: stored.map((c) => ({ usedAt: c.usedAt })),
        });
      });

      const newRes: any = await recoverWithCode({
        email: 'alice@example.com',
        code: 'abcd ef23 gh45',
        publicKeyJwk: kp.publicKeyJwk,
      }).catch((e) => e);
      assert.ok(stored[0].usedAt instanceof Date, `h2 code must burn: ${newRes?.message ?? ''}`);
      assert.ok(Array.isArray(seenFilters[0]?.$in) && seenFilters[0].$in.length === 2);

      await recoverWithCode({
        email: 'alice@example.com',
        code: 'WXYZ-2345-6789',
        publicKeyJwk: kp.publicKeyJwk,
      }).catch(() => undefined);
      assert.ok(stored[1].usedAt instanceof Date, 'legacy unprefixed SHA-256 code must still verify');

      // Burned codes cannot be reused
      await assert.rejects(
        () =>
          recoverWithCode({
            email: 'alice@example.com',
            code: 'WXYZ-2345-6789',
            publicKeyJwk: kp.publicKeyJwk,
          }),
        (err: any) => err instanceof UnauthorizedError
      );
    } finally {
      if (prevPepper === undefined) delete process.env.RECOVERY_CODE_PEPPER;
      else process.env.RECOVERY_CODE_PEPPER = prevPepper;
    }
  });
});
