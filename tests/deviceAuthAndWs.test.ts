import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import WebSocket from 'ws';
import {
  completeAccountLink,
  createAccountLink,
  getDeviceApprovalStatus,
  listAccountDevices,
  requestDeviceApproval,
  respondToDeviceApproval,
  revokeAccountDevice,
} from '@/services/deviceAuth';
import {
  getDeviceApprovalStatusHandler,
  respondToDeviceApprovalHandler,
  revokeAccountDeviceHandler,
} from '@/controllers/deviceAuth';
import { requireTrustedDevice } from '@/middleware/auth';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { Person } from '@/models/user';
import { IdempotencyRecord } from '@/models/idempotency';
import { sha256Hex } from '@/utils/crypto';
import {
  initDeviceAuthWs,
  type InitDeviceAuthWsOptions,
  notifyApprovalResolved,
  notifyNewApprovalRequest,
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
} from '@/ws/deviceAuthWs';
import {
  createMockReq,
  createMockRes,
  createQueryMock,
  generateTestKeyPair,
  newObjectId,
  waitFor,
} from './helpers/testUtils';

async function startWsServer(options?: InitDeviceAuthWsOptions) {
  const server = http.createServer();
  const wss = initDeviceAuthWs(server, options);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  const close = async () => {
    for (const client of wss.clients) {
      client.terminate();
    }
    await new Promise<void>((resolve) => wss.close(() => resolve()));
    await new Promise<void>((resolve) => server.close(() => resolve()));
  };
  return { port, wss, close };
}

function connectWsClient(url: string, options?: WebSocket.ClientOptions) {
  const ws = new WebSocket(url, options);
  const messages: any[] = [];
  ws.on('message', (raw) => messages.push(JSON.parse(raw.toString())));
  return { ws, messages };
}

describe('services/deviceAuth & controllers/deviceAuth', () => {
  it('requestDeviceApproval checks Person.publicKeys and Balance.publicKeys, preserves previousPollTokenHash on retry, and enforces MAX_PENDING_APPROVALS', async (t) => {
    const personId = newObjectId();
    const kp = generateTestKeyPair();

    // Unknown user -> no approval needed
    t.mock.method(Person, 'findOne', () => createQueryMock(null));
    const unknownRes = await requestDeviceApproval('nobody@example.com', kp.publicKeyJwk);
    assert.deepEqual(unknownRes, { requiresApproval: false, hasRegisteredDevices: false });

    // Existing user without any registered device in Person or Balance -> no approval needed
    t.mock.method(Person, 'findOne', () => createQueryMock({ _id: personId, publicKeys: [] }));
    t.mock.method(Balance, 'exists', async () => null);
    const noDevRes = await requestDeviceApproval('a@example.com', kp.publicKeyJwk);
    assert.deepEqual(noDevRes, { requiresApproval: false, hasRegisteredDevices: false });

    // Already registered key in Person.publicKeys -> no self-approval needed
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({ _id: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );
    const alreadyRegRes = await requestDeviceApproval('a@example.com', kp.publicKeyJwk, 'Chrome');
    assert.equal(alreadyRegRes.requiresApproval, false);
    assert.equal(alreadyRegRes.hasRegisteredDevices, true);

    // User with Balance.publicKeys -> Balance.exists query checks publicKeys.0
    t.mock.method(Person, 'findOne', () => createQueryMock({ _id: personId, publicKeys: [] }));
    let capturedExistsQuery: any;
    t.mock.method(Balance, 'exists', async (query: any) => {
      capturedExistsQuery = query;
      return { _id: newObjectId() };
    });

    // Existing pending request for same kid -> preserves previousPollTokenHash
    const reqId = newObjectId();
    const initialPollHash = sha256Hex('old-poll-token');
    const existingDoc: any = {
      _id: reqId,
      code: '654321',
      deviceLabel: 'Chrome',
      pollTokenHash: initialPollHash,
      previousPollTokenHash: undefined as string | undefined,
      // Reuse of existing pending request works inside 30s cooldown without spamming
      expiresAt: new Date(Date.now() + 2 * 60_000),
      createdAt: new Date(Date.now() - 10_000),
      async save() {},
    };
    t.mock.method(DeviceAuthRequest, 'findOne', async () => existingDoc);

    const retryRes = await requestDeviceApproval('a@example.com', kp.publicKeyJwk, 'Chrome');
    assert.deepEqual(capturedExistsQuery, {
      person: personId,
      'publicKeys.0': { $exists: true },
    });
    assert.equal(retryRes.requiresApproval, true);
    assert.equal(retryRes.requestId, reqId);
    assert.equal(existingDoc.previousPollTokenHash, initialPollHash);
    assert.equal(existingDoc.pollTokenHash, sha256Hex(retryRes.pollToken!));
    assert.notEqual(existingDoc.pollTokenHash, existingDoc.previousPollTokenHash);

    // User with Person.publicKeys directly (0 groups) triggers approval without querying Balance.exists
    let balanceExistsCalled = false;
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({ _id: personId, publicKeys: [{ kid: 'existing', jwk: kp.publicKeyJwk }] })
    );
    t.mock.method(Balance, 'exists', async () => {
      balanceExistsCalled = true;
      return null;
    });

    // New request blocked when pendingCount >= MAX_PENDING_APPROVALS (5)
    t.mock.method(DeviceAuthRequest, 'findOne', async () => null);
    t.mock.method(DeviceAuthRequest, 'countDocuments', async () => 5);
    await assert.rejects(
      () => requestDeviceApproval('a@example.com', kp.publicKeyJwk, 'Another'),
      /Too many pending sign-in requests/
    );
    assert.equal(balanceExistsCalled, false);

    // New request succeeds when pendingCount < 5
    t.mock.method(DeviceAuthRequest, 'countDocuments', async () => 2);
    t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => ({
      _id: newObjectId(),
      createdAt: new Date(),
      ...doc,
    }));
    const freshRes = await requestDeviceApproval('a@example.com', kp.publicKeyJwk, 'Edge');
    assert.equal(freshRes.requiresApproval, true);
    assert.match(freshRes.code!, /^\d{6}$/);
    assert.ok(freshRes.pollToken);
  });

  it('getDeviceApprovalStatus accepts previousPollTokenHash, applies 60s retry grace window, and handles 403/expired', async (t) => {
    const reqId = newObjectId();
    const curToken = 'current-token-abc';
    const prevToken = 'previous-token-xyz';

    // Unauthorized poll token -> 403 in handler
    t.mock.method(DeviceAuthRequest, 'findById', () =>
      createQueryMock({
        _id: reqId,
        kind: 'approval',
        status: 'pending',
        pollTokenHash: sha256Hex(curToken),
        previousPollTokenHash: sha256Hex(prevToken),
        expiresAt: new Date(Date.now() + 200_000),
      })
    );
    const reqUnauth = createMockReq({
      params: { requestId: reqId },
      headers: { 'x-poll-token': 'wrong-token' },
    });
    const resUnauth = createMockRes();
    await getDeviceApprovalStatusHandler(reqUnauth, resUnauth as any);
    assert.equal(resUnauth.statusCode, 403);

    // Previous poll token still works
    const prevStatus = await getDeviceApprovalStatus(reqId, prevToken);
    assert.equal(prevStatus.status, 'pending');

    // Approved status triggers 60s grace expiry update when expiresAt > now + 60s
    const farExpiry = new Date(Date.now() + 4 * 60_000);
    t.mock.method(DeviceAuthRequest, 'findById', () =>
      createQueryMock({
        _id: reqId,
        kind: 'approval',
        status: 'approved',
        pollTokenHash: sha256Hex(curToken),
        expiresAt: farExpiry,
        approvedGroupSecrets: [{ groupId: newObjectId(), groupSecret: 'sec-1' }],
      })
    );
    let updatedGrace: any = null;
    t.mock.method(DeviceAuthRequest, 'updateOne', async (_filter: any, update: any) => {
      updatedGrace = update.$set.expiresAt;
      return {};
    });

    const approved = await getDeviceApprovalStatus(reqId, curToken);
    assert.equal(approved.status, 'approved');
    assert.equal(approved.groups!.length, 1);
    assert.ok(updatedGrace instanceof Date);
    assert.ok(updatedGrace.getTime() <= Date.now() + 61_000);

    // Processing status maps to 'pending' so polling waits while authorizeKeyAcrossAllGroups runs
    t.mock.method(DeviceAuthRequest, 'findById', () =>
      createQueryMock({
        _id: reqId,
        kind: 'approval',
        status: 'processing',
        pollTokenHash: sha256Hex(curToken),
        expiresAt: new Date(Date.now() + 200_000),
      })
    );
    assert.deepEqual(await getDeviceApprovalStatus(reqId, curToken), { status: 'pending' });

    // Expired request returns status: 'expired'
    t.mock.method(DeviceAuthRequest, 'findById', () =>
      createQueryMock({
        _id: reqId,
        kind: 'approval',
        status: 'pending',
        expiresAt: new Date(Date.now() - 1000),
      })
    );
    assert.deepEqual(await getDeviceApprovalStatus(reqId, curToken), { status: 'expired' });
  });

  it('respondToDeviceApproval claims atomically to prevent approve/deny race and reverts if key auth fails', async (t) => {
    const reqId = newObjectId();
    const personId = newObjectId();
    const groupId = newObjectId();
    const kp = generateTestKeyPair();

    // Simulate atomic claim: first caller wins, second gets null -> 404
    let claimCount = 0;
    const pendingDoc: any = {
      _id: reqId,
      person: personId,
      kind: 'approval',
      publicKeyJwk: kp.publicKeyJwk,
      deviceLabel: 'New Phone',
      status: 'completed',
      approvedGroupSecrets: [] as any[],
      async save() {},
    };
    t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async () => {
      claimCount += 1;
      return claimCount === 1 ? pendingDoc : null;
    });
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [] }));
    t.mock.method(Person, 'updateOne', async () => ({}));
    t.mock.method(Group, 'find', () =>
      createQueryMock([{ _id: groupId, groupSecret: 'g-sec-1' }])
    );
    t.mock.method(Balance, 'find', () =>
      createQueryMock([{ _id: newObjectId(), group: groupId, publicKeys: [] }])
    );
    t.mock.method(Balance, 'bulkWrite', async () => ({}));
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const req1 = createMockReq({ params: { requestId: reqId, groupId }, body: { action: 'approve' } });
    const res1 = createMockRes();
    res1.locals.verifiedPersonId = personId;
    const req2 = createMockReq({ params: { requestId: reqId, groupId }, body: { action: 'deny' } });
    const res2 = createMockRes();
    res2.locals.verifiedPersonId = personId;

    await Promise.all([
      respondToDeviceApprovalHandler(req1, res1 as any),
      respondToDeviceApprovalHandler(req2, res2 as any),
    ]);

    assert.equal(res1.statusCode, 200);
    assert.equal(res1.body.status, 'approved');
    assert.equal(res1.body.groupCount, 1);
    assert.equal(res2.statusCode, 404);
    assert.match(res2.body.message, /not found or expired/);

    // If authorizeKeyAcrossAllGroups throws, status reverts to pending
    t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async () => ({
      _id: reqId,
      publicKeyJwk: { kty: 'RSA' }, // invalid JWK causes authorizeKeyAcrossAllGroups to throw
      deviceLabel: 'Bad',
    }));
    let revertedStatus: string | undefined;
    t.mock.method(DeviceAuthRequest, 'updateOne', async (_filter: any, update: any) => {
      revertedStatus = update.$set.status;
      return {};
    });
    await assert.rejects(() => respondToDeviceApproval(reqId, personId, 'approve'));
    assert.equal(revertedStatus, 'pending');
  });

  it('authorizeKeyAcrossAllGroups uses bulkWrite and emits eviction revocation when MAX_DEVICES (5) exceeded', async (t) => {
    const personId = newObjectId();
    const g1 = newObjectId();
    const g2 = newObjectId();
    const kpNew = generateTestKeyPair();
    const existing5 = Array.from({ length: 5 }, (_, i) => {
      const k = generateTestKeyPair();
      return { kid: k.kid, jwk: k.publicKeyJwk, label: `Old-${i}`, trustedForAccount: true };
    });

    const { port, close } = await startWsServer();
    const { ws, messages } = connectWsClient(`ws://127.0.0.1:${port}/ws`);

    try {
      await new Promise<void>((r) => ws.once('open', () => r()));
      t.mock.method(Group, 'findById', () => createQueryMock({ _id: g1, groupSecret: 'sec-1', members: [personId] }));
      t.mock.method(Balance, 'findOne', () =>
        createQueryMock({ group: g1, person: personId, publicKeys: [existing5[0]] })
      );
      const nonce = `ws-evict-${newObjectId()}`;
      // Connect WS as the device that is about to be evicted (existing5[0])
      const kpEvicted = generateTestKeyPair();
      // Actually use existing5[0]'s keypair! Let's re-create existing5[0] with known keypair:
      const kp0 = kpEvicted;
      existing5[0] = { kid: kp0.kid, jwk: kp0.publicKeyJwk, label: 'Old-0', trustedForAccount: true };
      const tsEvict = String(Date.now());
      ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          groupId: g1,
          groupSecret: 'sec-1',
          nonce,
          timestamp: tsEvict,
          signature: kp0.signWs(nonce, tsEvict),
        })
      );
      for (let i = 0; i < 20 && !messages.some((m) => m.type === 'auth_ok'); i++) {
        await waitFor(15);
      }

      // Complete account link (calls authorizeKeyAcrossAllGroups)
      const token = 'acc-link-token-123456';
      t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async () => ({
        _id: newObjectId(),
        person: personId,
      }));
      t.mock.method(Person, 'findById', () =>
        createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com', publicKeys: [...existing5] })
      );
      let personPublicKeysUpdated: any[] = [];
      let personUpdateCalled = false;
      t.mock.method(Person, 'updateOne', async (_filter: any, update: any) => {
        personUpdateCalled = true;
        personPublicKeysUpdated = update.$set.publicKeys;
        return {};
      });
      t.mock.method(Group, 'find', () =>
        createQueryMock([
          { _id: g1, groupSecret: 'sec-1' },
          { _id: g2, groupSecret: 'sec-2' },
        ])
      );
      // g1 has 5 devices (will evict existing5[0]), g2 has no balance doc yet (will upsert)
      t.mock.method(Balance, 'find', () =>
        createQueryMock([{ _id: newObjectId(), group: g1, publicKeys: [...existing5] }])
      );

      let bulkOps: any[] = [];
      t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
        bulkOps = ops;
        return {};
      });
      const revDocsCreated: any[] = [];
      t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
        const created = { _id: newObjectId(), ...doc };
        revDocsCreated.push(created);
        return created;
      });

      const linkRes = await completeAccountLink(token, kpNew.publicKeyJwk, '6th Browser');
      assert.equal(linkRes.groups.length, 2);
      assert.equal(bulkOps.length, 2);
      assert.equal(bulkOps[0].updateOne.update.$set.publicKeys.length, 5);
      assert.equal(bulkOps[1].updateOne.upsert, true);
      assert.equal(revDocsCreated.length, 1);
      assert.equal(revDocsCreated[0].kind, 'revocation');
      assert.equal(revDocsCreated[0].kid, kp0.kid);
      assert.equal(personUpdateCalled, true);
      assert.equal(personPublicKeysUpdated.some((k: any) => k.kid === kp0.kid), false);

      await waitFor(40);
      assert.equal(
        messages.some(
          (m) => m.type === 'device:revoked' && m.kid === kp0.kid && m.requestId === revDocsCreated[0]._id
        ),
        true
      );
    } finally {
      ws.terminate();
      await close();
    }
  });

  it('revokeAccountDevice removes key across all groups, creates revocation doc, and unlockInvitedGroupsHandler enforces trusted key', async (t) => {
    const personId = newObjectId();
    const g1 = newObjectId();
    const g2 = newObjectId();
    const kp = generateTestKeyPair();

    // Untrusted key blocked by requireTrustedDevice middleware
    const reqUntrusted = createMockReq({ body: { publicKeyJwk: kp.publicKeyJwk } });
    const resUntrusted = createMockRes();
    resUntrusted.locals.verifiedKeyTrusted = false;
    let nextCalled = false;
    requireTrustedDevice(reqUntrusted, resUntrusted as any, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(resUntrusted.statusCode, 403);

    // Revoke across Person.publicKeys and all groups
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: personId,
        publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Mac' }],
      })
    );
    let personKeysAfterRevoke: any[] | null = null;
    t.mock.method(Person, 'updateOne', async (_f: any, u: any) => {
      personKeysAfterRevoke = u.$set.publicKeys;
      return {};
    });
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { _id: newObjectId(), group: g1, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] },
        { _id: newObjectId(), group: g2, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] },
      ])
    );
    let bulkOps: any[] = [];
    t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
      bulkOps = ops;
      return {};
    });
    let createdRev: any;
    t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
      createdRev = { _id: newObjectId(), ...doc };
      return createdRev;
    });
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const reqRev = createMockReq({ params: { kid: kp.kid } });
    const resRev = createMockRes();
    resRev.locals.verifiedPersonId = personId;
    await revokeAccountDeviceHandler(reqRev, resRev as any);

    assert.equal(resRev.statusCode, 204);
    assert.deepEqual(personKeysAfterRevoke, []);
    assert.equal(bulkOps.length, 2);
    assert.deepEqual(bulkOps[1].updateOne.update.$set.publicKeys, []);
    assert.equal(createdRev.kind, 'revocation');

    // Revoking device that only exists in Person.publicKeys (0 groups) succeeds
    t.mock.method(Balance, 'find', () => createQueryMock([]));
    const resPersonOnly = createMockRes();
    resPersonOnly.locals.verifiedPersonId = personId;
    await revokeAccountDeviceHandler(reqRev, resPersonOnly as any);
    assert.equal(resPersonOnly.statusCode, 204);

    // Missing device in both Person and Balance -> 404
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [] }));
    t.mock.method(Balance, 'find', () => createQueryMock([]));
    const res404 = createMockRes();
    res404.locals.verifiedPersonId = personId;
    await revokeAccountDeviceHandler(reqRev, res404 as any);
    assert.equal(res404.statusCode, 404);

    // listAccountDevices merges Person.publicKeys (groupCount 0) and Balance.publicKeys (groupCount)
    const kpZeroGroup = generateTestKeyPair();
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: personId,
        publicKeys: [
          { kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Mac' },
          { kid: kpZeroGroup.kid, jwk: kpZeroGroup.publicKeyJwk, label: 'New Laptop' },
        ],
      })
    );
    t.mock.method(Balance, 'find', () =>
      createQueryMock([
        { publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Mac' }] },
        { publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Mac' }] },
      ])
    );
    const listed = await listAccountDevices(personId);
    assert.equal(listed.length, 2);
    assert.equal(listed.find((d) => d.kid === kp.kid)?.groupCount, 2);
    assert.equal(listed.find((d) => d.kid === kpZeroGroup.kid)?.groupCount, 0);
  });

  it('completeAccountLink validates curve before consuming token, and createAccountLink creates hashed token', async (t) => {
    // completeAccountLink rejects invalid curve point BEFORE consuming accountLinkToken
    let tokenConsumed = false;
    t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async () => {
      tokenConsumed = true;
      return null;
    });
    await assert.rejects(
      () => completeAccountLink('acc-link-token-123456', { kty: 'EC', crv: 'P-256', x: 'bad', y: 'bad' }),
      /Invalid ECDSA P-256 curve point/
    );
    assert.equal(tokenConsumed, false);
    const personId = newObjectId();
    let stored: any;
    t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
      stored = doc;
      return { _id: newObjectId(), ...doc };
    });
    const { accountLinkToken } = await createAccountLink(personId);
    assert.equal(stored.kind, 'account_link');
    assert.equal(stored.tokenHash, sha256Hex(accountLinkToken));
  });
});

describe('ws/deviceAuthWs', () => {
  it('enforces origin check, trusted-only approval replay/broadcast, nonce replay guard, and device:revoked_ack', async (t) => {
    const prevCors = process.env.CORS_ORIGINS;
    process.env.CORS_ORIGINS = 'https://ws-allowed.example';
    const { port, close } = await startWsServer();
    const personId = newObjectId();
    const groupId = newObjectId();
    const groupSecret = 'ws-secret';
    const kpTrusted = generateTestKeyPair();
    const kpUntrusted = generateTestKeyPair();
    const kpRevoked = generateTestKeyPair();

    try {
      // 1. Dynamic env-based origin check rejects unlisted origins (403) and allows CORS_ORIGINS entries
      const badOriginWs = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        origin: 'https://evil.example.com',
      });
      const errCode = await new Promise<string>((resolve) => {
        badOriginWs.once('unexpected-response', (_req, res) => resolve(String(res.statusCode)));
        badOriginWs.once('error', () => resolve('error'));
      });
      assert.equal(errCode, '403');

      const goodOriginWs = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
        origin: 'https://ws-allowed.example',
      });
      await new Promise<void>((r) => goodOriginWs.once('open', () => r()));
      assert.equal(goodOriginWs.readyState, WebSocket.OPEN);
      goodOriginWs.terminate();

      // 2. Trusted vs Untrusted auth_device & approval replay/broadcast
      t.mock.method(Group, 'findById', () =>
        createQueryMock({ _id: groupId, groupSecret, members: [personId] })
      );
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
      const pendingApproval = {
        _id: newObjectId(),
        code: '112233',
        deviceLabel: 'Pending Phone',
        createdAt: new Date(),
      };
      t.mock.method(DeviceAuthRequest, 'find', () => createQueryMock([pendingApproval]));

      const trustedClient = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      const untrustedClient = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await Promise.all([
        new Promise<void>((r) => trustedClient.ws.once('open', () => r())),
        new Promise<void>((r) => untrustedClient.ws.once('open', () => r())),
      ]);

      const n1 = `n1-${newObjectId()}`;
      const n2 = `n2-${newObjectId()}`;
      const ts1 = String(Date.now());
      const ts2 = String(Date.now());
      trustedClient.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          groupId,
          groupSecret,
          nonce: n1,
          timestamp: ts1,
          signature: kpTrusted.signWs(n1, ts1),
        })
      );
      untrustedClient.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          groupId,
          groupSecret,
          nonce: n2,
          timestamp: ts2,
          signature: kpUntrusted.signWs(n2, ts2),
        })
      );

      await waitFor(50);
      assert.equal(trustedClient.messages.some((m) => m.type === 'auth_ok'), true);
      assert.equal(
        trustedClient.messages.some((m) => m.type === 'device_auth:pending' && m.replay === true),
        true
      );
      assert.equal(untrustedClient.messages.some((m) => m.type === 'auth_ok'), true);
      assert.equal(
        untrustedClient.messages.some((m) => m.type === 'device_auth:pending'),
        false
      );

      // Broadcast new approval request -> ONLY trusted socket receives it
      notifyNewApprovalRequest(personId, {
        _id: newObjectId(),
        code: '998877',
        deviceLabel: 'Tablet',
        createdAt: new Date().toISOString(),
      });
      await waitFor(30);
      assert.equal(
        trustedClient.messages.some((m) => m.type === 'device_auth:pending' && m.replay === false),
        true
      );
      assert.equal(
        untrustedClient.messages.some((m) => m.type === 'device_auth:pending'),
        false
      );

      // Reusing same WS nonce n1 fails with auth_error
      trustedClient.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          groupId,
          groupSecret,
          nonce: n1,
          timestamp: ts1,
          signature: kpTrusted.signWs(n1, ts1),
        })
      );

      // Group-scoped WS auth STILL succeeds even when client's groupSecret is stale after rotation
      const staleWs = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => staleWs.ws.once('open', () => r()));
      const nStale = `nstale-${newObjectId()}`;
      const tsStale = String(Date.now());
      staleWs.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          groupId,
          groupSecret: 'stale-old-secret',
          nonce: nStale,
          timestamp: tsStale,
          signature: kpTrusted.signWs(nStale, tsStale),
        })
      );
      await waitFor(30);
      assert.equal(staleWs.messages.some((m) => m.type === 'auth_ok'), true);
      staleWs.ws.terminate();
      await waitFor(30);
      assert.equal(trustedClient.messages.some((m) => m.type === 'auth_error'), true);

      // 3. Previously revoked device receives device:revoked and device:revoked_ack completes & closes with 4001
      const revReqId = newObjectId();
      t.mock.method(DeviceAuthRequest, 'find', () =>
        createQueryMock([
          { _id: revReqId, kid: kpRevoked.kid, publicKeyJwk: kpRevoked.publicKeyJwk },
        ])
      );
      let ackUpdate: any = null;
      t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async (filter: any, update: any) => {
        ackUpdate = { filter, update };
        return {};
      });

      const revokedClient = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => revokedClient.ws.once('open', () => r()));
      const nRev = `nrev-${newObjectId()}`;
      const tsRev = String(Date.now());
      revokedClient.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          groupId,
          groupSecret,
          nonce: nRev,
          timestamp: tsRev,
          signature: kpRevoked.signWs(nRev, tsRev),
        })
      );
      await waitFor(40);
      assert.equal(
        revokedClient.messages.some((m) => m.type === 'device:revoked' && m.requestId === revReqId),
        true
      );

      const closePromise = new Promise<number>((resolve) =>
        revokedClient.ws.once('close', (code) => resolve(code))
      );
      revokedClient.ws.send(JSON.stringify({ type: 'device:revoked_ack', requestId: revReqId }));
      const closeCode = await closePromise;
      assert.equal(closeCode, 4001);
      assert.equal(ackUpdate.update.$set.status, 'completed');

      // 4. Account-level WS auth_device WITHOUT groupId/groupSecret works against Person.publicKeys[] (even with 0 groups)
      //    and also falls back to active Balance.publicKeys[] memberships
      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: personId,
          publicKeys: [{ kid: kpTrusted.kid, jwk: kpTrusted.publicKeyJwk, label: 'Mac' }],
        })
      );
      t.mock.method(DeviceAuthRequest, 'find', () => createQueryMock([]));
      const accountWsClient = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => accountWsClient.ws.once('open', () => r()));
      const nAcc = `nacc-${newObjectId()}`;
      const tsAcc = String(Date.now());
      accountWsClient.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          nonce: nAcc,
          timestamp: tsAcc,
          signature: kpTrusted.signWs(nAcc, tsAcc),
        })
      );
      await waitFor(40);
      assert.equal(accountWsClient.messages.some((m) => m.type === 'auth_ok'), true);

      // 5. notifyQueryInvalidation & notifyTrustedQueryInvalidation broadcast query:invalidate with optional actor fields
      notifyQueryInvalidation(
        [personId, personId],
        [['group', groupId, 'expenses']],
        { personId, kid: kpTrusted.kid }
      );
      notifyTrustedQueryInvalidation(
        [personId],
        [['account', 'approvals']],
        { personId, kid: kpTrusted.kid }
      );
      await waitFor(40);

      const trustedInv = trustedClient.messages.filter((m) => m.type === 'query:invalidate');
      const untrustedInv = untrustedClient.messages.filter((m) => m.type === 'query:invalidate');
      const accInv = accountWsClient.messages.filter((m) => m.type === 'query:invalidate');

      assert.equal(trustedInv.length, 2);
      assert.equal(accInv.length, 2);
      assert.equal(untrustedInv.length, 1); // untrusted socket skips notifyTrustedQueryInvalidation
      assert.deepEqual(trustedInv[0].keys, [['group', groupId, 'expenses']]);
      assert.equal(trustedInv[0].actorPersonId, personId);
      assert.equal(trustedInv[0].actorKid, kpTrusted.kid);
      assert.deepEqual(trustedInv[1].keys, [['account', 'approvals']]);

      accountWsClient.ws.terminate();

      trustedClient.ws.terminate();
      untrustedClient.ws.terminate();
    } finally {
      if (prevCors === undefined) delete process.env.CORS_ORIGINS;
      else process.env.CORS_ORIGINS = prevCors;
      await close();
    }
  });

  it('watch_request validates pollToken, handles pending/approved/denied/completed/expired states, and device_auth:resolved_ack', async (t) => {
    const { port, close } = await startWsServer();
    const pollToken = 'poll-secret-123';
    const pollHash = sha256Hex(pollToken);

    try {
      const client = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => client.ws.once('open', () => r()));

      // 1. Invalid pollToken -> auth_error
      const reqPending = newObjectId();
      t.mock.method(DeviceAuthRequest, 'findById', async () => ({
        _id: reqPending,
        kind: 'approval',
        status: 'pending',
        pollTokenHash: pollHash,
        expiresAt: new Date(Date.now() + 60_000),
      }));
      client.ws.send(
        JSON.stringify({ type: 'watch_request', requestId: reqPending, pollToken: 'wrong' })
      );
      await waitFor(30);
      assert.equal(client.messages.some((m) => m.type === 'auth_error'), true);

      // 2. Valid pollToken on pending request subscribes and receives notifyApprovalResolved
      client.ws.send(
        JSON.stringify({ type: 'watch_request', requestId: reqPending, pollToken })
      );
      await waitFor(30);
      notifyApprovalResolved(reqPending, {
        status: 'approved',
        groups: [{ groupId: newObjectId(), groupSecret: 'g-sec' }],
      });
      await waitFor(30);
      assert.equal(
        client.messages.some(
          (m) =>
            m.type === 'device_auth:resolved' &&
            m.requestId === reqPending &&
            m.status === 'approved' &&
            m.groups.length === 1
        ),
        true
      );

      // 3. watch_request on already 'completed' request returns status: 'completed'
      const reqCompleted = newObjectId();
      t.mock.method(DeviceAuthRequest, 'findById', async () => ({
        _id: reqCompleted,
        kind: 'approval',
        status: 'completed',
        pollTokenHash: pollHash,
        expiresAt: new Date(Date.now() + 60_000),
      }));
      client.ws.send(
        JSON.stringify({ type: 'watch_request', requestId: reqCompleted, pollToken })
      );
      await waitFor(30);
      assert.equal(
        client.messages.some(
          (m) =>
            m.type === 'device_auth:resolved' &&
            m.requestId === reqCompleted &&
            m.status === 'completed'
        ),
        true
      );

      // 4. watch_request on 'denied' and 'expired' requests
      const reqDenied = newObjectId();
      t.mock.method(DeviceAuthRequest, 'findById', async () => ({
        _id: reqDenied,
        kind: 'approval',
        status: 'denied',
        pollTokenHash: pollHash,
        expiresAt: new Date(Date.now() + 60_000),
      }));
      client.ws.send(JSON.stringify({ type: 'watch_request', requestId: reqDenied, pollToken }));
      await waitFor(30);
      assert.equal(
        client.messages.some(
          (m) => m.type === 'device_auth:resolved' && m.requestId === reqDenied && m.status === 'denied'
        ),
        true
      );

      const reqExpired = newObjectId();
      t.mock.method(DeviceAuthRequest, 'findById', async () => ({
        _id: reqExpired,
        kind: 'approval',
        status: 'pending',
        pollTokenHash: pollHash,
        expiresAt: new Date(Date.now() - 1000),
      }));
      client.ws.send(JSON.stringify({ type: 'watch_request', requestId: reqExpired, pollToken }));
      await waitFor(30);
      assert.equal(
        client.messages.some(
          (m) => m.type === 'device_auth:resolved' && m.requestId === reqExpired && m.status === 'expired'
        ),
        true
      );

      // 5. device_auth:resolved_ack clears approvedGroupSecrets and sets status: 'completed'
      const reqAck = newObjectId();
      t.mock.method(DeviceAuthRequest, 'findById', () =>
        createQueryMock({ _id: reqAck, pollTokenHash: pollHash })
      );
      let resolvedAckUpdate: any = null;
      t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async (filter: any, update: any) => {
        resolvedAckUpdate = { filter, update };
        return {};
      });
      client.ws.send(
        JSON.stringify({ type: 'device_auth:resolved_ack', requestId: reqAck, pollToken })
      );
      await waitFor(30);
      assert.deepEqual(resolvedAckUpdate.update.$set, {
        status: 'completed',
        approvedGroupSecrets: [],
      });

      client.ws.terminate();
    } finally {
      await close();
    }
  });

  it('terminates idle unauthenticated WS connections after authTimeoutMs, enforces per-IP concurrent cap, and does not consume nonces on invalid auth', async (t) => {
    const { port, close } = await startWsServer({
      authTimeoutMs: 180,
      maxConnectionsPerIp: 2,
    });
    const personId = newObjectId();
    const kp = generateTestKeyPair();

    try {
      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: personId,
          publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Mac' }],
        })
      );
      t.mock.method(Group, 'find', () => createQueryMock([]));
      t.mock.method(DeviceAuthRequest, 'find', () => createQueryMock([]));

      // 1. Socket 1 stays idle -> terminated automatically after ~180ms
      const idleWs = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => idleWs.ws.once('open', () => r()));
      const idleClosed = new Promise<void>((resolve) => idleWs.ws.once('close', () => resolve()));

      // 2. Socket 2 authenticates AND reuses a nonce that failed with bogus signature
      const authedWs = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => authedWs.ws.once('open', () => r()));
      const reusedAfterFailNonce = `nonce-safe-${newObjectId()}`;
      const ts = String(Date.now());
      // Bogus signature must NOT burn the nonce
      authedWs.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          nonce: reusedAfterFailNonce,
          timestamp: ts,
          signature: Buffer.alloc(64, 1).toString('base64'),
        })
      );
      await waitFor(40);
      assert.equal(authedWs.messages.some((m) => m.type === 'auth_error'), true);

      // Valid signature using the SAME nonce still succeeds (nonce was not pre-consumed)
      authedWs.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          nonce: reusedAfterFailNonce,
          timestamp: ts,
          signature: kp.signWs(reusedAfterFailNonce, ts),
        })
      );
      await waitFor(40);
      assert.equal(authedWs.messages.some((m) => m.type === 'auth_ok'), true);

      // Wait for idle socket termination while authed socket survives well past authTimeoutMs
      await idleClosed;
      await waitFor(100);
      assert.equal(authedWs.ws.readyState, WebSocket.OPEN);

      // 3. Open a second concurrent connection from same IP (reaches cap = 2) -> 3rd concurrent fails with 429
      const secondWs = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => secondWs.ws.once('open', () => r()));
      const thirdWs = new WebSocket(`ws://127.0.0.1:${port}/ws`);
      const thirdStatus = await new Promise<string>((resolve) => {
        thirdWs.once('unexpected-response', (_req, res) => resolve(String(res.statusCode)));
        thirdWs.once('error', () => resolve('error'));
      });
      assert.equal(thirdStatus, '429');

      // Closing one active socket frees the per-IP slot so a new connection succeeds
      const secondClosed = new Promise<void>((resolve) => secondWs.ws.once('close', () => resolve()));
      secondWs.ws.close();
      await secondClosed;
      const fourthWs = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => fourthWs.ws.once('open', () => r()));
      assert.equal(fourthWs.ws.readyState, WebSocket.OPEN);

      fourthWs.ws.terminate();
      authedWs.ws.terminate();
    } finally {
      await close();
    }
  });
});
