import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import WebSocket from 'ws';
import {
  authorizeKeyAcrossAllGroups,
  cancelAccountLinks,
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
import { ForbiddenError } from '@/utils/errors';
import * as wsMod from '@/ws/deviceAuthWs';
import {
  initDeviceAuthWs,
  type InitDeviceAuthWsOptions,
  notifyApprovalResolved,
  notifyNewApprovalRequest,
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
} from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import {
  createMockReq,
  createMockRes,
  createMockSession,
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

    // Unknown user -> indistinguishable synthetic approval response (no DB record, poll returns pending)
    let dbApprovalCreates = 0;
    t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
      dbApprovalCreates += 1;
      return { _id: newObjectId(), createdAt: new Date(), ...doc };
    });
    t.mock.method(Person, 'findOne', () => createQueryMock(null));
    const unknownRes: any = await requestDeviceApproval('nobody@example.com', kp.publicKeyJwk);
    assert.equal(unknownRes.requiresApproval, true);
    assert.equal(unknownRes.hasRegisteredDevices, true);
    assert.match(unknownRes.requestId, /^[a-f0-9]{24}$/);
    assert.match(unknownRes.code, /^\d{6}$/);
    assert.ok(unknownRes.pollToken);
    assert.equal('synthetic' in unknownRes, false);
    assert.equal(dbApprovalCreates, 0);

    // Polling synthetic requestId works identically to pending DB requests
    t.mock.method(DeviceAuthRequest, 'findById', () => createQueryMock(null));
    assert.deepEqual(
      await getDeviceApprovalStatus(unknownRes.requestId, unknownRes.pollToken),
      { status: 'pending' }
    );
    await assert.rejects(
      () => getDeviceApprovalStatus(unknownRes.requestId, 'wrong-poll-token'),
      (err: any) => err instanceof ForbiddenError
    );

    // Existing user without any registered device in Person or Balance -> synthetic approval response
    t.mock.method(Person, 'findOne', () => createQueryMock({ _id: personId, publicKeys: [] }));
    t.mock.method(Balance, 'exists', async () => null);
    const noDevRes: any = await requestDeviceApproval('a@example.com', kp.publicKeyJwk);
    assert.equal(noDevRes.requiresApproval, true);
    assert.equal(noDevRes.hasRegisteredDevices, true);
    assert.match(noDevRes.code, /^\d{6}$/);
    assert.ok(noDevRes.pollToken);
    assert.equal('synthetic' in noDevRes, false);
    assert.equal(dbApprovalCreates, 0);

    // Already registered key in Person.publicKeys -> no self-approval needed
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({ _id: personId, publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );
    const alreadyRegRes = await requestDeviceApproval('a@example.com', kp.publicKeyJwk, 'Chrome');
    assert.equal(alreadyRegRes.requiresApproval, false);
    assert.equal(alreadyRegRes.hasRegisteredDevices, true);
    assert.equal((alreadyRegRes as any).personId, personId);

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

    // pendingCount >= MAX_PENDING_APPROVALS -> synthetic-looking response (no DB record, no
    // distinguishable 400) so the cap cannot be used to confirm that the account exists
    t.mock.method(DeviceAuthRequest, 'findOne', async () => null);
    t.mock.method(DeviceAuthRequest, 'countDocuments', async () => 30);
    const createsBeforeCap = dbApprovalCreates;
    const capRes: any = await requestDeviceApproval('a@example.com', kp.publicKeyJwk, 'Another');
    assert.equal(capRes.requiresApproval, true);
    assert.equal(capRes.hasRegisteredDevices, true);
    assert.match(capRes.requestId, /^[a-f0-9]{24}$/);
    assert.match(capRes.code, /^\d{6}$/);
    assert.ok(capRes.pollToken);
    assert.deepEqual(Object.keys(capRes).sort(), Object.keys(unknownRes).sort());
    assert.equal(dbApprovalCreates, createsBeforeCap);
    t.mock.method(DeviceAuthRequest, 'findById', () => createQueryMock(null));
    assert.deepEqual(await getDeviceApprovalStatus(capRes.requestId, capRes.pollToken), {
      status: 'pending',
    });
    assert.equal(balanceExistsCalled, false);

    // New request succeeds below the cap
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

  it('requestDeviceApproval applies the same per-email 429 to unknown and real accounts (keyed on the email hash)', async (t) => {
    const kp = generateTestKeyPair();
    const personId = newObjectId();
    const { getCoordinationAdapter } = await import('@/utils/coordination');
    const windowKeys: string[] = [];
    let count = 0;
    t.mock.method(getCoordinationAdapter(), 'incrementWindow', async (key: string) => {
      windowKeys.push(key);
      // Two counters per request: the email from one network, then the email in all.
      if (key.split(':').length > 2) count += 1;
      return count;
    });

    // Unknown email: 10 synthetic responses, then 429 — before any account lookup
    let lookups = 0;
    t.mock.method(Person, 'findOne', () => {
      lookups += 1;
      return createQueryMock(null);
    });
    for (let i = 0; i < 10; i++) {
      const res: any = await requestDeviceApproval(' Ghost@Example.com ', kp.publicKeyJwk);
      assert.equal(res.requiresApproval, true);
    }
    let unknownErr: any;
    await requestDeviceApproval('ghost@example.com', kp.publicKeyJwk).catch((e) => (unknownErr = e));
    assert.equal(unknownErr?.statusCode, 429);
    assert.equal(lookups, 10, 'rate limit must short-circuit before the account lookup');
    assert.ok(windowKeys.every((k) => k.startsWith(`otp-req:${sha256Hex('ghost@example.com')}`)));
    assert.ok(windowKeys.every((k) => !k.includes('ghost@')));

    // Real account with a registered device: identical 429 status + message
    count = 10;
    t.mock.method(Person, 'findOne', () =>
      createQueryMock({ _id: personId, publicKeys: [{ kid: 'other', jwk: kp.publicKeyJwk }] })
    );
    let realErr: any;
    await requestDeviceApproval('real@example.com', kp.publicKeyJwk).catch((e) => (realErr = e));
    assert.equal(realErr?.statusCode, 429);
    assert.equal(realErr?.message, unknownErr?.message);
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
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
    t.mock.method(DeviceAuthRequest, 'findOne', () => createQueryMock({ ...pendingDoc, code: '123456' }));
    t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async () => {
      claimCount += 1;
      return claimCount === 1 ? pendingDoc : null;
    });
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [], emailVerifiedAt: new Date() }));
    t.mock.method(Person, 'updateOne', async () => ({}));
    t.mock.method(Group, 'find', () =>
      createQueryMock([{ _id: groupId, groupSecret: 'g-sec-1' }])
    );
    t.mock.method(Balance, 'find', () =>
      createQueryMock([{ _id: newObjectId(), group: groupId, publicKeys: [] }])
    );
    t.mock.method(Balance, 'bulkWrite', async () => ({}));
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

    const req1 = createMockReq({ params: { requestId: reqId, groupId }, body: { action: 'approve', code: '123456' } });
    const res1 = createMockRes();
    res1.locals.verifiedPersonId = personId;
    const req2 = createMockReq({ params: { requestId: reqId, groupId }, body: { action: 'deny' } });
    const res2 = createMockRes();
    res2.locals.verifiedPersonId = personId;

    // Approve verifies the code (one extra async read) before claiming, so start it first
    const approving = respondToDeviceApprovalHandler(req1, res1 as any);
    await new Promise((r) => setImmediate(r));
    await Promise.all([approving, respondToDeviceApprovalHandler(req2, res2 as any)]);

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
    await assert.rejects(() => respondToDeviceApproval(reqId, personId, 'approve', undefined, '123456'));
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
      const session = createMockSession();
      t.mock.method(mongoose, 'startSession', async () => session as any);
      const token = 'acc-link-token-123456';
      t.mock.method(DeviceAuthRequest, 'findOne', () => createQueryMock({ _id: newObjectId(), person: personId, kid: existing5[4].kid }));
      t.mock.method(DeviceAuthRequest, 'findOneAndUpdate', async () => ({
        _id: newObjectId(),
        person: personId,
      }));
      t.mock.method(Person, 'findById', () =>
        createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com', publicKeys: [...existing5], emailVerifiedAt: new Date() })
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
      const g1Balance = { _id: newObjectId(), group: g1, publicKeys: [...existing5] };
      t.mock.method(Balance, 'find', () => createQueryMock([{ ...g1Balance }]));

      // First write removes the device everywhere, the second adds the new key to every group.
      let bulkOps: any[] = [];
      t.mock.method(Balance, 'bulkWrite', async (ops: any[]) => {
        bulkOps = ops;
        g1Balance.publicKeys = ops[0].updateOne.update.$set.publicKeys;
        return {};
      });
      const revDocsCreated: any[] = [];
      t.mock.method(DeviceAuthRequest, 'create', async (docOrDocs: any) => {
        const items = Array.isArray(docOrDocs) ? docOrDocs : [docOrDocs];
        const created = items.map((d) => ({ _id: newObjectId(), ...d }));
        revDocsCreated.push(...created);
        return Array.isArray(docOrDocs) ? created : created[0];
      });

      const linkRes = await completeAccountLink(token, kpNew.publicKeyJwk, '6th Browser');
      assert.equal(session.committed, 1);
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
          (m) =>
            m.type === 'device:revoked' &&
            m.kid === kp0.kid &&
            m.requestId === revDocsCreated[0]._id &&
            m.reason === 'max_devices_evicted'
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
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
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
    t.mock.method(DeviceAuthRequest, 'create', async (docOrDocs: any) => {
      const items = Array.isArray(docOrDocs) ? docOrDocs : [docOrDocs];
      const created = items.map((d) => ({ _id: newObjectId(), ...d }));
      createdRev = created[0];
      return Array.isArray(docOrDocs) ? created : created[0];
    });
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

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
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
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
    const calls: string[] = [];
    let cancelFilter: any;
    let cancelUpdate: any;
    t.mock.method(DeviceAuthRequest, 'updateMany', async (filter: any, update: any) => {
      calls.push('cancel');
      cancelFilter = filter;
      cancelUpdate = update;
      return { modifiedCount: 1 } as any;
    });
    t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
      calls.push('create');
      stored = doc;
      return { _id: newObjectId(), ...doc };
    });
    const { accountLinkToken } = await createAccountLink(personId);
    assert.equal(stored.kind, 'account_link');
    assert.equal(stored.tokenHash, sha256Hex(accountLinkToken));
    // Older still-usable links are cancelled BEFORE the new one is issued
    assert.deepEqual(calls, ['cancel', 'create']);
    assert.deepEqual(cancelFilter, { person: personId, kind: 'account_link', status: 'pending' });
    assert.deepEqual(cancelUpdate, { $set: { status: 'cancelled' } });

    // Explicit cancel (pairing screen closed) reports how many were killed
    const res = await cancelAccountLinks(personId);
    assert.deepEqual(res, { cancelled: 1 });
  });

  it('authorizeKeyAcrossAllGroups and revokeAccountDevice roll back all writes and suppress WS events on tx abort', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);

    const personId = newObjectId();
    const g1 = newObjectId();
    const existing5 = Array.from({ length: 5 }, (_, i) => {
      const k = generateTestKeyPair();
      return { kid: k.kid, jwk: k.publicKeyJwk, label: `Old-${i}`, trustedForAccount: true };
    });
    const kpNew = generateTestKeyPair();

    db.collections.persons.push({
      _id: personId,
      name: 'Alice',
      email: 'alice@tx.test',
      publicKeys: [...existing5],
    });
    db.collections.groups.push({
      _id: g1,
      name: 'Tx Group',
      owner: personId,
      members: [personId],
      groupSecret: 'sec-tx',
    });
    db.collections.balances.push({
      _id: newObjectId(),
      person: personId,
      group: g1,
      amount: 0,
      amountPaise: 0,
      publicKeys: [...existing5],
    });

    const revokedEvents: any[] = [];
    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyDeviceRevoked', (pid: string, kid: string, reqId?: string) => {
      revokedEvents.push({ pid, kid, reqId });
      return true;
    });
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });
    t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });

    // Abort authorizeKeyAcrossAllGroups at Balance.bulkWrite -> Person.publicKeys must roll back
    t.mock.method(Balance, 'bulkWrite', async () => {
      throw new Error('Simulated bulkWrite failure');
    });
    await assert.rejects(
      () => authorizeKeyAcrossAllGroups(personId, kpNew.publicKeyJwk, '6th'),
      /Simulated bulkWrite failure/
    );
    assert.equal(db.collections.persons[0].publicKeys.length, 5);
    assert.equal(
      db.collections.persons[0].publicKeys.some((k: any) => k.kid === existing5[0].kid),
      true
    );
    assert.equal(db.collections.deviceAuthRequests.length, 0);
    assert.equal(revokedEvents.length, 0);
    assert.equal(invEvents.length, 0);

    // Abort revokeAccountDevice at Balance.bulkWrite -> Person.publicKeys must roll back & zero WS events
    await assert.rejects(
      () => revokeAccountDevice(personId, existing5[0].kid),
      /Simulated bulkWrite failure/
    );
    assert.equal(db.collections.persons[0].publicKeys.length, 5);
    assert.equal(
      db.collections.persons[0].publicKeys.some((k: any) => k.kid === existing5[0].kid),
      true
    );
    assert.equal(db.collections.deviceAuthRequests.length, 0);
    assert.equal(revokedEvents.length, 0);
    assert.equal(invEvents.length, 0);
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

      // 2. Trusted (account-scoped) vs Untrusted (groupUserSockets) auth_device & isolation
      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: personId,
          publicKeys: [{ kid: kpTrusted.kid, jwk: kpTrusted.publicKeyJwk, label: 'Trusted' }],
        })
      );
      t.mock.method(Group, 'findById', () =>
        createQueryMock({ _id: groupId, groupSecret, members: [personId] })
      );
      t.mock.method(Group, 'find', () => createQueryMock([{ _id: groupId }]));
      t.mock.method(Balance, 'find', () =>
        createQueryMock([
          {
            group: groupId,
            person: personId,
            publicKeys: [
              { kid: kpTrusted.kid, jwk: kpTrusted.publicKeyJwk, trustedForAccount: true },
              { kid: kpUntrusted.kid, jwk: kpUntrusted.publicKeyJwk, trustedForAccount: false },
            ],
          },
        ])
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
      const rejectedAccountUntrusted = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await Promise.all([
        new Promise<void>((r) => trustedClient.ws.once('open', () => r())),
        new Promise<void>((r) => untrustedClient.ws.once('open', () => r())),
        new Promise<void>((r) => rejectedAccountUntrusted.ws.once('open', () => r())),
      ]);

      const n1 = `n1-${newObjectId()}`;
      const n2 = `n2-${newObjectId()}`;
      const n3 = `n3-${newObjectId()}`;
      const ts1 = String(Date.now());
      const ts2 = String(Date.now());
      // Account-scoped WS for trusted device (no groupId) -> joins userSockets
      trustedClient.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          nonce: n1,
          timestamp: ts1,
          signature: kpTrusted.signWs(n1, ts1),
        })
      );
      // Group-scoped WS for untrusted device (with groupId) -> joins groupUserSockets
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
      // Untrusted key trying to connect account-wide (no groupId) is rejected
      rejectedAccountUntrusted.ws.send(
        JSON.stringify({
          type: 'auth_device',
          personId,
          nonce: n3,
          timestamp: ts2,
          signature: kpUntrusted.signWs(n3, ts2),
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
      assert.equal(
        rejectedAccountUntrusted.messages.some((m) => m.type === 'auth_error'),
        true
      );
      rejectedAccountUntrusted.ws.terminate();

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
          { _id: revReqId, kid: kpRevoked.kid, publicKeyJwk: kpRevoked.publicKeyJwk, reason: 'max_devices_evicted' },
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
        revokedClient.messages.some(
          (m) => m.type === 'device:revoked' && m.requestId === revReqId && m.reason === 'max_devices_evicted'
        ),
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
      //    and groupUserSockets isolates matching-group keys away from foreign groupIds and user-wide keys
      const foreignGroupId = newObjectId();
      notifyQueryInvalidation(
        [personId, personId],
        [
          ['group', groupId, 'expenses'],
          ['group', foreignGroupId, 'expenses'],
          ['user', personId, 'groups'],
        ],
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
      assert.equal(untrustedInv.length, 1); // untrusted group socket receives ONLY matching groupId key
      assert.deepEqual(untrustedInv[0].keys, [['group', groupId, 'expenses']]);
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
      // 1. Invalid pollToken -> auth_error + closed cleanly with 4003
      const badTokenClient = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => badTokenClient.ws.once('open', () => r()));
      const badTokenClosed = new Promise<number>((resolve) =>
        badTokenClient.ws.once('close', (code) => resolve(code))
      );
      const reqPending = newObjectId();
      t.mock.method(DeviceAuthRequest, 'findById', async () => ({
        _id: reqPending,
        kind: 'approval',
        status: 'pending',
        pollTokenHash: pollHash,
        expiresAt: new Date(Date.now() + 60_000),
      }));
      badTokenClient.ws.send(
        JSON.stringify({ type: 'watch_request', requestId: reqPending, pollToken: 'wrong' })
      );
      assert.equal(await badTokenClosed, 4003);
      assert.equal(badTokenClient.messages.some((m) => m.type === 'auth_error'), true);

      // 2. Valid pollToken on pending request subscribes, receives notifyApprovalResolved, and handles resolved_ack
      const client = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => client.ws.once('open', () => r()));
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

      // device_auth:resolved_ack clears approvedGroupSecrets and sets status: 'completed'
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

      // 3. watch_request on already 'completed', 'denied', and 'expired' requests resolves and closes socket cleanly
      for (const testCase of [
        { status: 'completed', expectedCode: 1000, expiresIn: 60_000 },
        { status: 'denied', expectedCode: 1000, expiresIn: 60_000 },
        { status: 'pending', expectedStatus: 'expired', expectedCode: 4000, expiresIn: -1000 },
      ]) {
        const reqId = newObjectId();
        t.mock.method(DeviceAuthRequest, 'findById', async () => ({
          _id: reqId,
          kind: 'approval',
          status: testCase.status,
          pollTokenHash: pollHash,
          expiresAt: new Date(Date.now() + testCase.expiresIn),
        }));
        const c = connectWsClient(`ws://127.0.0.1:${port}/ws`);
        await new Promise<void>((r) => c.ws.once('open', () => r()));
        const closedPromise = new Promise<number>((resolve) =>
          c.ws.once('close', (code) => resolve(code))
        );
        c.ws.send(JSON.stringify({ type: 'watch_request', requestId: reqId, pollToken }));
        assert.equal(await closedPromise, testCase.expectedCode);
        assert.equal(
          c.messages.some(
            (m) =>
              m.type === 'device_auth:resolved' &&
              m.requestId === reqId &&
              m.status === (testCase.expectedStatus ?? testCase.status)
          ),
          true
        );
      }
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

  it('enforces per-socket token bucket rate limit (20 max tokens, 2 for auth_device, close 4029 after 3 violations)', async (t) => {
    const { port, close } = await startWsServer();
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

      const { ws, messages } = connectWsClient(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((r) => ws.once('open', () => r()));
      const closedPromise = new Promise<number>((resolve) =>
        ws.once('close', (code) => resolve(code))
      );

      // Send 10 auth_device messages (2 tokens each = 20 tokens) then 3 more -> 3rd violation closes with 4029
      for (let i = 0; i < 13; i++) {
        ws.send(JSON.stringify({ type: 'auth_device', personId: 'invalid' }));
      }
      assert.equal(await closedPromise, 4029);
      assert.equal(messages.filter((m) => m.type === 'rate_limited').length, 3);
    } finally {
      await close();
    }
  });
});
