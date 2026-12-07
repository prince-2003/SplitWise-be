import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import express from 'express';
import mongoose from 'mongoose';
import WebSocket from 'ws';
import groupRouter from '@/routers/group';
import {
  addMember,
  archiveGroup,
  claimMemberToken,
  completeDeviceLink,
  createGroup,
  createMemberRecoveryToken,
  ensureDirectGroup,
  getGroupById,
  joinGroup,
  leaveGroup,
  listMyDevices,
  revokeMyDevice,
  rotateGroupInviteSecret,
  transferOwnership,
  updateGroup,
} from '@/services/group';
import {
  addMemberToGroupHandler,
  claimMemberTokenHandler,
  completeDeviceLinkHandler,
  createGroupHandler,
  joinGroupHandler,
  kickMemberHandler,
  recoverMemberDeviceHandler,
  rotateInviteSecretHandler,
  transferOwnershipHandler,
} from '@/controllers/group';
import * as wsMod from '@/ws/deviceAuthWs';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Person } from '@/models/user';
import { IdempotencyRecord } from '@/models/idempotency';
import { Settlement } from '@/models/settlement';
import { Expense } from '@/models/expenses';
import { initDeviceAuthWs } from '@/ws/deviceAuthWs';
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

async function connectAuthedWs(
  t: any,
  personId: string,
  groupId: string,
  groupSecret: string,
  kp: ReturnType<typeof generateTestKeyPair>,
  publicKeys: any[]
) {
  const server = http.createServer();
  const wss = initDeviceAuthWs(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };

  const ws = new WebSocket(`ws://127.0.0.1:${addr.port}/ws`);
  const messages: any[] = [];
  ws.on('message', (data) => messages.push(JSON.parse(data.toString())));

  await new Promise<void>((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });

  t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, groupSecret, members: [personId] }));
  t.mock.method(Balance, 'findOne', () =>
    createQueryMock({ group: groupId, person: personId, publicKeys })
  );

  const nonce = `ws-${newObjectId()}`;
  const ts = String(Date.now());
  ws.send(
    JSON.stringify({
      type: 'auth_device',
      personId,
      groupId,
      groupSecret,
      nonce,
      timestamp: ts,
      signature: kp.signWs(nonce, ts),
    })
  );

  for (let i = 0; i < 20 && !messages.some((m) => m.type === 'auth_ok'); i++) {
    await waitFor(15);
  }
  assert.ok(messages.some((m) => m.type === 'auth_ok'), 'Expected auth_ok on WS');

  const cleanup = async () => {
    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      ws.terminate();
    }
    await new Promise<void>((resolve) => wss.close(() => resolve()));
    await new Promise<void>((resolve) => server.close(() => resolve()));
  };

  return { ws, messages, cleanup };
}

describe('services/group & controllers/group', () => {
  it('createGroup rejects duplicate emails, input names, and resolved Person names (409), and creates batch Balances', async (t) => {
    const reqDupEmail = createMockReq({
      body: {
        name: 'Trip',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'a@example.com' },
          { name: 'Bob', email: 'A@example.com' },
        ],
      },
    });
    const resDupEmail = createMockRes();
    await createGroupHandler(reqDupEmail, resDupEmail as any);
    assert.equal(resDupEmail.statusCode, 409);

    const reqDupName = createMockReq({
      body: {
        name: 'Trip',
        category: 'trip',
        members: [
          { name: 'Alice', email: 'a1@example.com' },
          { name: ' alice ', email: 'a2@example.com' },
        ],
      },
    });
    const resDupName = createMockRes();
    await createGroupHandler(reqDupName, resDupName as any);
    assert.equal(resDupName.statusCode, 409);
    assert.match(resDupName.body.message, /duplicated/);

    // Existing Person accounts share resolved display name even with different input names
    const id1 = newObjectId();
    const id2 = newObjectId();
    t.mock.method(Person, 'findOneAndUpdate', async (filter: any) => ({
      _id: filter.email === 'a1@example.com' ? id1 : id2,
      email: filter.email,
      name: 'SameName',
    }));
    await assert.rejects(
      () =>
        createGroup(
          'Trip',
          [
            { name: 'Input1', email: 'a1@example.com' } as any,
            { name: 'Input2', email: 'a2@example.com' } as any,
          ],
          'trip'
        ),
      /already in this group/
    );

    // Valid group creation creates Group with owner=memberIds[0] and batch Balance docs with claimTokens
    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);
    t.mock.method(Person, 'findOneAndUpdate', async (filter: any, update: any) => ({
      _id: filter.email === 'a1@example.com' ? id1 : id2,
      email: filter.email,
      name: update.$setOnInsert.name,
    }));
    let createdGroupDoc: any;
    t.mock.method(Group, 'create', async (docs: any[]) => {
      createdGroupDoc = { _id: newObjectId(), groupSecret: 'sec-123', ...docs[0] };
      return [createdGroupDoc];
    });
    let insertedBalances: any[] = [];
    t.mock.method(Balance, 'insertMany', async (docs: any[]) => {
      insertedBalances = docs;
      return docs;
    });

    const result = await createGroup(
      'Alps Trip',
      [
        { name: 'Alice', email: 'a1@example.com' } as any,
        { name: 'Bob', email: 'b1@example.com' } as any,
      ],
      'trip'
    );

    assert.equal(result.groupSecret, 'sec-123');
    assert.equal(createdGroupDoc.owner, id1);
    assert.equal(insertedBalances.length, 2);
    assert.ok(result.claimTokens[id1]);
    assert.ok(result.claimTokens[id2]);
    assert.notEqual(result.claimTokens[id1], result.claimTokens[id2]);

    // Authenticated caller createGroup: auto-adds caller as owner, registers caller key on Balance, omits caller claimToken
    const callerId = newObjectId();
    const callerKp = generateTestKeyPair();
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: callerId,
        name: 'Caller',
        email: 'caller@example.com',
        publicKeys: [{ kid: callerKp.kid, jwk: callerKp.publicKeyJwk, label: 'Mac' }],
      })
    );
    t.mock.method(Person, 'findOneAndUpdate', async (_f: any, update: any) => ({
      _id: id2,
      email: update.$setOnInsert.email,
      name: update.$setOnInsert.name,
    }));
    const callerRes = await createGroup(
      'Caller Trip',
      [{ name: 'Bob', email: 'b1@example.com' } as any],
      'trip',
      { personId: callerId, kid: callerKp.kid }
    );
    assert.equal(createdGroupDoc.owner, callerId);
    assert.equal(createdGroupDoc.members.length, 2);
    assert.equal(createdGroupDoc.members[0], callerId);
    assert.equal(callerRes.claimTokens[callerId], undefined);
    assert.ok(callerRes.claimTokens[id2]);
    const callerBal = insertedBalances.find((b) => b.person === callerId);
    assert.equal(callerBal.claimToken, null);
    assert.equal(callerBal.publicKeys[0].kid, callerKp.kid);
  });

  it('getGroupById strips groupSecret and returns null if missing', async (t) => {
    const groupId = newObjectId();
    t.mock.method(Group, 'findById', () => createQueryMock(null));
    assert.equal(await getGroupById(groupId), null);

    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, name: 'House', groupSecret: 'top-secret', members: [] })
    );
    const safe = await getGroupById(groupId);
    assert.ok(safe);
    assert.equal(safe.name, 'House');
    assert.equal('groupSecret' in safe, false);
  });

  it('getGroupById flags each member as claimed (device key on Balance or account credentials) without leaking keys', async (t) => {
    const groupId = newObjectId();
    const keyed = newObjectId();
    const account = newObjectId();
    const pending = newObjectId();
    t.mock.method(Group, 'findById', () =>
      createQueryMock({
        _id: groupId,
        name: 'House',
        members: [
          { _id: keyed, name: 'Keyed' },
          { _id: account, name: 'Account' },
          { _id: pending, name: 'Pending' },
        ],
      })
    );
    const balanceFind = t.mock.method(Balance, 'find', () =>
      createQueryMock([{ person: keyed, publicKeys: [{ kid: 'secret-kid' }] }])
    );
    const personFind = t.mock.method(Person, 'find', () => createQueryMock([{ _id: account }]));

    const safe: any = await getGroupById(groupId);
    const byName = Object.fromEntries(safe.members.map((m: any) => [m.name, m.claimed]));
    assert.deepEqual(byName, { Keyed: true, Account: true, Pending: false });
    // Batched: one Balance query + one Person query regardless of member count.
    assert.equal(balanceFind.mock.callCount(), 1);
    assert.equal(personFind.mock.callCount(), 1);
    assert.equal(JSON.stringify(safe).includes('secret-kid'), false);
  });

  it('addMember and issueOneTimeClaimToken handle new members, kicked member re-addition, and already-keyed members', async (t) => {
    const groupId = newObjectId();
    const aliceId = newObjectId();
    const bobId = newObjectId();

    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
    t.mock.method(Group, 'findById', () =>
      createQueryMock({
        _id: groupId,
        members: [{ _id: aliceId, name: 'Alice', email: 'alice@example.com' }],
      })
    );
    // Bob has no account-level credentials (no device keys, passkeys or recovery codes),
    // so he remains eligible for a claimToken.
    t.mock.method(Person, 'exists', () => createQueryMock(null));

    // Duplicate email rejected with 409 in controller
    const reqDup = createMockReq({
      params: { groupId },
      body: { member: { name: 'Other', email: 'ALICE@example.com' } },
    });
    const resDup = createMockRes();
    await addMemberToGroupHandler(reqDup, resDup as any);
    assert.equal(resDup.statusCode, 409);

    // Re-adding previously kicked Bob who has an existing Balance with claimToken: null and no keys
    t.mock.method(Person, 'findOneAndUpdate', async () => ({
      _id: bobId,
      name: 'Bob',
      email: 'bob@example.com',
    }));
    t.mock.method(Group, 'findByIdAndUpdate', () =>
      createQueryMock({ _id: groupId, members: [{ _id: aliceId }, { _id: bobId }] })
    );

    let savedClaimToken: string | null = null;
    const kickedBalanceDoc = {
      person: bobId,
      group: groupId,
      publicKeys: [],
      publicKeyJwk: null,
      claimToken: null as string | null,
      async save() {
        savedClaimToken = this.claimToken;
      },
    };
    t.mock.method(Balance, 'findOne', () => createQueryMock(kickedBalanceDoc));

    const readded = await addMember(groupId, { name: 'Bob', email: 'bob@example.com' } as any);
    assert.ok(readded.claimToken);
    assert.equal(readded.claimToken, savedClaimToken);

    // If Balance already has a registered key, issueOneTimeClaimToken returns null
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({
        person: bobId,
        group: groupId,
        publicKeys: [{ kid: 'abc', jwk: {} }],
        publicKeyJwk: null,
        claimToken: null,
      })
    );
    const alreadyKeyed = await addMember(groupId, { name: 'Bob', email: 'bob@example.com' } as any);
    assert.equal(alreadyKeyed.claimToken, null);
  });

  it("claimMemberToken makes an invitee's first device account-trusted and binds it to the Person", async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const claimToken = 'c'.repeat(64);
    const invEvents: any[] = [];
    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ person: personId, claimTokenExpiresAt: new Date(Date.now() + 86_400_000) })
    );
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com', publicKeys: [] })
    );
    // Nothing else on the account: no other group, no keyed balance, no auth request.
    t.mock.method(Balance, 'exists', () => createQueryMock(null));
    t.mock.method(Group, 'exists', () => createQueryMock(null));
    t.mock.method(DeviceAuthRequest, 'exists', () => createQueryMock(null));
    let personFilter: any;
    let personUpdate: any;
    t.mock.method(Person, 'updateOne', async (filter: any, update: any) => {
      personFilter = filter;
      personUpdate = update;
      return { matchedCount: 1 };
    });
    let pushed: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      pushed = update.$push.publicKeys.$each[0];
      return { person: personId };
    });

    const res = await claimMemberToken(groupId, claimToken, kp.publicKeyJwk, 'Laptop');
    assert.equal(res.personId, personId);
    assert.equal(res.trustedForAccount, true);
    assert.equal(res.person.email, 'alice@example.com');
    assert.equal(pushed.trustedForAccount, true);
    assert.equal(pushed.kid, kp.kid);
    // Bound race-safely: only while the Person still has no account credentials.
    assert.deepEqual(personFilter['publicKeys.0'], { $exists: false });
    assert.deepEqual(personFilter['passkeys.0'], { $exists: false });
    assert.deepEqual(personFilter['recoveryCodes.0'], { $exists: false });
    assert.equal(personUpdate.$set.publicKeys[0].kid, kp.kid);
    assert.equal(session.committed, 1);
    assert.deepEqual(invEvents[0].keys, [
      ['group', groupId, 'devices'],
      ['account', 'devices'],
    ]);
  });

  it('claimMemberToken stays group-only when the invitee already has a device, another group or credentials', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const claimToken = 'c'.repeat(64);
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
    t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ person: personId, claimTokenExpiresAt: new Date(Date.now() + 86_400_000) })
    );
    let personUpdated = false;
    t.mock.method(Person, 'updateOne', async () => {
      personUpdated = true;
      return { matchedCount: 1 };
    });
    let pushed: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      pushed = update.$push.publicKeys.$each[0];
      return { person: personId };
    });
    const noneExist = () => createQueryMock(null);
    const scenarios: Array<{ name: string; person: any; balance?: any; group?: any; auth?: any }> = [
      { name: 'account key', person: { publicKeys: [{ kid: 'k' }] } },
      { name: 'passkey', person: { passkeys: [{ id: 'p' }] } },
      { name: 'recovery codes', person: { recoveryCodes: ['x'] } },
      { name: 'other group / keyed balance', person: {}, balance: () => createQueryMock({ _id: newObjectId() }) },
      { name: 'other group membership', person: {}, group: () => createQueryMock({ _id: newObjectId() }) },
      { name: 'pending device request', person: {}, auth: () => createQueryMock({ _id: newObjectId() }) },
    ];
    for (const sc of scenarios) {
      personUpdated = false;
      const kp = generateTestKeyPair();
      t.mock.method(Person, 'findById', () =>
        createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com', ...sc.person })
      );
      t.mock.method(Balance, 'exists', sc.balance ?? noneExist);
      t.mock.method(Group, 'exists', sc.group ?? noneExist);
      t.mock.method(DeviceAuthRequest, 'exists', sc.auth ?? noneExist);

      const res = await claimMemberToken(groupId, claimToken, kp.publicKeyJwk, 'Laptop');
      assert.equal(res.trustedForAccount, false, sc.name);
      assert.equal(pushed.trustedForAccount, false, sc.name);
      assert.equal(personUpdated, false, sc.name);
    }

    // Lost the bind race (another device enrolled first) -> group-only, not an error.
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com' })
    );
    t.mock.method(Balance, 'exists', noneExist);
    t.mock.method(Group, 'exists', noneExist);
    t.mock.method(DeviceAuthRequest, 'exists', noneExist);
    t.mock.method(Person, 'updateOne', async () => ({ matchedCount: 0 }));
    const raced = await claimMemberToken(groupId, claimToken, generateTestKeyPair().publicKeyJwk);
    assert.equal(raced.trustedForAccount, false);
    assert.equal(pushed.trustedForAccount, false);
  });

  it('claimMemberToken rolls back the account bind when the token was consumed concurrently', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const claimToken = 'c'.repeat(64);
    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ person: personId, claimTokenExpiresAt: new Date(Date.now() + 86_400_000) })
    );
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com' })
    );
    t.mock.method(Balance, 'exists', () => createQueryMock(null));
    t.mock.method(Group, 'exists', () => createQueryMock(null));
    t.mock.method(DeviceAuthRequest, 'exists', () => createQueryMock(null));
    t.mock.method(Person, 'updateOne', async () => ({ matchedCount: 1 }));
    t.mock.method(Balance, 'findOneAndUpdate', async () => null);

    await assert.rejects(
      claimMemberToken(groupId, claimToken, kp.publicKeyJwk),
      /Invalid or already-claimed invite token/
    );
    assert.equal(session.committed, 0);
    assert.ok(session.aborted >= 1, 'transaction must abort so the Person key bind is undone');

    // Invalid / already-claimed token -> 403 in handler
    t.mock.method(Balance, 'findOne', () => createQueryMock(null));
    const reqBad = createMockReq({
      params: { groupId },
      body: { claimToken, publicKeyJwk: kp.publicKeyJwk },
    });
    const resBad = createMockRes();
    await claimMemberTokenHandler(reqBad, resBad as any);
    assert.equal(resBad.statusCode, 403);
  });

  it('joinGroup validates duplicates/names, registers device key, syncs Person.publicKeys when first device, and emits query:invalidate', async (t) => {
    const groupId = newObjectId();
    const existingId = newObjectId();
    const joinerId = newObjectId();
    const kp = generateTestKeyPair();
    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });

    t.mock.method(Group, 'findById', () =>
      createQueryMock({
        _id: groupId,
        name: 'Trip',
        members: [{ _id: existingId, name: 'Alice', email: 'alice@example.com' }],
      })
    );

    // Duplicate email -> 409
    const resDupEmail = createMockRes();
    await joinGroupHandler(
      createMockReq({
        params: { groupId },
        body: { name: 'Other', email: 'ALICE@example.com', publicKeyJwk: kp.publicKeyJwk },
      }),
      resDupEmail as any
    );
    assert.equal(resDupEmail.statusCode, 409);

    // Duplicate name -> 409
    const resDupName = createMockRes();
    await joinGroupHandler(
      createMockReq({
        params: { groupId },
        body: { name: ' alice ', email: 'bob@example.com', publicKeyJwk: kp.publicKeyJwk },
      }),
      resDupName as any
    );
    assert.equal(resDupName.statusCode, 409);

    // Valid join as first device anywhere
    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
    t.mock.method(Person, 'findOneAndUpdate', async () => ({
      _id: joinerId,
      name: 'Bob',
      email: 'bob@example.com',
      publicKeys: [],
    }));
    t.mock.method(Group, 'findByIdAndUpdate', () =>
      createQueryMock({
        _id: groupId,
        name: 'Trip',
        category: 'trip',
        owner: existingId,
        members: [
          { _id: existingId, name: 'Alice' },
          { _id: joinerId, name: 'Bob' },
        ],
        createdAt: new Date(),
      })
    );
    t.mock.method(Balance, 'findOne', () => createQueryMock(null));
    let createdBal: any;
    t.mock.method(Balance, 'create', async (docOrDocs: any) => {
      const items = Array.isArray(docOrDocs) ? docOrDocs : [docOrDocs];
      createdBal = items[0];
      return Array.isArray(docOrDocs) ? items : items[0];
    });
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: joinerId, publicKeys: [] }));
    // Pristine-person check: brand-new joiner has no balances, groups, or device-auth requests.
    t.mock.method(Balance, 'exists', () => createQueryMock(null));
    t.mock.method(Group, 'exists', () => createQueryMock(null));
    t.mock.method(DeviceAuthRequest, 'exists', () => createQueryMock(null));
    let personKeysUpdated: any[] | null = null;
    t.mock.method(Person, 'updateOne', async (_f: any, u: any) => {
      personKeysUpdated = u.$set.publicKeys;
      return { matchedCount: 1, modifiedCount: 1 };
    });

    const resOk = createMockRes();
    await joinGroupHandler(
      createMockReq({
        params: { groupId },
        body: { name: 'Bob', email: 'bob@example.com', publicKeyJwk: kp.publicKeyJwk, deviceLabel: 'Phone' },
      }),
      resOk as any
    );
    assert.equal(resOk.statusCode, 200);
    assert.equal(resOk.body.personId, joinerId);
    assert.equal(resOk.body.group.members.length, 2);
    assert.equal(createdBal.publicKeys[0].trustedForAccount, true);
    assert.equal(personKeysUpdated![0].kid, kp.kid);
    assert.equal(invEvents.length, 2);
    assert.deepEqual(invEvents[0].keys, [
      ['group', groupId, 'detail'],
      ['user', existingId, 'groups'],
    ]);
    assert.deepEqual(invEvents[1].keys, [
      ['group', groupId, 'detail'],
      ['user', joinerId, 'groups'],
    ]);

    // Joining second group from another device sets trustedForAccount=false
    const kpOther = generateTestKeyPair();
    personKeysUpdated = null;
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(filter?.['publicKeys.0'] ? { _id: newObjectId() } : null)
    );
    t.mock.method(Balance, 'exists', () => createQueryMock({ _id: newObjectId() }));
    await joinGroup(groupId, {
      name: 'Bob',
      email: 'bob@example.com',
      publicKeyJwk: kpOther.publicKeyJwk,
    });
    assert.equal(createdBal.publicKeys[0].trustedForAccount, false);
    assert.equal(personKeysUpdated, null);
  });

  it('createDeviceLinkToken + completeDeviceLink enforce trust propagation, recovery untrusted, kid dedup, and max 5 cap', async (t) => {
    const groupId = newObjectId();
    const ownerId = newObjectId();
    const memberId = newObjectId();

    t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);

    // Non-owner cannot issue recovery token (403 in handler)
    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, owner: ownerId, members: [ownerId, memberId] })
    );
    const reqRecDeny = createMockReq({ params: { groupId, personId: memberId } });
    const resRecDeny = createMockRes();
    resRecDeny.locals.verifiedPersonId = memberId;
    await recoverMemberDeviceHandler(reqRecDeny, resRecDeny as any);
    assert.equal(resRecDeny.statusCode, 403);

    // Owner issues recovery link -> trusted = false
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: memberId, name: 'Member', email: 'm@example.com' })
    );
    let updatedLinkFields: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      updatedLinkFields = update.$set;
      return { _id: newObjectId() };
    });
    const recRes = await createMemberRecoveryToken(groupId, ownerId, memberId);
    assert.ok(recRes.linkToken);
    assert.equal(updatedLinkFields.deviceLinkTrusted, false);

    // Complete recovery link -> trustedForAccount: false, claimToken cleared
    const kpNew = generateTestKeyPair();
    const existing4 = Array.from({ length: 4 }, () => generateTestKeyPair()).map((k, idx) => ({
      kid: k.kid,
      label: `Dev-${idx}`,
      addedAt: new Date().toISOString(),
      trustedForAccount: true,
      jwk: k.publicKeyJwk,
    }));

    let consumeUpdate: any;
    let savedKeys: any[] = [];
    t.mock.method(Balance, 'findOneAndUpdate', (_filter: any, update: any) => {
      consumeUpdate = update;
      return createQueryMock({
        _id: newObjectId(),
        person: { _id: memberId, name: 'Member', email: 'm@example.com' },
        deviceLinkTrusted: false,
        publicKeys: [...existing4],
      });
    });
    t.mock.method(Balance, 'updateOne', async (_filter: any, update: any) => {
      savedKeys = update.$set.publicKeys;
      return {};
    });

    const completedRec = await completeDeviceLink(groupId, recRes.linkToken, kpNew.publicKeyJwk, 'Recovered Phone');
    assert.equal(completedRec.personId, memberId);
    assert.equal(consumeUpdate.$set.claimToken, null);
    assert.equal(savedKeys.length, 5);
    assert.equal(savedKeys[4].trustedForAccount, false);
    assert.equal(savedKeys[4].kid, kpNew.kid);

    // 6th distinct device with trusted=true shifts oldest out (max 5 cap), propagates trust to Person.publicKeys, and creates revocation
    const kp6 = generateTestKeyPair();
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: memberId, publicKeys: [...existing4] })
    );
    let personKeysAfterEvict: any[] = [];
    t.mock.method(Person, 'updateOne', async (_f: any, u: any) => {
      personKeysAfterEvict = u.$set.publicKeys;
      return {};
    });
    t.mock.method(Balance, 'findOneAndUpdate', () =>
      createQueryMock({
        _id: newObjectId(),
        person: { _id: memberId, name: 'Member', email: 'm@example.com' },
        deviceLinkTrusted: true,
        publicKeys: [...savedKeys],
      })
    );
    t.mock.method(Balance, 'find', () => createQueryMock([]));
    const revCreated: any[] = [];
    t.mock.method(DeviceAuthRequest, 'create', async (docOrDocs: any) => {
      const items = Array.isArray(docOrDocs) ? docOrDocs : [docOrDocs];
      revCreated.push(...items);
      const created = items.map((d) => ({ _id: newObjectId(), ...d }));
      return Array.isArray(docOrDocs) ? created : created[0];
    });
    await completeDeviceLink(groupId, 'valid-link-token-1234', kp6.publicKeyJwk, 'Sixth Device');
    assert.equal(savedKeys.length, 5);
    assert.equal(savedKeys.some((k) => k.kid === existing4[0].kid), false);
    assert.equal(savedKeys[4].kid, kp6.kid);
    assert.equal(savedKeys[4].trustedForAccount, true);
    assert.equal(personKeysAfterEvict.some((k) => k.kid === existing4[0].kid), false);
    assert.equal(revCreated.length, 1);
    assert.equal(revCreated[0].kind, 'revocation');
    assert.equal(revCreated[0].kid, existing4[0].kid);

    // Re-linking existing untrusted kid via trusted link upgrades trustedForAccount to true & deduplicates
    t.mock.method(Balance, 'findOneAndUpdate', () =>
      createQueryMock({
        _id: newObjectId(),
        person: { _id: memberId, name: 'Member', email: 'm@example.com' },
        deviceLinkTrusted: true,
        publicKeys: [...savedKeys],
      })
    );
    await completeDeviceLink(groupId, 'valid-link-token-1234', kpNew.publicKeyJwk, 'Recovered Upgraded');
    assert.equal(savedKeys.length, 5);
    const upgraded = savedKeys.find((k) => k.kid === kpNew.kid);
    assert.equal(upgraded.label, 'Recovered Upgraded');
    assert.equal(upgraded.trustedForAccount, true);

    // Expired/invalid token -> 403 in handler
    t.mock.method(Balance, 'findOneAndUpdate', () => createQueryMock(null));
    const reqBad = createMockReq({
      params: { groupId },
      body: { linkToken: 'expired-token-123456', publicKeyJwk: kp6.publicKeyJwk },
    });
    const resBad = createMockRes();
    await completeDeviceLinkHandler(reqBad, resBad as any);
    assert.equal(resBad.statusCode, 403);
  });

  it('revokeMyDevice removes from Person.publicKeys & emits device:revoked only on last group', async (t) => {
    const group1 = newObjectId();
    const group2 = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const entry = { kid: kp.kid, label: 'Phone', jwk: kp.publicKeyJwk, trustedForAccount: true };

    const { messages, cleanup } = await connectAuthedWs(t, personId, group1, 'sec-1', kp, [entry]);
    try {
      t.mock.method(mongoose, 'startSession', async () => createMockSession() as any);
      // Case A: Key is still active in group2 -> WS session should NOT receive device:revoked, Person.publicKeys untouched
      const balDoc1: any = {
        person: personId,
        group: group1,
        publicKeys: [entry],
        markModified() {},
        async save() {},
      };
      t.mock.method(Balance, 'findOne', () => createQueryMock(balDoc1));
      t.mock.method(Balance, 'find', () =>
        createQueryMock([{ group: group2, publicKeys: [entry] }])
      );
      let personUpdated = false;
      t.mock.method(Person, 'updateOne', async () => {
        personUpdated = true;
        return {};
      });

      await revokeMyDevice(group1, personId, kp.kid);
      await waitFor(40);
      assert.equal(balDoc1.publicKeys.length, 0);
      assert.equal(personUpdated, false);
      assert.equal(messages.some((m) => m.type === 'device:revoked'), false);

      // Case B: Key is NOT active in any other group -> removed from Person.publicKeys & WS receives device:revoked
      const balDoc2: any = {
        person: personId,
        group: group1,
        publicKeys: [entry],
        markModified() {},
        async save() {},
      };
      t.mock.method(Balance, 'findOne', () => createQueryMock(balDoc2));
      t.mock.method(Balance, 'find', () => createQueryMock([]));
      t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [entry] }));
      let revocationRequestCreated = false;
      t.mock.method(DeviceAuthRequest, 'create', async (docOrDocs: any) => {
        const items = Array.isArray(docOrDocs) ? docOrDocs : [docOrDocs];
        if (items.some((d) => d?.kind === 'revocation')) revocationRequestCreated = true;
        const created = items.map((d) => ({ _id: newObjectId(), ...d }));
        return Array.isArray(docOrDocs) ? created : created[0];
      });

      await revokeMyDevice(group1, personId, kp.kid);
      await waitFor(40);
      assert.equal(personUpdated, true);
      assert.equal(revocationRequestCreated, true);
      assert.equal(
        messages.some((m) => m.type === 'device:revoked' && m.kid === kp.kid),
        true
      );
      assert.equal(
        messages.some(
          (m) =>
            m.type === 'query:invalidate' &&
            m.keys.some((k: string[]) => k[0] === 'group' && k[2] === 'devices')
        ),
        true
      );
    } finally {
      await cleanup();
    }
  });

  it('kickMember enforces owner-only, settled-only check, rotates groupSecret, clears keys, and emits group:kicked', async (t) => {
    const groupId = newObjectId();
    const ownerId = newObjectId();
    const targetId = newObjectId();
    const kp = generateTestKeyPair();
    const entry = { kid: kp.kid, label: 'Target', jwk: kp.publicKeyJwk, trustedForAccount: true };
    // Departure cleanup of pending ledger items (no pending items in this scenario).
    t.mock.method(Settlement, 'updateMany', async () => ({ matchedCount: 0, modifiedCount: 0 }));
    t.mock.method(Expense, 'find', () => createQueryMock([]));

    const { messages, cleanup } = await connectAuthedWs(t, targetId, groupId, 'old-secret', kp, [entry]);
    try {
      const session = createMockSession();
      t.mock.method(mongoose, 'startSession', async () => session as any);

      // Non-owner cannot kick -> 403
      t.mock.method(Group, 'findById', () =>
        createQueryMock({ _id: groupId, owner: ownerId, members: [ownerId, targetId] })
      );
      const reqNotOwner = createMockReq({ params: { groupId, personId: targetId } });
      const resNotOwner = createMockRes();
      resNotOwner.locals.verifiedPersonId = targetId;
      await kickMemberHandler(reqNotOwner, resNotOwner as any);
      assert.equal(resNotOwner.statusCode, 403);

      // Unsettled member cannot be kicked -> 400
      t.mock.method(Balance, 'findOne', () => createQueryMock({ amount: -1.5 }));
      const reqUnsettled = createMockReq({ params: { groupId, personId: targetId } });
      const resUnsettled = createMockRes();
      resUnsettled.locals.verifiedPersonId = ownerId;
      await kickMemberHandler(reqUnsettled, resUnsettled as any);
      assert.equal(resUnsettled.statusCode, 400);
      assert.match(resUnsettled.body.message, /unsettled balance/);

      // Settled member can be kicked -> rotates secret, removes member, clears keys, sends WS group:kicked
      const groupDoc: any = {
        _id: groupId,
        owner: ownerId,
        members: [ownerId, targetId],
        groupSecret: 'old-secret',
        async save() {},
      };
      const balDoc: any = {
        person: targetId,
        group: groupId,
        amount: 0,
        publicKeys: [entry],
        claimToken: 'ct',
        deviceLinkToken: 'dlt',
        deviceLinkExpiresAt: new Date(),
        markModified() {},
        async save() {},
      };
      t.mock.method(Group, 'findById', () => createQueryMock(groupDoc));
      t.mock.method(Balance, 'findOne', () => createQueryMock(balDoc));
      t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

      const reqKick = createMockReq({ params: { groupId, personId: targetId } });
      const resKick = createMockRes();
      resKick.locals.verifiedPersonId = ownerId;
      resKick.locals.idempotencyKey = 'n-kick';
      await kickMemberHandler(reqKick, resKick as any);

      assert.equal(resKick.statusCode, 204);
      assert.deepEqual(groupDoc.members, [ownerId]);
      assert.notEqual(groupDoc.groupSecret, 'old-secret');
      assert.deepEqual(balDoc.publicKeys, []);
      assert.equal(balDoc.claimToken, null);
      assert.equal(balDoc.deviceLinkToken, null);
      assert.equal(balDoc.deviceLinkExpiresAt, null);

      await waitFor(40);
      assert.equal(
        messages.some((m) => m.type === 'group:kicked' && m.groupId === groupId),
        true
      );
      // Group-scoped socket must NOT receive user-wide invalidations like ['user', targetId, 'groups']
      assert.equal(
        messages.some(
          (m) =>
            m.type === 'query:invalidate' &&
            m.keys.some((k: string[]) => k[0] === 'user' && k[1] === targetId && k[2] === 'groups')
        ),
        false
      );
    } finally {
      await cleanup();
    }
  });

  it('rotateGroupInviteSecret emits query:invalidate and listMyDevices returns Balance.publicKeys[]', async (t) => {
    const groupId = newObjectId();
    const ownerId = newObjectId();
    const memberId = newObjectId();
    const kp = generateTestKeyPair();

    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, owner: ownerId, members: [ownerId, memberId] })
    );
    const reqDeny = createMockReq({ params: { groupId } });
    const resDeny = createMockRes();
    resDeny.locals.verifiedPersonId = memberId;
    await rotateInviteSecretHandler(reqDeny, resDeny as any);
    assert.equal(resDeny.statusCode, 403);

    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });
    t.mock.method(Group, 'findByIdAndUpdate', () =>
      createQueryMock({ _id: groupId, groupSecret: 'rotated-uuid', members: [ownerId, memberId] })
    );
    const rotated = await rotateGroupInviteSecret(groupId, ownerId);
    assert.equal(rotated.groupSecret, 'rotated-uuid');
    assert.ok(rotated.expiresAt.getTime() > Date.now());
    assert.deepEqual(invEvents[0], {
      ids: [ownerId, memberId],
      keys: [['group', groupId, 'invite']],
    });

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({
        publicKeys: [{ kid: kp.kid, label: 'My Laptop', addedAt: '2026-01-01T00:00:00Z', jwk: kp.publicKeyJwk }],
      })
    );
    const devices = await listMyDevices(groupId, ownerId);
    assert.equal(devices.length, 1);
    assert.equal(devices[0].kid, kp.kid);
    assert.equal(devices[0].label, 'My Laptop');
  });

  it('transferOwnership enforces owner-only, member & device checks, updates Group.owner, and invalidates queries', async (t) => {
    const groupId = newObjectId();
    const ownerId = newObjectId();
    const memberId = newObjectId();
    const outsiderId = newObjectId();

    t.mock.method(mongoose, 'startSession', async () => createMockSession());

    // Non-owner handler call -> 403
    let saved = false;
    const groupDoc: any = {
      _id: groupId,
      name: 'Trip',
      owner: ownerId,
      members: [ownerId, memberId],
      async save() {
        saved = true;
        return groupDoc;
      },
    };
    t.mock.method(Group, 'findById', () => {
      if (!saved) {
        return createQueryMock(groupDoc);
      }
      return createQueryMock({
        _id: groupId,
        name: 'Trip',
        owner: groupDoc.owner,
        members: [
          { _id: ownerId, name: 'Owner' },
          { _id: memberId, name: 'Member' },
        ],
      });
    });

    const reqDeny = createMockReq({ params: { groupId }, body: { newOwnerId: memberId } });
    const resDeny = createMockRes();
    resDeny.locals.verifiedPersonId = memberId;
    await transferOwnershipHandler(reqDeny, resDeny as any);
    assert.equal(resDeny.statusCode, 403);

    // Non-member -> 404
    await assert.rejects(() => transferOwnership(groupId, ownerId, outsiderId), /not in this group/);

    // Member without claimed device -> 400
    t.mock.method(Balance, 'findOne', () => createQueryMock({ publicKeys: [] }));
    t.mock.method(Person, 'findById', () => createQueryMock({ publicKeys: [] }));
    await assert.rejects(() => transferOwnership(groupId, ownerId, memberId), /claim their device access/);

    // Valid transfer -> 200 and emits query:invalidate to members
    const kp = generateTestKeyPair();
    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({ publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }] })
    );
    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });
    const resOk = createMockRes();
    resOk.locals.verifiedPersonId = ownerId;
    const reqOk = createMockReq({ params: { groupId }, body: { newOwnerId: memberId } });
    await transferOwnershipHandler(reqOk, resOk as any);
    assert.equal(resOk.statusCode, 200);
    assert.equal(groupDoc.owner.toString(), memberId);
    assert.equal(invEvents.length, 2);
  });

  it('ensureDirectGroup enforces shared-group or friendEmail confirmation, reuses existing/legacy match, and handles 11000 race', async (t) => {
    const meId = newObjectId();
    const friendId = newObjectId();
    const kp = generateTestKeyPair();
    const pairKey = [meId, friendId].sort().join(':');

    // 1. Rejects self-split (400)
    await assert.rejects(
      () => ensureDirectGroup(meId, meId),
      /cannot split with yourself/i
    );

    // 2. Rejects missing friend (404)
    t.mock.method(Person, 'findById', (id: string) =>
      createQueryMock(
        id === meId
          ? { _id: meId, name: 'Alice', email: 'alice@example.com', publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Phone' }] }
          : null
      )
    );
    await assert.rejects(
      () => ensureDirectGroup(meId, friendId),
      /Friend not found/i
    );

    // 3. Rejects direct creation when users do NOT share a group and friendEmail is missing or mismatched (403)
    t.mock.method(Person, 'findById', (id: string) =>
      createQueryMock(
        id === meId
          ? { _id: meId, name: 'Alice', email: 'alice@example.com', publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Phone' }] }
          : { _id: friendId, name: 'Bob', email: 'bob@example.com', publicKeys: [] }
      )
    );
    t.mock.method(Group, 'exists', async () => null);
    await assert.rejects(
      () => ensureDirectGroup(meId, friendId, { kid: kp.kid }),
      /confirm your friend's email/i
    );
    await assert.rejects(
      () => ensureDirectGroup(meId, friendId, { kid: kp.kid }, 'wrong@example.com'),
      /confirm your friend's email/i
    );

    // 4. Creates single 2-member direct group when friendEmail matches (even without a shared group), pre-authorizes caller key, emits invalidation
    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][]) => {
      invEvents.push({ ids, keys });
      return true;
    });
    const session = createMockSession();
    t.mock.method(mongoose, 'startSession', async () => session as any);

    const groupId = newObjectId();
    let createdGroupDoc: any = null;
    let insertedBalances: any[] = [];
    t.mock.method(Group, 'findOne', () => createQueryMock(null));
    t.mock.method(Group, 'create', async (docs: any[]) => {
      createdGroupDoc = {
        _id: groupId,
        groupSecret: 'direct-secret-1',
        createdAt: new Date('2026-01-01T00:00:00Z'),
        ...docs[0],
      };
      return [createdGroupDoc];
    });
    t.mock.method(Balance, 'insertMany', async (docs: any[]) => {
      insertedBalances = docs;
      return docs;
    });

    const createdRes = await ensureDirectGroup(meId, friendId, { kid: kp.kid }, 'BOB@example.com');
    assert.equal(createdRes.created, true);
    assert.equal(createdRes.groupSecret, 'direct-secret-1');
    assert.ok(createdRes.claimToken);
    assert.equal(createdRes.group._id, groupId);
    assert.equal(createdRes.group.name, 'Alice & Bob');
    assert.equal(createdRes.group.category, 'default');
    assert.equal(createdRes.group.owner, meId);
    assert.deepEqual(createdRes.group.members, [
      { _id: meId, name: 'Alice' },
      { _id: friendId, name: 'Bob' },
    ]);
    assert.equal('groupSecret' in createdRes.group, false);
    assert.equal(createdGroupDoc.directPairKey, pairKey);
    assert.equal(insertedBalances.length, 2);
    const meBalInsert = insertedBalances.find((b) => b.person === meId);
    const friendBalInsert = insertedBalances.find((b) => b.person === friendId);
    assert.equal(meBalInsert.publicKeys.length, 1);
    assert.equal(meBalInsert.publicKeys[0].kid, kp.kid);
    assert.equal(meBalInsert.claimToken, null);
    assert.deepEqual(friendBalInsert.publicKeys, []);
    assert.equal(friendBalInsert.claimToken, createdRes.claimToken);
    assert.equal(invEvents.length, 1);
    assert.deepEqual(invEvents[0], {
      ids: [meId, friendId],
      keys: [
        ['user', meId, 'groups'],
        ['user', friendId, 'groups'],
      ],
    });

    // 4. Reuses legacy 2-member direct group without directPairKey, backfills directPairKey,
    //    authorizes missing caller key onto me's Balance, and returns created: false
    const legacyGroup = {
      _id: groupId,
      name: 'Alice & Bob',
      category: 'default',
      owner: meId,
      groupSecret: 'legacy-secret',
      members: [
        { _id: meId, name: 'Alice' },
        { _id: friendId, name: 'Bob' },
      ],
      createdAt: new Date('2026-01-01T00:00:00Z'),
    };
    let groupUpdateArgs: any = null;
    t.mock.method(Group, 'findOne', () => createQueryMock(legacyGroup));
    t.mock.method(Group, 'updateOne', async (filter: any, update: any) => {
      groupUpdateArgs = { filter, update };
      return { modifiedCount: 1 };
    });
    const balanceUpdates: any[] = [];
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(
        filter.person === meId
          ? { _id: 'bal-me', person: meId, group: groupId, publicKeys: [], claimToken: 'old-ct' }
          : {
              _id: 'bal-friend',
              person: friendId,
              group: groupId,
              publicKeys: [{ kid: 'friend-kid', jwk: kp.publicKeyJwk }],
              claimToken: null,
            }
      )
    );
    t.mock.method(Balance, 'updateOne', async (filter: any, update: any) => {
      balanceUpdates.push({ filter, update });
      return { modifiedCount: 1 };
    });

    // 5. When users share a group, friendEmail is not required
    t.mock.method(Group, 'exists', async () => ({ _id: newObjectId() }));
    const reusedRes = await ensureDirectGroup(meId, friendId, { kid: kp.kid });
    assert.equal(reusedRes.created, false);
    assert.equal(reusedRes.group._id, groupId);
    assert.equal(reusedRes.groupSecret, 'legacy-secret');
    assert.equal(reusedRes.claimToken, null);
    assert.deepEqual(groupUpdateArgs, {
      filter: { _id: groupId },
      update: { $set: { directPairKey: pairKey } },
    });
    assert.equal(balanceUpdates.length, 1);
    assert.equal(balanceUpdates[0].filter._id, 'bal-me');
    assert.equal(balanceUpdates[0].update.$set.publicKeys[0].kid, kp.kid);
    assert.equal(balanceUpdates[0].update.$set.claimToken, null);
    assert.equal(invEvents.length, 1, 'Reusing existing group must not emit creation invalidation');

    // 5. Concurrent 11000 duplicate-key race on directPairKey returns winning group cleanly
    const winningGroup = {
      ...legacyGroup,
      directPairKey: pairKey,
      groupSecret: 'winner-secret',
    };
    let findCalls = 0;
    t.mock.method(Group, 'findOne', () => {
      findCalls += 1;
      return createQueryMock(findCalls === 1 ? null : winningGroup);
    });
    t.mock.method(Group, 'create', async () => {
      const err: any = new Error('E11000 duplicate key error');
      err.code = 11000;
      throw err;
    });
    t.mock.method(Balance, 'findOne', (filter: any) =>
      createQueryMock(
        filter.person === meId
          ? {
              _id: 'bal-me',
              person: meId,
              group: groupId,
              publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk }],
              claimToken: null,
            }
          : {
              _id: 'bal-friend',
              person: friendId,
              group: groupId,
              publicKeys: [],
              claimToken: 'friend-ct-win',
            }
      )
    );

    const raceRes = await ensureDirectGroup(meId, friendId, { kid: kp.kid });
    assert.equal(raceRes.created, false);
    assert.equal(raceRes.group._id, groupId);
    assert.equal(raceRes.groupSecret, 'winner-secret');
    assert.equal(raceRes.claimToken, 'friend-ct-win');
  });

  it('HTTP POST /groups/direct enforces auth, trusted device, validation, and idempotency before /:groupId', async (t) => {
    const meId = newObjectId();
    const friendId = newObjectId();
    const groupId = newObjectId();
    const kp = generateTestKeyPair();
    const untrustedKp = generateTestKeyPair();

    const app = express();
    app.use(
      express.json({
        verify: (req: any, _res, buf) => {
          req.rawBody = buf;
        },
      })
    );
    app.use('/groups', groupRouter);

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. Unauthenticated request -> 401 (proves /direct is not swallowed by /:groupId validation)
      const unauthRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ friendId }),
      });
      assert.equal(unauthRes.status, 401);

      // 2. Untrusted device key (only in Balance with trustedForAccount: false) -> 403
      t.mock.method(Person, 'findById', () =>
        createQueryMock({ _id: meId, name: 'Alice', publicKeys: [] })
      );
      t.mock.method(Group, 'find', () => createQueryMock([{ _id: newObjectId() }]));
      t.mock.method(Balance, 'find', () =>
        createQueryMock([
          { publicKeys: [{ kid: untrustedKp.kid, jwk: untrustedKp.publicKeyJwk, trustedForAccount: false }] },
        ])
      );
      const untrustedBody = JSON.stringify({ friendId });
      const nUntrusted = `nu-${newObjectId()}`;
      const tsUntrusted = String(Date.now());
      const sigUntrusted = untrustedKp.signHttp(
        'POST',
        '/groups/direct',
        nUntrusted,
        untrustedBody,
        tsUntrusted
      );
      const untrustedRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nUntrusted,
          'x-timestamp': tsUntrusted,
          'x-signature': sigUntrusted,
        },
        body: untrustedBody,
      });
      assert.equal(untrustedRes.status, 403);

      // 3. Invalid friendId -> 400
      t.mock.method(Person, 'findById', (id: string) =>
        createQueryMock(
          id === meId
            ? { _id: meId, name: 'Alice', publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Laptop' }] }
            : { _id: friendId, name: 'Bob', publicKeys: [] }
        )
      );
      const badBody = JSON.stringify({ friendId: 'not-an-id' });
      const nBad = `nb-${newObjectId()}`;
      const tsBad = String(Date.now());
      const sigBad = kp.signHttp('POST', '/groups/direct', nBad, badBody, tsBad);
      const badRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nBad,
          'x-timestamp': tsBad,
          'x-signature': sigBad,
        },
        body: badBody,
      });
      assert.equal(badRes.status, 400);

      // 4. Valid signed POST /groups/direct creates group (201) and enforces idempotency on replay
      const idempStore = new Map<string, any>();
      t.mock.method(IdempotencyRecord, 'findOne', (filter: any) =>
        createQueryMock(idempStore.get(`${filter.person}:${filter.group}:${filter.key}`) ?? null)
      );
      t.mock.method(IdempotencyRecord, 'create', async (doc: any) => {
        const k = `${doc.person}:${doc.group}:${doc.key}`;
        if (idempStore.has(k)) {
          const err: any = new Error('dup');
          err.code = 11000;
          throw err;
        }
        idempStore.set(k, { ...doc });
        return doc;
      });
      t.mock.method(IdempotencyRecord, 'updateOne', async (filter: any, update: any) => {
        const k = `${filter.person}:${filter.group}:${filter.key}`;
        const prev = idempStore.get(k) ?? {};
        const next = { ...prev, ...filter, ...(update?.$set ?? {}) };
        idempStore.set(k, next);
        return next;
      });
      t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));

      const session = createMockSession();
      t.mock.method(mongoose, 'startSession', async () => session as any);
      t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);

      let groupCreateCount = 0;
      t.mock.method(Group, 'exists', async () => null);
      t.mock.method(Person, 'findById', (id: string) =>
        createQueryMock(
          id === meId
            ? { _id: meId, name: 'Alice', email: 'alice@example.com', publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Laptop' }] }
            : { _id: friendId, name: 'Bob', email: 'bob@example.com', publicKeys: [] }
        )
      );
      t.mock.method(Group, 'findOne', () => createQueryMock(null));
      t.mock.method(Group, 'create', async (docs: any[]) => {
        groupCreateCount += 1;
        return [{ _id: groupId, groupSecret: 'http-direct-secret', ...docs[0] }];
      });
      t.mock.method(Balance, 'insertMany', async (docs: any[]) => docs);

      // Missing friendEmail when not sharing a group -> 403 (and lock released!)
      const noEmailBody = JSON.stringify({ friendId });
      const nNoEmail = `nne-${newObjectId()}`;
      const tsNoEmail = String(Date.now());
      const sigNoEmail = kp.signHttp('POST', '/groups/direct', nNoEmail, noEmailBody, tsNoEmail);
      const noEmailRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nNoEmail,
          'x-timestamp': tsNoEmail,
          'x-signature': sigNoEmail,
        },
        body: noEmailBody,
      });
      assert.equal(noEmailRes.status, 403);

      const okBody = JSON.stringify({ friendId, friendEmail: 'bob@example.com' });
      const nOk = `nok-${newObjectId()}`;
      const tsOk = String(Date.now());
      const sigOk = kp.signHttp('POST', '/groups/direct', nOk, okBody, tsOk);

      const okRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nOk,
          'x-timestamp': tsOk,
          'x-signature': sigOk,
        },
        body: okBody,
      });
      assert.equal(okRes.status, 201);
      const okJson: any = await okRes.json();
      assert.equal(okJson.created, true);
      assert.equal(okJson.group._id, groupId);
      assert.equal(okJson.groupSecret, 'http-direct-secret');
      assert.ok(okJson.claimToken);
      assert.equal(groupCreateCount, 1);

      // Replay with exact same nonce + payload: the response carried secrets (groupSecret/claimToken),
      // which are never cached, so it is 409 replay_unavailable and Group.create is NOT called again.
      await waitFor(10);
      const replayRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nOk,
          'x-timestamp': tsOk,
          'x-signature': sigOk,
        },
        body: okBody,
      });
      assert.equal(replayRes.status, 409);
      const replayJson: any = await replayRes.json();
      assert.equal(replayJson.reason, 'replay_unavailable');
      assert.equal(JSON.stringify(replayJson).includes(okJson.claimToken), false);
      assert.equal(groupCreateCount, 1);

      // Reusing same nonce with a different friendId -> 409
      const diffBody = JSON.stringify({ friendId: newObjectId() });
      const sigDiff = kp.signHttp('POST', '/groups/direct', nOk, diffBody, tsOk);
      const diffRes = await fetch(`${baseUrl}/groups/direct`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nOk,
          'x-timestamp': tsOk,
          'x-signature': sigDiff,
        },
        body: diffBody,
      });
      assert.equal(diffRes.status, 409);

      // 5. HTTP POST /groups requires account auth, trusted device, and idempotency
      const unauthGroupRes = await fetch(`${baseUrl}/groups`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Trip', members: [{ name: 'Bob', email: 'bob@example.com' }] }),
      });
      assert.equal(unauthGroupRes.status, 401);

      t.mock.method(Person, 'findById', () =>
        createQueryMock({ _id: meId, name: 'Alice', email: 'alice@example.com', publicKeys: [] })
      );
      t.mock.method(Group, 'find', () => createQueryMock([{ _id: newObjectId() }]));
      t.mock.method(Balance, 'find', () =>
        createQueryMock([
          { publicKeys: [{ kid: untrustedKp.kid, jwk: untrustedKp.publicKeyJwk, trustedForAccount: false }] },
        ])
      );
      const grpBody = JSON.stringify({ name: 'Trip', category: 'trip', members: [{ name: 'Bob', email: 'bob@example.com' }] });
      const nGrpUntrusted = `ngu-${newObjectId()}`;
      const tsGrpUntrusted = String(Date.now());
      const sigGrpUntrusted = untrustedKp.signHttp('POST', '/groups', nGrpUntrusted, grpBody, tsGrpUntrusted);
      const untrustedGrpRes = await fetch(`${baseUrl}/groups`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': meId,
          'x-nonce': nGrpUntrusted,
          'x-timestamp': tsGrpUntrusted,
          'x-signature': sigGrpUntrusted,
        },
        body: grpBody,
      });
      assert.equal(untrustedGrpRes.status, 403);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('addMember, joinGroup, completeDeviceLink, and revokeMyDevice roll back and suppress WS events on tx abort', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);

    const groupId = newObjectId();
    const ownerId = newObjectId();
    const linkMemberId = newObjectId();
    const kpOwner = generateTestKeyPair();
    const kpLink = generateTestKeyPair();
    const kpJoin = generateTestKeyPair();

    db.collections.persons.push(
      { _id: ownerId, name: 'Owner', email: 'owner@tx.test', publicKeys: [{ kid: kpOwner.kid, jwk: kpOwner.publicKeyJwk, label: 'Owner' }] },
      { _id: linkMemberId, name: 'Linker', email: 'linker@tx.test', publicKeys: [] }
    );
    db.collections.groups.push({
      _id: groupId,
      name: 'Rollback Group',
      owner: ownerId,
      members: [ownerId, linkMemberId],
      groupSecret: 'sec-rb',
    });
    db.collections.balances.push(
      {
        _id: newObjectId(),
        person: ownerId,
        group: groupId,
        amount: 0,
        amountPaise: 0,
        publicKeys: [{ kid: kpOwner.kid, jwk: kpOwner.publicKeyJwk, label: 'Owner', trustedForAccount: true }],
      },
      {
        _id: newObjectId(),
        person: linkMemberId,
        group: groupId,
        amount: 0,
        amountPaise: 0,
        deviceLinkToken: 'link-tok-rb-123456',
        deviceLinkExpiresAt: new Date(Date.now() + 60_000),
        deviceLinkTrusted: true,
        publicKeys: [],
      }
    );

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

    // 1. addMember fails at Balance.create -> Group.members rolled back & zero WS events
    let failBalanceCreate = true;
    const origBalCreate = Balance.create;
    t.mock.method(Balance, 'create', async (...args: any[]) => {
      if (failBalanceCreate) throw new Error('Simulated Balance.create failure');
      return (origBalCreate as any).apply(Balance, args);
    });
    await assert.rejects(
      () => addMember(groupId, { name: 'Newbie', email: 'newbie@tx.test' } as any),
      /Simulated Balance\.create failure/
    );
    assert.equal(db.collections.groups[0].members.length, 2);
    assert.equal(invEvents.length, 0);

    // 2. joinGroup fails at Balance.create -> Group.members rolled back & zero WS events
    await assert.rejects(
      () => joinGroup(groupId, { name: 'Joiner', email: 'joiner@tx.test', publicKeyJwk: kpJoin.publicKeyJwk }),
      /Simulated Balance\.create failure/
    );
    assert.equal(db.collections.groups[0].members.length, 2);
    assert.equal(invEvents.length, 0);
    failBalanceCreate = false;

    // 3. completeDeviceLink fails at Person.updateOne -> Balance.deviceLinkToken & publicKeys rolled back
    let failPersonUpdateOne = true;
    const origPersonUpdateOne = Person.updateOne;
    t.mock.method(Person, 'updateOne', async (...args: any[]) => {
      if (failPersonUpdateOne) throw new Error('Simulated Person.updateOne failure');
      return (origPersonUpdateOne as any).apply(Person, args);
    });
    await assert.rejects(
      () => completeDeviceLink(groupId, 'link-tok-rb-123456', kpLink.publicKeyJwk, 'Phone'),
      /Simulated Person\.updateOne failure/
    );
    const linkBal = db.collections.balances.find((b) => b.person === linkMemberId);
    assert.equal(linkBal.deviceLinkToken, 'link-tok-rb-123456');
    assert.equal(linkBal.publicKeys.length, 0);
    assert.equal(invEvents.length, 0);

    // 4. revokeMyDevice fails at Person.updateOne -> Balance.publicKeys rolled back & zero WS events
    await assert.rejects(
      () => revokeMyDevice(groupId, ownerId, kpOwner.kid),
      /Simulated Person\.updateOne failure/
    );
    failPersonUpdateOne = false;
    const ownerBal = db.collections.balances.find((b) => b.person === ownerId);
    assert.equal(ownerBal.publicKeys.length, 1);
    assert.equal(db.collections.deviceAuthRequests.length, 0);
    assert.equal(revokedEvents.length, 0);
    assert.equal(invEvents.length, 0);
  });

  it('Wave C: HTTP PATCH /groups/:id, POST /groups/:id/leave, and PATCH /groups/:id/archive enforce guards, secret rotation, and read-only archiving', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);

    const invEvents: any[] = [];
    const kickedEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });
    t.mock.method(wsMod, 'notifyGroupKicked', (pid: string, gid: string) => {
      kickedEvents.push({ pid, gid });
      return true;
    });

    const ownerId = newObjectId();
    const bobId = newObjectId();
    const carolId = newObjectId();
    const groupId = newObjectId();
    const directGroupId = newObjectId();

    const kpOwner = generateTestKeyPair();
    const kpBob = generateTestKeyPair();

    db.collections.persons.push(
      { _id: ownerId, name: 'Alice', email: 'alice@grp.test', upiId: 'alice@okicici', publicKeys: [{ kid: kpOwner.kid, jwk: kpOwner.publicKeyJwk }] },
      { _id: bobId, name: 'Bob', email: 'bob@grp.test', publicKeys: [{ kid: kpBob.kid, jwk: kpBob.publicKeyJwk }] },
      { _id: carolId, name: 'Carol', email: 'carol@grp.test', publicKeys: [] }
    );
    db.collections.groups.push(
      {
        _id: groupId,
        name: 'Old Name',
        category: 'trip',
        owner: ownerId,
        members: [ownerId, bobId, carolId],
        groupSecret: 'orig-secret-1',
        archivedAt: null,
        archivedBy: null,
      },
      {
        _id: directGroupId,
        name: 'Alice & Bob',
        category: 'default',
        owner: ownerId,
        members: [ownerId, bobId],
        directPairKey: [ownerId, bobId].sort().join(':'),
        groupSecret: 'direct-sec-1',
      }
    );
    db.collections.balances.push(
      {
        _id: newObjectId(),
        person: ownerId,
        group: groupId,
        amount: 10,
        amountPaise: 1000,
        publicKeys: [{ kid: kpOwner.kid, jwk: kpOwner.publicKeyJwk, trustedForAccount: true }],
      },
      {
        _id: newObjectId(),
        person: bobId,
        group: groupId,
        amount: -10,
        amountPaise: -1000,
        publicKeys: [{ kid: kpBob.kid, jwk: kpBob.publicKeyJwk, trustedForAccount: true }],
      },
      {
        _id: newObjectId(),
        person: carolId,
        group: groupId,
        amount: 0,
        amountPaise: 0,
        publicKeys: [],
      },
      {
        _id: newObjectId(),
        person: ownerId,
        group: directGroupId,
        amount: 0,
        amountPaise: 0,
        publicKeys: [{ kid: kpOwner.kid, jwk: kpOwner.publicKeyJwk, trustedForAccount: true }],
      },
      {
        _id: newObjectId(),
        person: bobId,
        group: directGroupId,
        amount: 0,
        amountPaise: 0,
        publicKeys: [{ kid: kpBob.kid, jwk: kpBob.publicKeyJwk, trustedForAccount: true }],
      }
    );

    const app = express();
    app.use(
      express.json({
        verify: (req: any, _res, buf) => {
          req.rawBody = buf;
        },
      })
    );
    app.use('/groups', groupRouter);

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. PATCH /groups/:id: non-owner gets 403, empty payload gets 400, direct group gets 400, owner succeeds (200)
      const editBody = JSON.stringify({ name: 'New Trip Name', category: 'vacation' });
      const nBobEdit = `nbe-${newObjectId()}`;
      const tsBobEdit = String(Date.now());
      const resBobEdit = await fetch(`${baseUrl}/groups/${groupId}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': bobId,
          'x-nonce': nBobEdit,
          'x-timestamp': tsBobEdit,
          'x-signature': kpBob.signHttp('PATCH', `/groups/${groupId}`, nBobEdit, editBody, tsBobEdit),
        },
        body: editBody,
      });
      assert.equal(resBobEdit.status, 403);

      const emptyEditBody = JSON.stringify({});
      const nEmpty = `ne-${newObjectId()}`;
      const tsEmpty = String(Date.now());
      const resEmpty = await fetch(`${baseUrl}/groups/${groupId}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': ownerId,
          'x-nonce': nEmpty,
          'x-timestamp': tsEmpty,
          'x-signature': kpOwner.signHttp('PATCH', `/groups/${groupId}`, nEmpty, emptyEditBody, tsEmpty),
        },
        body: emptyEditBody,
      });
      assert.equal(resEmpty.status, 400);

      await assert.rejects(
        () => updateGroup(directGroupId, ownerId, { name: 'Rename Direct' }),
        /Direct friend groups/
      );

      const nOwnerEdit = `noe-${newObjectId()}`;
      const tsOwnerEdit = String(Date.now());
      const resOwnerEdit = await fetch(`${baseUrl}/groups/${groupId}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': ownerId,
          'x-nonce': nOwnerEdit,
          'x-timestamp': tsOwnerEdit,
          'x-signature': kpOwner.signHttp('PATCH', `/groups/${groupId}`, nOwnerEdit, editBody, tsOwnerEdit),
        },
        body: editBody,
      });
      assert.equal(resOwnerEdit.status, 200);
      const editedJson: any = await resOwnerEdit.json();
      assert.equal(editedJson.name, 'New Trip Name');
      assert.equal(editedJson.category, 'vacation');
      assert.equal(editedJson.members[0].upiId, 'alice@okicici');
      assert.equal(editedJson.archivedAt, null);

      // 2. POST /groups/:id/leave: owner rejected (400), direct rejected (400), unsettled Bob rejected (400), settled Bob succeeds (204)
      const nOwnerLeave = `nol-${newObjectId()}`;
      const tsOwnerLeave = String(Date.now());
      const resOwnerLeave = await fetch(`${baseUrl}/groups/${groupId}/leave`, {
        method: 'POST',
        headers: {
          'x-person-id': ownerId,
          'x-nonce': nOwnerLeave,
          'x-timestamp': tsOwnerLeave,
          'x-signature': kpOwner.signHttp('POST', `/groups/${groupId}/leave`, nOwnerLeave, '', tsOwnerLeave),
        },
      });
      assert.equal(resOwnerLeave.status, 400);
      const ownerLeaveJson: any = await resOwnerLeave.json();
      assert.match(ownerLeaveJson.message, /Transfer ownership before leaving, or archive the group/);

      await assert.rejects(() => leaveGroup(directGroupId, bobId), /1:1 ledgers/);

      const nBobLeaveFail = `nblf-${newObjectId()}`;
      const tsBobLeaveFail = String(Date.now());
      const resBobLeaveFail = await fetch(`${baseUrl}/groups/${groupId}/leave`, {
        method: 'POST',
        headers: {
          'x-person-id': bobId,
          'x-nonce': nBobLeaveFail,
          'x-timestamp': tsBobLeaveFail,
          'x-signature': kpBob.signHttp('POST', `/groups/${groupId}/leave`, nBobLeaveFail, '', tsBobLeaveFail),
        },
      });
      assert.equal(resBobLeaveFail.status, 400);

      // Settle Bob's balance -> leave succeeds, groupSecret rotated, keys cleared
      db.collections.balances[1].amount = 0;
      db.collections.balances[1].amountPaise = 0;
      const nBobLeaveOk = `nblo-${newObjectId()}`;
      const tsBobLeaveOk = String(Date.now());
      const resBobLeaveOk = await fetch(`${baseUrl}/groups/${groupId}/leave`, {
        method: 'POST',
        headers: {
          'x-person-id': bobId,
          'x-nonce': nBobLeaveOk,
          'x-timestamp': tsBobLeaveOk,
          'x-signature': kpBob.signHttp('POST', `/groups/${groupId}/leave`, nBobLeaveOk, '', tsBobLeaveOk),
        },
      });
      assert.equal(resBobLeaveOk.status, 204);
      const grpAfterLeave = db.collections.groups.find((g) => g._id === groupId);
      assert.equal(grpAfterLeave.members.includes(bobId), false);
      assert.notEqual(grpAfterLeave.groupSecret, 'orig-secret-1');
      const bobBalAfterLeave = db.collections.balances.find((b) => b.person === bobId && b.group === groupId);
      assert.deepEqual(bobBalAfterLeave.publicKeys, []);
      assert.equal(kickedEvents.some((e) => e.pid === bobId && e.gid === groupId), true);

      // 3. PATCH /groups/:id/archive: owner toggles archive, read-only enforcement on addMember & joinGroup
      await assert.rejects(() => archiveGroup(directGroupId, ownerId, true), /Direct friend groups/);

      const archiveBody = JSON.stringify({ archived: true });
      const nArch = `na-${newObjectId()}`;
      const tsArch = String(Date.now());
      const resArch = await fetch(`${baseUrl}/groups/${groupId}/archive`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': ownerId,
          'x-nonce': nArch,
          'x-timestamp': tsArch,
          'x-signature': kpOwner.signHttp('PATCH', `/groups/${groupId}/archive`, nArch, archiveBody, tsArch),
        },
        body: archiveBody,
      });
      assert.equal(resArch.status, 200);
      const archJson: any = await resArch.json();
      assert.ok(archJson.archivedAt);

      await assert.rejects(
        () => addMember(groupId, { name: 'Dave', email: 'dave@grp.test' } as any),
        /archived/i
      );
      await assert.rejects(
        () =>
          joinGroup(groupId, {
            name: 'Dave',
            email: 'dave@grp.test',
            publicKeyJwk: generateTestKeyPair().publicKeyJwk,
          }),
        /archived/i
      );

      // Unarchive restores write capability
      const unarchived = await archiveGroup(groupId, ownerId, false);
      assert.equal(unarchived.archivedAt, null);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
