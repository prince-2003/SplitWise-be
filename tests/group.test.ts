import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import express from 'express';
import mongoose from 'mongoose';
import WebSocket from 'ws';
import groupRouter from '@/routers/group';
import {
  addMember,
  claimMemberToken,
  completeDeviceLink,
  createDeviceLinkToken,
  createGroup,
  createMemberRecoveryToken,
  ensureDirectGroup,
  getGroupById,
  joinGroup,
  kickMember,
  listMyDevices,
  revokeMyDevice,
  rotateGroupInviteSecret,
  transferOwnership,
} from '@/services/group';
import {
  addMemberToGroupHandler,
  claimMemberTokenHandler,
  completeDeviceLinkHandler,
  createGroupHandler,
  ensureDirectGroupHandler,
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
import { initDeviceAuthWs } from '@/ws/deviceAuthWs';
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

  it('addMember and issueOneTimeClaimToken handle new members, kicked member re-addition, and already-keyed members', async (t) => {
    const groupId = newObjectId();
    const aliceId = newObjectId();
    const bobId = newObjectId();

    t.mock.method(Group, 'findById', () =>
      createQueryMock({
        _id: groupId,
        members: [{ _id: aliceId, name: 'Alice', email: 'alice@example.com' }],
      })
    );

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
    t.mock.method(Balance, 'findOne', async () => kickedBalanceDoc);

    const readded = await addMember(groupId, { name: 'Bob', email: 'bob@example.com' } as any);
    assert.ok(readded.claimToken);
    assert.equal(readded.claimToken, savedClaimToken);

    // If Balance already has a registered key, issueOneTimeClaimToken returns null
    t.mock.method(Balance, 'findOne', async () => ({
      person: bobId,
      group: groupId,
      publicKeys: [{ kid: 'abc', jwk: {} }],
      publicKeyJwk: null,
      claimToken: null,
    }));
    const alreadyKeyed = await addMember(groupId, { name: 'Bob', email: 'bob@example.com' } as any);
    assert.equal(alreadyKeyed.claimToken, null);
  });

  it('claimMemberToken sets trustedForAccount=true & syncs Person.publicKeys for first device, and false if user has device elsewhere', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const claimToken = 'c'.repeat(64);
    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });

    // 1. First device anywhere -> trustedForAccount: true & synced to Person.publicKeys
    t.mock.method(Balance, 'findOne', () => createQueryMock({ person: personId }));
    t.mock.method(Person, 'findById', () =>
      createQueryMock({ _id: personId, name: 'Alice', email: 'alice@example.com', publicKeys: [] })
    );
    let personKeysSaved: any[] | null = null;
    t.mock.method(Person, 'updateOne', async (_f: any, u: any) => {
      personKeysSaved = u.$set.publicKeys;
      return {};
    });
    t.mock.method(Balance, 'exists', async () => null);
    let pushedEntry1: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      pushedEntry1 = update.$push.publicKeys.$each[0];
      return { person: personId };
    });

    const res1 = await claimMemberToken(groupId, claimToken, kp.publicKeyJwk, 'Laptop');
    assert.equal(res1.personId, personId);
    assert.equal(res1.trustedForAccount, true);
    assert.equal(res1.person.email, 'alice@example.com');
    assert.equal(pushedEntry1.trustedForAccount, true);
    assert.equal(pushedEntry1.kid, kp.kid);
    assert.equal(personKeysSaved!.length, 1);
    assert.equal(personKeysSaved![0].kid, kp.kid);
    assert.deepEqual(invEvents[0].keys, [
      ['group', groupId, 'devices'],
      ['account', 'devices'],
    ]);

    // 2. Existing verified device in another group -> trustedForAccount: false, Person.publicKeys untouched
    personKeysSaved = null;
    t.mock.method(Balance, 'exists', async () => ({ _id: newObjectId() }));
    let pushedEntry2: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      pushedEntry2 = update.$push.publicKeys.$each[0];
      return { person: personId };
    });

    await claimMemberToken(groupId, claimToken, kp.publicKeyJwk, 'Phone');
    assert.equal(pushedEntry2.trustedForAccount, false);
    assert.equal(personKeysSaved, null);

    // 3. Already claimed / invalid token -> 403 in handler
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
    t.mock.method(Person, 'findOneAndUpdate', async () => ({
      _id: joinerId,
      name: 'Bob',
      email: 'bob@example.com',
      publicKeys: [],
    }));
    t.mock.method(Balance, 'exists', async () => null);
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
    t.mock.method(Balance, 'create', async (doc: any) => {
      createdBal = doc;
      return doc;
    });
    t.mock.method(Person, 'findById', () => createQueryMock({ _id: joinerId, publicKeys: [] }));
    let personKeysUpdated: any[] | null = null;
    t.mock.method(Person, 'updateOne', async (_f: any, u: any) => {
      personKeysUpdated = u.$set.publicKeys;
      return {};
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
    t.mock.method(Balance, 'exists', async () => ({ _id: newObjectId() }));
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
    t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
      revCreated.push(doc);
      return { _id: newObjectId(), ...doc };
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
      // Case A: Key is still active in group2 -> WS session should NOT receive device:revoked, Person.publicKeys untouched
      const balDoc1: any = {
        person: personId,
        group: group1,
        publicKeys: [entry],
        markModified() {},
        async save() {},
      };
      t.mock.method(Balance, 'findOne', async () => balDoc1);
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
      t.mock.method(Balance, 'findOne', async () => balDoc2);
      t.mock.method(Balance, 'find', () => createQueryMock([]));
      t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, publicKeys: [entry] }));
      let revocationRequestCreated = false;
      t.mock.method(DeviceAuthRequest, 'create', async (doc: any) => {
        if (doc?.kind === 'revocation') revocationRequestCreated = true;
        return { _id: newObjectId(), ...doc };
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
      t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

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
      assert.equal(
        messages.some(
          (m) =>
            m.type === 'query:invalidate' &&
            m.keys.some((k: string[]) => k[0] === 'user' && k[1] === targetId && k[2] === 'groups')
        ),
        true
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
    const newSecret = await rotateGroupInviteSecret(groupId, ownerId);
    assert.equal(newSecret, 'rotated-uuid');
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

  it('ensureDirectGroup creates a single 2-member direct group without friend email, reuses it on repeat / legacy match, and handles 11000 race', async (t) => {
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
          ? { _id: meId, name: 'Alice', publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Phone' }] }
          : null
      )
    );
    await assert.rejects(
      () => ensureDirectGroup(meId, friendId),
      /Friend not found/i
    );

    // 3. Creates single 2-member direct group without friend email, pre-authorizes caller key, emits invalidation
    t.mock.method(Person, 'findById', (id: string) =>
      createQueryMock(
        id === meId
          ? { _id: meId, name: 'Alice', publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Phone' }] }
          : { _id: friendId, name: 'Bob', publicKeys: [] }
      )
    );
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

    const createdRes = await ensureDirectGroup(meId, friendId, { kid: kp.kid });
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
      t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async (filter: any, update: any) => {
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
      t.mock.method(Group, 'findOne', () => createQueryMock(null));
      t.mock.method(Group, 'create', async (docs: any[]) => {
        groupCreateCount += 1;
        return [{ _id: groupId, groupSecret: 'http-direct-secret', ...docs[0] }];
      });
      t.mock.method(Balance, 'insertMany', async (docs: any[]) => docs);

      const okBody = JSON.stringify({ friendId });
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

      // Replay with exact same nonce + payload returns cached 201 without calling Group.create again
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
      assert.equal(replayRes.status, 201);
      const replayJson: any = await replayRes.json();
      assert.equal(replayJson.group._id, groupId);
      assert.equal(replayJson.claimToken, okJson.claimToken);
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
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
