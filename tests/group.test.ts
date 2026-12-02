import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import WebSocket from 'ws';
import {
  addMember,
  claimMemberToken,
  completeDeviceLink,
  createDeviceLinkToken,
  createGroup,
  createMemberRecoveryToken,
  getGroupById,
  kickMember,
  listMyDevices,
  revokeMyDevice,
  rotateGroupInviteSecret,
} from '@/services/group';
import {
  addMemberToGroupHandler,
  claimMemberTokenHandler,
  completeDeviceLinkHandler,
  createGroupHandler,
  kickMemberHandler,
  recoverMemberDeviceHandler,
  rotateInviteSecretHandler,
} from '@/controllers/group';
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

  t.mock.method(Group, 'findById', () => createQueryMock({ _id: groupId, groupSecret }));
  t.mock.method(Balance, 'findOne', () =>
    createQueryMock({ group: groupId, person: personId, publicKeys })
  );

  const nonce = `ws-${newObjectId()}`;
  ws.send(
    JSON.stringify({
      type: 'auth_device',
      personId,
      groupId,
      groupSecret,
      nonce,
      signature: kp.signWs(nonce),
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

  it('claimMemberToken sets trustedForAccount=true for first device and false if user has device elsewhere', async (t) => {
    const groupId = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const claimToken = 'c'.repeat(64);

    // 1. First device anywhere -> trustedForAccount: true
    t.mock.method(Balance, 'findOne', () => createQueryMock({ person: personId }));
    t.mock.method(Balance, 'exists', async () => null);
    let pushedEntry1: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      pushedEntry1 = update.$push.publicKeys.$each[0];
      return { person: personId };
    });

    const res1 = await claimMemberToken(groupId, claimToken, kp.publicKeyJwk, 'Laptop');
    assert.equal(res1.personId, personId);
    assert.equal(pushedEntry1.trustedForAccount, true);
    assert.equal(pushedEntry1.kid, kp.kid);

    // 2. Existing verified device in another group -> trustedForAccount: false
    t.mock.method(Balance, 'exists', async () => ({ _id: newObjectId() }));
    let pushedEntry2: any;
    t.mock.method(Balance, 'findOneAndUpdate', async (_filter: any, update: any) => {
      pushedEntry2 = update.$push.publicKeys.$each[0];
      return { person: personId };
    });

    await claimMemberToken(groupId, claimToken, kp.publicKeyJwk, 'Phone');
    assert.equal(pushedEntry2.trustedForAccount, false);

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

    // 6th distinct device with trusted=true shifts oldest out (max 5 cap), propagates trust, and creates revocation
    const kp6 = generateTestKeyPair();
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

  it('revokeMyDevice enforces group-scoped WS check (only revokes WS when key inactive elsewhere)', async (t) => {
    const group1 = newObjectId();
    const group2 = newObjectId();
    const personId = newObjectId();
    const kp = generateTestKeyPair();
    const entry = { kid: kp.kid, label: 'Phone', jwk: kp.publicKeyJwk, trustedForAccount: true };

    const { messages, cleanup } = await connectAuthedWs(t, personId, group1, 'sec-1', kp, [entry]);
    try {
      // Case A: Key is still active in group2 -> WS session should NOT receive device:revoked
      const balDoc1: any = {
        person: personId,
        group: group1,
        publicKeys: [entry],
        publicKeyJwk: null,
        markModified() {},
        async save() {},
      };
      t.mock.method(Balance, 'findOne', async () => balDoc1);
      t.mock.method(Balance, 'find', () =>
        createQueryMock([{ group: group2, publicKeys: [entry], publicKeyJwk: null }])
      );

      await revokeMyDevice(group1, personId, kp.kid);
      await waitFor(40);
      assert.equal(balDoc1.publicKeys.length, 0);
      assert.equal(messages.some((m) => m.type === 'device:revoked'), false);

      // Case B: Key is NOT active in any other group -> WS receives device:revoked
      const balDoc2: any = {
        person: personId,
        group: group1,
        publicKeys: [entry],
        publicKeyJwk: null,
        markModified() {},
        async save() {},
      };
      t.mock.method(Balance, 'findOne', async () => balDoc2);
      t.mock.method(Balance, 'find', () => createQueryMock([]));

      await revokeMyDevice(group1, personId, kp.kid);
      await waitFor(40);
      assert.equal(
        messages.some((m) => m.type === 'device:revoked' && m.kid === kp.kid),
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
        publicKeyJwk: kp.publicKeyJwk,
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
      assert.equal(balDoc.publicKeyJwk, null);
      assert.equal(balDoc.claimToken, null);
      assert.equal(balDoc.deviceLinkToken, null);
      assert.equal(balDoc.deviceLinkExpiresAt, null);

      await waitFor(40);
      assert.equal(
        messages.some((m) => m.type === 'group:kicked' && m.groupId === groupId),
        true
      );
    } finally {
      await cleanup();
    }
  });

  it('rotateGroupInviteSecret and listMyDevices behave as intended', async (t) => {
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

    t.mock.method(Group, 'findByIdAndUpdate', () =>
      createQueryMock({ _id: groupId, groupSecret: 'rotated-uuid' })
    );
    const newSecret = await rotateGroupInviteSecret(groupId, ownerId);
    assert.equal(newSecret, 'rotated-uuid');

    t.mock.method(Balance, 'findOne', () =>
      createQueryMock({
        publicKeys: [{ kid: kp.kid, label: 'My Laptop', addedAt: '2026-01-01T00:00:00Z', jwk: kp.publicKeyJwk }],
        publicKeyJwk: kp.publicKeyJwk,
      })
    );
    const devices = await listMyDevices(groupId, ownerId);
    assert.equal(devices.length, 2);
    assert.equal(devices[0].kid, kp.kid);
    assert.equal(devices[1].label, 'Legacy device');
  });
});
