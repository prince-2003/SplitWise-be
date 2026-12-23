import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createPersonHandler, resolveContactHandler } from '@/controllers/user';
import { createMemberRecoveryToken } from '@/services/group';
import { formatSafeGroup } from '@/services/group/shared';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { Person } from '@/models/user';
import { IdempotencyRecord } from '@/models/idempotency';
import { sendErrorResponse } from '@/utils/errors';
import { redactLogText, serializeError } from '@/utils/logger';
import { getCoordinationAdapter } from '@/utils/coordination';
import { deliverMemberRecoveryIssuedLocal, WS_BROADCAST_CHANNEL } from '@/ws/broadcast';
import { groupRoomKey, groupUserSockets, userSockets } from '@/ws/rooms';
import {
  createMockReq,
  createMockRes,
  createQueryMock,
  generateTestKeyPair,
  newObjectId,
} from './helpers/testUtils';

describe('privacy hardening: enumeration, error leakage, recovery-link alerts', () => {
  it('POST /users never returns the stored _id/name/email of an existing account', async (t) => {
    const existingId = newObjectId();
    const kp = generateTestKeyPair();
    t.mock.method(Balance, 'exists', async () => ({ _id: newObjectId() }));
    t.mock.method(Group, 'exists', async () => ({ _id: newObjectId() }));
    t.mock.method(DeviceAuthRequest, 'exists', async () => null);
    t.mock.method(Person, 'findOne', async () => ({
      _id: existingId,
      email: 'victim@example.com',
      name: 'Stored Victim Name',
      publicKeys: [{ kid: 'someone-else' }],
    }));

    // Existing account + new device key (not attached)
    const res = createMockRes();
    await createPersonHandler(
      createMockReq({
        body: { email: 'victim@example.com', name: 'Probe', publicKeyJwk: kp.publicKeyJwk },
      }),
      res as any
    );
    assert.equal(res.statusCode, 201);
    assert.deepEqual(res.body, { keyRegistered: false });
    assert.ok(!JSON.stringify(res.body).includes(existingId));

    // Keyless probe (the old "add friend" path) is equally opaque
    const keyless = createMockRes();
    await createPersonHandler(
      createMockReq({ body: { email: 'victim@example.com', name: 'Probe' } }),
      keyless as any
    );
    assert.equal(keyless.statusCode, 201);
    assert.deepEqual(keyless.body, { keyRegistered: false });

    // A brand-new email without an email proof gets the very same answer (no account is bound and
    // the response does not reveal that the email is unknown).
    let wrote = false;
    t.mock.method(Person, 'findOneAndUpdate', async () => {
      wrote = true;
      return null;
    });
    t.mock.method(Person, 'findOne', async () => null);
    const fresh = createMockRes();
    await createPersonHandler(
      createMockReq({
        body: { email: 'fresh@example.com', name: 'Fresh', publicKeyJwk: kp.publicKeyJwk },
      }),
      fresh as any
    );
    assert.equal(fresh.statusCode, 201);
    assert.deepEqual(fresh.body, { keyRegistered: false });
    assert.equal(wrote, false, 'no placeholder Person is created for an unproven email');
  });

  it('POST /users/me/contacts resolves a friend id for an authenticated caller, echoing only request values', async (t) => {
    const callerId = newObjectId();
    const friendId = newObjectId();
    t.mock.method(Person, 'findOneAndUpdate', async () => ({
      _id: friendId,
      email: 'friend@example.com',
      name: 'Stored Friend Name',
      publicKeys: [],
    }));
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));
    const res = createMockRes();
    res.locals.verifiedPersonId = callerId;
    await resolveContactHandler(
      createMockReq({ body: { email: ' Friend@Example.com ', name: 'My Buddy' } }),
      res as any
    );
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body, { _id: friendId, name: 'My Buddy', email: 'friend@example.com' });
  });

  it('Mongoose ValidationError messages are replaced with a generic "Invalid input."', async (t) => {
    const vErr: any = new Error('Person validation failed: email: secret@example.com is invalid');
    vErr.name = 'ValidationError';

    const res = createMockRes();
    sendErrorResponse(res as any, vErr);
    assert.equal(res.statusCode, 400);
    assert.deepEqual(res.body, { message: 'Invalid input.' });

    t.mock.method(Person, 'findOne', async () => {
      throw vErr;
    });
    const ctrlRes = createMockRes();
    await createPersonHandler(
      createMockReq({ body: { email: 'bad@example.com', name: 'X' } }),
      ctrlRes as any
    );
    assert.equal(ctrlRes.statusCode, 400);
    assert.deepEqual(ctrlRes.body, { message: 'Invalid input.' });
  });

  it('serializeError redacts emails and long hex/base64 runs from logged messages and stacks', () => {
    const hash = 'a'.repeat(24) + '0123456789abcdef0123456789abcdef0123456789';
    const err: any = new Error(
      `E11000 duplicate key error collection: splitwise.people index: email_1 dup key: { email: "victim@example.com" } pollTokenHash: "${hash}" secret: "dGhpc2lzYXZlcnlsb25nYmFzZTY0c2VjcmV0dmFsdWU="`
    );
    err.code = 11000;
    const out = serializeError(err);
    const text = JSON.stringify(out);
    assert.ok(!text.includes('victim@example.com'));
    assert.ok(!text.includes(hash));
    assert.ok(!text.includes('dGhpc2lzYXZlcnlsb25nYmFzZTY0c2VjcmV0dmFsdWU'));
    assert.match(String(out.message), /E11000 duplicate key error/);
    assert.match(String(out.message), /\[EMAIL\]/);
    assert.equal(out.code, 11000);
    // Stack frames are kept intact (only the embedded message is rewritten)
    assert.match(String(out.stack), /privacyHardening\.test\.ts/);

    assert.equal(redactLogText('short abc123 ok'), 'short abc123 ok');
  });

  it('owner-issued member recovery link alerts the member (WS event to trusted sockets + safe push)', async (t) => {
    const groupId = newObjectId();
    const ownerId = newObjectId();
    const memberId = newObjectId();
    t.mock.method(Group, 'findById', () =>
      createQueryMock({ _id: groupId, name: 'Goa Trip', owner: ownerId, members: [ownerId, memberId] })
    );
    t.mock.method(Person, 'findById', (id: string) =>
      createQueryMock(
        id === ownerId
          ? { _id: ownerId, name: 'Olivia Owner' }
          : { _id: memberId, name: 'Member', email: 'm@example.com', pushSubscriptions: [] }
      )
    );
    t.mock.method(Balance, 'findOneAndUpdate', async () => ({ _id: newObjectId() }));

    const published: any[] = [];
    t.mock.method(getCoordinationAdapter(), 'publish', async (channel: string, event: any) => {
      if (channel === WS_BROADCAST_CHANNEL) published.push(event);
    });

    const res = await createMemberRecoveryToken(groupId, ownerId, memberId);
    assert.ok(res.linkToken);
    const alert = published.find((e) => e.kind === 'member_recovery_issued');
    assert.ok(alert, 'member_recovery_issued must be broadcast');
    assert.equal(alert.personId, memberId);
    assert.deepEqual(alert.event, {
      groupId,
      groupName: 'Goa Trip',
      issuedByName: 'Olivia Owner',
    });
    assert.ok(!JSON.stringify(alert).includes(res.linkToken), 'never broadcast the link token');
  });

  it('group:member_recovery_issued is delivered only to the member trusted sockets', () => {
    const memberId = newObjectId();
    const groupId = newObjectId();
    const mk = (trustedForAccount?: boolean) => {
      const sent: any[] = [];
      return { readyState: 1, trustedForAccount, send: (raw: string) => sent.push(JSON.parse(raw)), sent } as any;
    };
    const trusted = mk(true);
    const untrusted = mk(false);
    const groupSock = mk(undefined);
    userSockets.set(memberId, new Set([trusted, untrusted]));
    groupUserSockets.set(groupRoomKey(groupId, memberId), new Set([groupSock, trusted]));
    try {
      const hit = deliverMemberRecoveryIssuedLocal(memberId, {
        groupId,
        groupName: 'Goa Trip',
        issuedByName: 'Olivia',
      });
      assert.equal(hit, true);
      assert.deepEqual(trusted.sent, [
        { type: 'group:member_recovery_issued', groupId, groupName: 'Goa Trip', issuedByName: 'Olivia' },
      ]);
      assert.equal(groupSock.sent.length, 1);
      assert.equal(untrusted.sent.length, 0);
    } finally {
      userSockets.delete(memberId);
      groupUserSockets.delete(groupRoomKey(groupId, memberId));
    }
  });
});

describe('group member serialization', () => {
  it('flags deleted accounts and never exposes member emails', () => {
    const safe = formatSafeGroup({
      _id: 'g1',
      name: 'Trip',
      members: [
        { _id: 'p1', name: 'Asha', email: 'asha@example.com', upiId: null },
        { _id: 'p2', name: 'Deleted user', email: 'deleted_p2@deleted.splitr.local' },
      ],
    } as any);
    assert.deepEqual(safe.members, [
      { _id: 'p1', name: 'Asha', upiId: null, deleted: false },
      { _id: 'p2', name: 'Deleted user', deleted: true },
    ]);
    assert.ok(!JSON.stringify(safe).includes('@'));
  });
});
