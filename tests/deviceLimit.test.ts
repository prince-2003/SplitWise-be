import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import mongoose from 'mongoose';
import type { z } from 'zod';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { seedEmailProof } from './helpers/emailProof';
import { createMockReq, createMockRes, generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { respondToDeviceApprovalHandler } from '@/controllers/deviceAuth';
import { authenticateAccountDevice, authenticateGroupDevice } from '@/middleware/auth/deviceSignature';
import {
  accountLinkCompleteSchema,
  completeDeviceLinkSchema,
  deviceChoiceOf,
  respondDeviceApprovalSchema,
} from '@/middleware/validate';
import { passkeyLoginVerifySchema } from '@/routers/passkey';
import { recoverWithCodeSchema } from '@/routers/recoveryCodes';
import { completeAccountLink, createAccountLink } from '@/services/deviceAuth/accountLinks';
import { completeTrustedDeviceRecovery } from '@/services/deviceAuth/approvals';
import { revokeAccountDevice } from '@/services/deviceAuth/devices';
import { completeDeviceLink, createDeviceLinkToken } from '@/services/group/devices';
import { mergeBalanceDeviceEntries } from '@/services/group/directGroup';
import { webauthnAdapter } from '@/services/passkey/config';
import { verifyPasskeyLogin } from '@/services/passkey';
import { hashRecoveryCode, recoverWithCode } from '@/services/recoveryCodes';

const DAY = 24 * 60 * 60 * 1000;
const daysAgo = (n: number) => new Date(Date.now() - n * DAY);

/** An account with `count` devices in one group. Device 0 is the oldest one but was used today; device 2 was used longest ago. */
function setup(t: any, count = 5) {
  const db = new InMemoryMongoStore();
  db.install(t);
  const original = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
  Object.defineProperty(mongoose.connection, 'readyState', { value: 1, configurable: true });
  t.after(() => {
    if (original) Object.defineProperty(mongoose.connection, 'readyState', original);
    else delete (mongoose.connection as any).readyState;
  });

  const personId = newObjectId();
  const groupId = newObjectId();
  const devices = Array.from({ length: count }, () => generateTestKeyPair());
  const lastUsed = [daysAgo(0), undefined, daysAgo(90), daysAgo(3), daysAgo(2)];
  const keys = devices.map((kp, i) => ({
    kid: kp.kid,
    jwk: kp.publicKeyJwk,
    label: `Device ${i}`,
    addedAt: daysAgo(100 - i * 20).toISOString(),
    ...(lastUsed[i] ? { lastUsedAt: lastUsed[i] } : {}),
  }));
  db.collections.persons.push({
    _id: personId,
    name: 'Alice',
    email: 'alice@example.com',
    emailVerifiedAt: new Date(),
    publicKeys: keys,
    pushSubscriptions: [{ endpoint: 'https://push.example/2', kid: devices[2]?.kid }],
  });
  db.collections.groups.push({ _id: groupId, name: 'Trip', members: [personId], groupSecret: 'secret' });
  db.collections.balances.push({
    _id: newObjectId(),
    person: personId,
    group: groupId,
    publicKeys: keys.map(({ kid, jwk, label, addedAt }) => ({ kid, jwk, label, addedAt, trustedForAccount: true })),
  });
  const person = () => db.collections.persons[0];
  const balance = () => db.collections.balances[0];
  return {
    db,
    personId,
    groupId,
    devices,
    person,
    balance,
    personKids: () => person().publicKeys.map((k: any) => k.kid),
    groupKids: () => balance().publicKeys.map((k: any) => k.kid),
    revocations: () => db.collections.deviceAuthRequests.filter((r) => r.kind === 'revocation'),
  };
}

type Ctx = ReturnType<typeof setup>;

function pendingApproval(ctx: Ctx, code = '123456') {
  const kp = generateTestKeyPair();
  const requestId = newObjectId();
  ctx.db.collections.deviceAuthRequests.push({
    _id: requestId,
    person: ctx.personId,
    kind: 'approval',
    code,
    failedCodeAttempts: 0,
    kid: kp.kid,
    publicKeyJwk: kp.publicKeyJwk,
    deviceLabel: 'New phone',
    status: 'pending',
    approvedGroupSecrets: [],
    expiresAt: new Date(Date.now() + 60_000),
  });
  const request = () => ctx.db.collections.deviceAuthRequests.find((r) => r._id === requestId);
  const respond = async (body: Record<string, unknown>, approver = ctx.devices[0]) => {
    const res = createMockRes();
    res.locals.verifiedPersonId = ctx.personId;
    res.locals.verifiedKeyKid = approver.kid;
    res.locals.idempotencyKey = `n-${newObjectId()}`;
    await respondToDeviceApprovalHandler(createMockReq({ method: 'POST', params: { requestId }, body }), res as any);
    return res;
  };
  return { kp, requestId, request, respond };
}

async function signed(kp: TestKeyPair, personId: string, groupId?: string) {
  const nonce = `nonce-${newObjectId()}`;
  const timestamp = String(Date.now());
  const path = groupId ? `/groups/${groupId}/devices` : '/users/me/groups';
  const req = createMockReq({
    path,
    params: groupId ? { groupId } : {},
    headers: {
      'x-person-id': personId,
      'x-nonce': nonce,
      'x-timestamp': timestamp,
      'x-key-id': kp.kid,
      'x-signature': kp.signHttp('GET', path, nonce, '', timestamp),
    },
  });
  // Unique per call so the shared signature-failure limiter never kicks in.
  req.ip = `10.0.0.${nonce}`;
  const res = createMockRes();
  let nextCalled = false;
  await (groupId ? authenticateGroupDevice : authenticateAccountDevice)(req, res as any, () => {
    nextCalled = true;
  });
  await waitFor(5);
  return { res, nextCalled };
}

describe('device last-used time', () => {
  it('is written at most once an hour per device, from account and group requests', async (t) => {
    const ctx = setup(t);
    const kp = ctx.devices[1];
    const Person = mongoose.model('Person');
    const writes = () => (Person.updateOne as any).mock.callCount();

    assert.equal((await signed(kp, ctx.personId, ctx.groupId)).nextCalled, true);
    const stamped = ctx.person().publicKeys[1].lastUsedAt;
    assert.ok(Date.now() - new Date(stamped).getTime() < 5000);
    assert.equal(ctx.person().publicKeys[3].lastUsedAt.getTime() < Date.now() - DAY, true);
    assert.equal(writes(), 1);

    assert.equal((await signed(kp, ctx.personId)).nextCalled, true);
    assert.equal(writes(), 1);
    assert.equal(new Date(ctx.person().publicKeys[1].lastUsedAt).getTime(), new Date(stamped).getTime());

    // An hour later the device is stamped again, so a device in constant use reads as recent.
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 61 * 60 * 1000 });
    await signed(kp, ctx.personId);
    assert.ok(new Date(ctx.person().publicKeys[1].lastUsedAt).getTime() > new Date(stamped).getTime());
    t.mock.timers.reset();

    // A device already stamped recently (e.g. by the process that ran before a restart) is not rewritten.
    const before = ctx.person().publicKeys[0].lastUsedAt.getTime();
    await signed(ctx.devices[0], ctx.personId);
    assert.equal(ctx.person().publicKeys[0].lastUsedAt.getTime(), before);
  });
});

describe('approving a sixth device', () => {
  it('schema accepts removeKid only when approving', () => {
    const removeKid = 'a'.repeat(16);
    const ok = respondDeviceApprovalSchema.safeParse({ action: 'approve', code: '123456', removeKid });
    assert.equal(ok.success && ok.data.removeKid, removeKid);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'approve', code: '123456', removeKid: 'x' }).success, false);
    assert.equal(respondDeviceApprovalSchema.safeParse({ action: 'deny', removeKid }).success, false);
  });

  it('asks which device to remove only after the correct code, and removes nothing until then', async (t) => {
    const ctx = setup(t);
    const { respond, request, kp } = pendingApproval(ctx);

    const wrong = await respond({ action: 'approve', code: '654321', removeKid: ctx.devices[2].kid });
    assert.equal(wrong.statusCode, 400);
    assert.equal(wrong.body.devices, undefined);
    assert.equal(request().failedCodeAttempts, 1);

    const full = await respond({ action: 'approve', code: '123456' });
    assert.equal(full.statusCode, 409);
    assert.equal(full.body.code, 'DEVICE_LIMIT_REACHED');
    // Least recently used first; device 1 was never seen, so it counts from when it was added.
    assert.deepEqual(
      full.body.devices.map((d: any) => d.label),
      ['Device 2', 'Device 1', 'Device 3', 'Device 4']
    );
    assert.deepEqual(Object.keys(full.body.devices[0]).sort(), ['kid', 'label', 'lastUsedAt']);
    assert.equal(request().status, 'pending');
    assert.equal(ctx.personKids().length, 5);
    assert.equal(ctx.revocations().length, 0);

    // Its own device, an unknown device: asked again, nothing changes.
    for (const removeKid of [ctx.devices[0].kid, 'f'.repeat(16)]) {
      const res = await respond({ action: 'approve', code: '123456', removeKid });
      assert.equal(res.statusCode, 409);
    }
    assert.equal(request().status, 'pending');
    assert.equal(ctx.personKids().length, 5);

    const ok = await respond({ action: 'approve', code: '123456', removeKid: ctx.devices[3].kid });
    assert.equal(ok.statusCode, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.removedDevice, 'Device 3');
    assert.equal(request().status, 'approved');
    const expected = [0, 1, 2, 4].map((i) => ctx.devices[i].kid).concat(kp.kid);
    assert.deepEqual(ctx.personKids(), expected);
    assert.deepEqual(ctx.groupKids(), expected);
    assert.deepEqual(
      ctx.revocations().map((r) => [r.kid, r.status, r.reason]),
      [[ctx.devices[3].kid, 'pending', 'max_devices_evicted']]
    );
  });

  it('keeps counting wrong codes across the two steps', async (t) => {
    const ctx = setup(t);
    const { respond, request } = pendingApproval(ctx);
    const wrong = { action: 'approve', code: '654321' };
    for (let i = 0; i < 4; i++) await respond(wrong);
    assert.equal((await respond({ action: 'approve', code: '123456' })).statusCode, 409);
    const last = await respond({ ...wrong, removeKid: ctx.devices[2].kid });
    assert.match(last.body.message, /Too many incorrect codes/);
    assert.equal(request().status, 'denied');
    assert.equal((await respond({ action: 'approve', code: '123456', removeKid: ctx.devices[2].kid })).statusCode, 404);
    assert.equal(ctx.personKids().length, 5);
  });

  it('removes nothing on deny, or when there is room by the time it is confirmed', async (t) => {
    const ctx = setup(t);
    const denied = pendingApproval(ctx);
    await denied.respond({ action: 'deny' });
    assert.equal(ctx.personKids().length, 5);

    await revokeAccountDevice(ctx.personId, ctx.devices[4].kid);
    const { respond } = pendingApproval(ctx);
    const ok = await respond({ action: 'approve', code: '123456', removeKid: ctx.devices[2].kid });
    assert.equal(ok.statusCode, 200);
    assert.equal(ok.body.removedDevice, undefined);
    assert.ok(ctx.personKids().includes(ctx.devices[2].kid));
  });
});

describe('adding a device with nobody there to choose', () => {
  it('passkey and backup-code sign-in remove the least recently used device everywhere and name it', async (t) => {
    const ctx = setup(t);
    // A second group the removed device was in, and one it never reached.
    const second = { ...ctx.balance(), _id: newObjectId(), group: newObjectId() };
    ctx.db.collections.groups.push({ _id: second.group, name: 'Flat', members: [ctx.personId], groupSecret: 's2' });
    ctx.db.collections.balances.push(second);
    const kp = generateTestKeyPair();

    const res = await completeTrustedDeviceRecovery(ctx.personId, kp.publicKeyJwk as any, 'Laptop');

    assert.equal(res.removedDevice, 'Device 2');
    const expected = [0, 1, 3, 4].map((i) => ctx.devices[i].kid).concat(kp.kid);
    assert.deepEqual(ctx.personKids(), expected);
    for (const b of ctx.db.collections.balances) {
      assert.deepEqual(b.publicKeys.map((k: any) => k.kid), expected);
    }
    assert.deepEqual(ctx.person().pushSubscriptions, []);
    assert.equal(ctx.revocations().length, 1);
    assert.ok(ctx.revocations()[0].expiresAt.getTime() > Date.now() + 300 * DAY);
  });

  it('reports nothing when there is room or the device is already registered', async (t) => {
    const ctx = setup(t);
    const again = await completeTrustedDeviceRecovery(ctx.personId, ctx.devices[4].publicKeyJwk as any, 'Laptop');
    assert.equal(again.removedDevice, undefined);
    assert.equal(ctx.personKids().length, 5);
  });

  it('an account link never removes the device that made it', async (t) => {
    const ctx = setup(t);
    const creator = ctx.devices[2];
    const { accountLinkToken } = await createAccountLink(ctx.personId, creator.kid);
    const kp = generateTestKeyPair();
    const res = await completeAccountLink(accountLinkToken, kp.publicKeyJwk as any, 'Laptop');
    assert.equal(res.removedDevice, 'Device 1');
    assert.ok(ctx.personKids().includes(creator.kid));
  });

  it('a trusted group device link follows the account list and never removes its creator', async (t) => {
    const ctx = setup(t);
    const creator = ctx.devices[2];
    const { linkToken } = await createDeviceLinkToken(ctx.groupId, ctx.personId, true, creator.kid);
    const kp = generateTestKeyPair();
    const res = await completeDeviceLink(ctx.groupId, linkToken, kp.publicKeyJwk as any, 'Laptop');
    assert.equal(res.removedDevice, 'Device 1');
    const expected = [0, 2, 3, 4].map((i) => ctx.devices[i].kid).concat(kp.kid);
    assert.deepEqual(ctx.personKids(), expected);
    assert.deepEqual(ctx.groupKids(), expected);
  });
});

describe('signing in on a full account from a client that can show the list', () => {
  type Choice = { mustChoose?: boolean; removeKid?: string };
  interface Route {
    name: string;
    /** Prepares the one-time proof; the returned function presents it. */
    start: (ctx: Ctx, t: any) => Promise<(kp: TestKeyPair, choice?: Choice) => Promise<{ removedDevice?: string }>>;
    /** Presents a wrong proof. */
    wrong: (ctx: Ctx, kp: TestKeyPair, choice: Choice) => Promise<unknown>;
    /** The device that made the link is never offered. */
    creator?: number;
  }

  const seedPasskey = (ctx: Ctx, t: any) => {
    ctx.person().passkeys = [{ credentialId: 'cred', publicKey: Buffer.from('pk'), counter: 1, transports: [] }];
    ctx.db.collections.webauthnChallenges.push({
      _id: newObjectId(),
      challengeId: 'chal',
      challenge: 'c',
      purpose: 'login',
      person: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    t.mock.method(webauthnAdapter, 'verifyAuthenticationResponse', async () => ({
      verified: true,
      authenticationInfo: { newCounter: 2, credentialBackedUp: true },
    }));
  };
  const login = (kp: TestKeyPair, choice: Choice = {}, challengeId = 'chal') =>
    verifyPasskeyLogin({ challengeId, assertion: { id: 'cred' } as any, publicKeyJwk: kp.publicKeyJwk as any }, undefined, choice);

  const routes: Route[] = [
    {
      name: 'passkey',
      start: async (ctx, t) => {
        seedPasskey(ctx, t);
        return login;
      },
      wrong: (_ctx, kp, choice) => login(kp, choice, 'other'),
    },
    {
      name: 'backup code',
      start: async (ctx) => {
        ctx.person().recoveryCodes = [{ codeHash: hashRecoveryCode('ABCDEFGHJKMN'), usedAt: null }];
        return (kp, choice) =>
          recoverWithCode({ email: 'alice@example.com', code: 'ABCD-EFGH-JKMN', publicKeyJwk: kp.publicKeyJwk as any }, choice);
      },
      wrong: (_ctx, kp, choice) =>
        recoverWithCode({ email: 'alice@example.com', code: 'NNNN-NNNN-NNNN', publicKeyJwk: kp.publicKeyJwk as any }, choice),
    },
    {
      name: 'account link',
      creator: 2,
      start: async (ctx) => {
        const { accountLinkToken } = await createAccountLink(ctx.personId, ctx.devices[2].kid);
        return (kp, choice) => completeAccountLink(accountLinkToken, kp.publicKeyJwk as any, 'Laptop', choice);
      },
      wrong: (_ctx, kp, choice) => completeAccountLink('nope-nope-nope-nope', kp.publicKeyJwk as any, 'Laptop', choice),
    },
    {
      name: 'device link',
      creator: 2,
      start: async (ctx) => {
        const { linkToken } = await createDeviceLinkToken(ctx.groupId, ctx.personId, true, ctx.devices[2].kid);
        return (kp, choice) => completeDeviceLink(ctx.groupId, linkToken, kp.publicKeyJwk as any, 'Laptop', choice);
      },
      wrong: (ctx, kp, choice) => completeDeviceLink(ctx.groupId, 'nope-nope-nope-nope', kp.publicKeyJwk as any, 'Laptop', choice),
    },
  ];

  for (const route of routes) {
    it(`${route.name}: nothing goes until a device is chosen, and the proof survives the question`, async (t) => {
      const ctx = setup(t);
      const present = await route.start(ctx, t);
      const kp = generateTestKeyPair();
      const before = ctx.personKids();
      const offered = [2, 1, 3, 4, 0].filter((i) => i !== route.creator);

      // A wrong proof never reveals the list.
      await assert.rejects(route.wrong(ctx, kp, { mustChoose: true }), (err: any) => {
        assert.notEqual(err.statusCode, 409);
        assert.equal(err.details?.devices, undefined);
        return true;
      });

      const unknown = 'f'.repeat(16);
      const creatorKid = route.creator === undefined ? unknown : ctx.devices[route.creator].kid;
      for (const removeKid of [undefined, unknown, creatorKid]) {
        await assert.rejects(present(kp, { mustChoose: true, removeKid }), (err: any) => {
          assert.equal(err.statusCode, 409);
          assert.equal(err.details.code, 'DEVICE_LIMIT_REACHED');
          assert.deepEqual(err.details.devices.map((d: any) => d.label), offered.map((i) => `Device ${i}`));
          return true;
        });
      }
      assert.deepEqual(ctx.personKids(), before);
      assert.deepEqual(ctx.groupKids(), before);
      assert.equal(ctx.revocations().length, 0);

      const ok = await present(kp, { mustChoose: true, removeKid: ctx.devices[4].kid });
      assert.equal(ok.removedDevice, 'Device 4');
      assert.deepEqual(ctx.personKids(), [0, 1, 2, 3].map((i) => ctx.devices[i].kid).concat(kp.kid));
      assert.equal(ctx.revocations().length, 1);

      // One use: the same proof signs nobody else in.
      await assert.rejects(present(generateTestKeyPair(), { mustChoose: true, removeKid: ctx.devices[0].kid }));
      assert.equal(ctx.personKids().length, 5);
      assert.equal(ctx.revocations().length, 1);
    });

    it(`${route.name}: a client that cannot show the list still gets in, least recently used out`, async (t) => {
      const ctx = setup(t);
      const present = await route.start(ctx, t);
      const ok = await present(generateTestKeyPair());
      assert.equal(ok.removedDevice, route.creator === 2 ? 'Device 1' : 'Device 2');
      assert.equal(ctx.personKids().length, 5);
    });
  }

  it('a passkey assertion that is waiting for a choice works only for the device that presented it', async (t) => {
    const ctx = setup(t);
    seedPasskey(ctx, t);
    const kp = generateTestKeyPair();
    await assert.rejects(login(kp, { mustChoose: true }), { statusCode: 409 });
    await assert.rejects(login(generateTestKeyPair(), { mustChoose: true, removeKid: ctx.devices[1].kid }), { statusCode: 400 });
    assert.equal(ctx.personKids().length, 5);
    assert.equal((await login(kp, { mustChoose: true, removeKid: ctx.devices[1].kid })).removedDevice, 'Device 1');
  });

  it('a link that expires while choosing removes nothing', async (t) => {
    const ctx = setup(t);
    const { accountLinkToken } = await createAccountLink(ctx.personId, ctx.devices[2].kid);
    const kp = generateTestKeyPair();
    await assert.rejects(completeAccountLink(accountLinkToken, kp.publicKeyJwk as any, 'Laptop', { mustChoose: true }), { statusCode: 409 });
    ctx.db.collections.deviceAuthRequests[0].expiresAt = new Date(Date.now() - 1);
    await assert.rejects(
      completeAccountLink(accountLinkToken, kp.publicKeyJwk as any, 'Laptop', { mustChoose: true, removeKid: ctx.devices[1].kid }),
      { statusCode: 400 }
    );
    assert.equal(ctx.personKids().length, 5);
  });

  it('every route accepts the choice, and reads its absence as an older client', () => {
    const jwk = generateTestKeyPair().publicKeyJwk;
    const bodies: [z.ZodType, object][] = [
      [accountLinkCompleteSchema, { accountLinkToken: 'a'.repeat(20) }],
      [completeDeviceLinkSchema, { linkToken: 'a'.repeat(20) }],
      [recoverWithCodeSchema, { email: 'a@b.co', code: 'x' }],
      [passkeyLoginVerifySchema, { challengeId: 'c', assertion: { id: 'a', rawId: 'a', type: 'public-key', response: { clientDataJSON: 'a', authenticatorData: 'a', signature: 'a' } } }],
    ];
    for (const [schema, body] of bodies) {
      const base = { ...body, publicKeyJwk: jwk };
      const ok = schema.safeParse({ ...base, canChooseDevice: true, removeKid: 'a'.repeat(16) });
      assert.deepEqual(ok.success && deviceChoiceOf(ok.data as any), { mustChoose: true, removeKid: 'a'.repeat(16) });
      const old = schema.safeParse(base);
      assert.deepEqual(old.success && deviceChoiceOf(old.data as any), { mustChoose: false, removeKid: undefined });
      assert.equal(schema.safeParse({ ...base, removeKid: 'nope' }).success, false);
    }
  });
});

describe('links stop working when the device that made them is removed', () => {
  const links = {
    account: async (ctx: Ctx) => {
      const { accountLinkToken } = await createAccountLink(ctx.personId, ctx.devices[2].kid);
      return (kp: TestKeyPair, choice = {}) => completeAccountLink(accountLinkToken, kp.publicKeyJwk as any, 'Laptop', choice);
    },
    group: async (ctx: Ctx) => {
      const { linkToken } = await createDeviceLinkToken(ctx.groupId, ctx.personId, true, ctx.devices[2].kid);
      return (kp: TestKeyPair, choice = {}) => completeDeviceLink(ctx.groupId, linkToken, kp.publicKeyJwk as any, 'Laptop', choice);
    },
  };

  for (const [name, start] of Object.entries(links)) {
    it(`${name} link: refused after the device is removed, without showing the device list`, async (t) => {
      const ctx = setup(t);
      const present = await start(ctx);
      await revokeAccountDevice(ctx.personId, ctx.devices[2].kid);
      // Full again, so a usable link would answer with the list.
      const extra = generateTestKeyPair();
      ctx.person().publicKeys.push({ kid: extra.kid, jwk: extra.publicKeyJwk, label: 'Extra' });
      const before = ctx.personKids();
      for (const choice of [{ mustChoose: true }, {}]) {
        await assert.rejects(present(generateTestKeyPair(), choice), (err: any) => {
          assert.ok([400, 403].includes(err.statusCode), String(err.statusCode));
          return true;
        });
      }
      assert.deepEqual(ctx.personKids(), before);
    });
  }

  it('account link: a device known only through a group can still make one', async (t) => {
    const ctx = setup(t, 3);
    ctx.person().publicKeys = ctx.person().publicKeys.slice(0, 2);
    const present = await links.account(ctx);
    const kp = generateTestKeyPair();
    await present(kp);
    assert.ok(ctx.personKids().includes(kp.kid));
  });

  it('group-only link: refused once its creator lost the group', async (t) => {
    const ctx = setup(t, 2);
    const guest = generateTestKeyPair();
    ctx.balance().publicKeys.push({ kid: guest.kid, jwk: guest.publicKeyJwk, label: 'Guest', trustedForAccount: false });
    const make = () => createDeviceLinkToken(ctx.groupId, ctx.personId, false, guest.kid);
    const first = generateTestKeyPair();
    await completeDeviceLink(ctx.groupId, (await make()).linkToken, first.publicKeyJwk as any, 'Laptop');
    assert.ok(ctx.groupKids().includes(first.kid));

    const { linkToken } = await make();
    const keys = ctx.balance().publicKeys;
    keys.splice(keys.findIndex((k: any) => k.kid === guest.kid), 1);
    await assert.rejects(
      completeDeviceLink(ctx.groupId, linkToken, generateTestKeyPair().publicKeyJwk as any, 'Laptop'),
      { statusCode: 403 }
    );
  });
});

describe('group lists follow the account list', () => {
  it('a group-only recovery key never pushes out an account device, only an older group-only key', async (t) => {
    const ctx = setup(t);
    const link = async () => {
      const { linkToken } = await createDeviceLinkToken(ctx.groupId, ctx.personId, false);
      const kp = generateTestKeyPair();
      const res = await completeDeviceLink(
        ctx.groupId, linkToken, kp.publicKeyJwk as any, 'Recovered', {},
        await seedEmailProof(ctx.person().email, 'group_recovery')
      );
      assert.equal(res.removedDevice, undefined);
      return kp.kid;
    };
    const account = ctx.devices.map((d) => d.kid);
    const first = await link();
    assert.deepEqual(ctx.groupKids(), [...account, first]);
    const second = await link();
    assert.deepEqual(ctx.groupKids(), [...account, second]);
    assert.deepEqual(ctx.personKids(), account);
    assert.deepEqual(ctx.revocations().map((r) => r.kid), [first]);
  });

  it('a direct group merge drops old non-account keys, not account devices', async (t) => {
    const ctx = setup(t);
    const stale = generateTestKeyPair();
    const entries = ctx.person().publicKeys;
    ctx.balance().publicKeys = [entries[0], { kid: stale.kid, jwk: stale.publicKeyJwk }, ...entries.slice(1, 4)];
    await mergeBalanceDeviceEntries(ctx.balance(), entries);
    assert.deepEqual([...ctx.groupKids()].sort(), ctx.devices.map((d) => d.kid).sort());
  });
});

describe('a removed device is told why', () => {
  it('403 answers carry the reason of the revocation, for account and group requests', async (t) => {
    const ctx = setup(t);
    await completeTrustedDeviceRecovery(ctx.personId, generateTestKeyPair().publicKeyJwk as any, 'Laptop');
    // Acknowledged over WebSocket by another tab: the HTTP answer still explains it.
    ctx.revocations()[0].status = 'completed';
    const removed = ctx.devices[2];

    const account = await signed(removed, ctx.personId);
    assert.equal(account.res.statusCode, 403);
    assert.equal(account.res.body.code, 'DEVICE_REVOKED');
    assert.equal(account.res.body.reason, 'max_devices_evicted');

    const group = await signed(removed, ctx.personId, ctx.groupId);
    assert.equal(group.res.statusCode, 403);
    assert.equal(group.res.body.code, 'INVALID_SIGNATURE');
    assert.equal(group.res.body.reason, 'max_devices_evicted');

    await revokeAccountDevice(ctx.personId, ctx.devices[3].kid);
    const manual = await signed(ctx.devices[3], ctx.personId);
    assert.equal(manual.res.body.reason, 'account_device_revoked');

    // Without a reason a client treats the key as lost, not removed: so every removal has one, for a year.
    const record = ctx.revocations().find((r) => r.kid === ctx.devices[3].kid)!;
    assert.ok(new Date(record.expiresAt).getTime() > Date.now() + 360 * 24 * 60 * 60 * 1000);
    delete record.reason;
    assert.equal((await signed(ctx.devices[3], ctx.personId)).res.body.reason, 'revoked');
    assert.equal((await signed(generateTestKeyPair(), ctx.personId)).res.body.reason, undefined);
  });

  it('gives no reason to a device that is registered again', async (t) => {
    const ctx = setup(t);
    const kp = ctx.devices[2];
    await completeTrustedDeviceRecovery(ctx.personId, generateTestKeyPair().publicKeyJwk as any, 'Laptop');
    await completeTrustedDeviceRecovery(ctx.personId, kp.publicKeyJwk as any, 'Back again');
    ctx.balance().publicKeys = ctx.balance().publicKeys.filter((k: any) => k.kid !== kp.kid);
    const group = await signed(kp, ctx.personId, ctx.groupId);
    assert.equal(group.res.statusCode, 403);
    assert.equal(group.res.body.reason, undefined);
  });
});
