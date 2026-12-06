import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import {
  createPerson,
  getMyGroups,
  updatePersonName,
} from '@/services/user';
import {
  createPersonHandler,
  getMyGroupsHandler,
  updateMyNameHandler,
} from '@/controllers/user';
import { Person } from '@/models/user';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Expense } from '@/models/expenses';
import { IdempotencyRecord } from '@/models/idempotency';
import * as wsMod from '@/ws/deviceAuthWs';
import { getExpensesForGroup, getSettlementHistory } from '@/services/expenses';
import { BadRequestError } from '@/utils/errors';
import {
  createMockReq,
  createMockRes,
  createMockSession,
  createQueryMock,
  generateTestKeyPair,
  newObjectId,
  waitFor,
} from './helpers/testUtils';

describe('services/user & controllers/user', () => {
  it('createPerson performs atomic upsert, handles 11000 race, and registers Person.publicKeys[] only when 0 keys exist', async (t) => {
    const personId = newObjectId();
    const kp1 = generateTestKeyPair();
    const kp2 = generateTestKeyPair();

    let capturedArgs: any;
    t.mock.method(Person, 'findOneAndUpdate', async (filter: any, update: any, opts: any) => {
      capturedArgs = { filter, update, opts };
      return { _id: personId, email: filter.email, name: update.$setOnInsert.name, publicKeys: [] };
    });

    const p1 = await createPerson({ email: '  Alice@Example.COM ', name: '  Alice  ' });
    assert.equal(p1.email, 'alice@example.com');
    assert.equal(p1.name, 'Alice');
    assert.deepEqual(capturedArgs.filter, { email: 'alice@example.com' });
    assert.deepEqual(capturedArgs.update, { $setOnInsert: { name: 'Alice', email: 'alice@example.com' } });
    assert.deepEqual(capturedArgs.opts, { upsert: true, new: true });

    // Brand new person with publicKeyJwk -> atomically attaches key in $setOnInsert
    t.mock.method(Balance, 'exists', async () => null);
    t.mock.method(Group, 'exists', async () => null);
    t.mock.method(DeviceAuthRequest, 'exists', async () => null);
    let atomicSetOnInsert: any = null;
    t.mock.method(Person, 'findOneAndUpdate', async (_filter: any, update: any) => {
      atomicSetOnInsert = update.$setOnInsert;
      return {
        _id: personId,
        email: 'alice@example.com',
        name: 'Alice',
        publicKeys: update.$setOnInsert.publicKeys || [],
      };
    });

    const pWithKey = await createPerson({
      email: 'alice@example.com',
      name: 'Alice',
      publicKeyJwk: kp1.publicKeyJwk,
      deviceLabel: 'Laptop',
    });
    assert.equal(atomicSetOnInsert.publicKeys.length, 1);
    assert.equal(pWithKey.publicKeys!.length, 1);
    assert.equal(pWithKey.publicKeys![0].kid, kp1.kid);
    assert.equal(pWithKey.publicKeys![0].label, 'Laptop');

    // Existing empty addFriend person (0 keys, 0 passkeys, 0 recoveryCodes, 0 Balance/Group/DeviceAuth) -> attaches key
    let fallbackFilter: any = null;
    let callIdx = 0;
    t.mock.method(Person, 'findOneAndUpdate', async (filter: any, update: any) => {
      callIdx += 1;
      if (callIdx === 1) {
        return { _id: personId, email: 'friend@example.com', name: 'Friend', publicKeys: [] };
      }
      fallbackFilter = filter;
      return {
        _id: personId,
        email: 'friend@example.com',
        name: 'Friend',
        publicKeys: update.$push.publicKeys.$each,
      };
    });
    const pFriend = await createPerson({
      email: 'friend@example.com',
      name: 'Friend',
      publicKeyJwk: kp1.publicKeyJwk,
      deviceLabel: 'Friend Phone',
    });
    assert.deepEqual(fallbackFilter, {
      _id: personId,
      'publicKeys.0': { $exists: false },
      'passkeys.0': { $exists: false },
      'recoveryCodes.0': { $exists: false },
    });
    assert.equal(pFriend.publicKeys!.length, 1);

    // Existing person who ALREADY has a key in Person.publicKeys -> NEVER adds kp2
    let pushedSecondKey = false;
    t.mock.method(Person, 'findOneAndUpdate', async (_filter: any, update: any) => {
      if (update.$push) pushedSecondKey = true;
      return {
        _id: personId,
        email: 'alice@example.com',
        name: 'Alice',
        publicKeys: [{ kid: kp1.kid, jwk: kp1.publicKeyJwk, label: 'Laptop' }],
      };
    });
    const pExistingPersonKey = await createPerson({
      email: 'alice@example.com',
      name: 'Alice',
      publicKeyJwk: kp2.publicKeyJwk,
    });
    assert.equal(pushedSecondKey, false);
    assert.equal(pExistingPersonKey.publicKeys!.length, 1);

    // Existing pre-invited person with 0 keys in Person.publicKeys but existing Balance/Group -> NEVER adds kp2
    t.mock.method(Person, 'findOneAndUpdate', async (_filter: any, update: any) => {
      if (update.$push) pushedSecondKey = true;
      return { _id: personId, email: 'alice@example.com', name: 'Alice', publicKeys: [] };
    });
    t.mock.method(Balance, 'exists', async () => ({ _id: newObjectId() }));
    await createPerson({
      email: 'alice@example.com',
      name: 'Alice',
      publicKeyJwk: kp2.publicKeyJwk,
    });
    assert.equal(pushedSecondKey, false);

    // Controller returns { _id, name, email, keyRegistered } without leaking publicKeys
    t.mock.method(Balance, 'exists', async () => null);
    t.mock.method(Group, 'exists', async () => null);
    t.mock.method(DeviceAuthRequest, 'exists', async () => null);
    t.mock.method(Person, 'findOneAndUpdate', async (_filter: any, update: any) => ({
      _id: personId,
      email: 'new@example.com',
      name: 'New',
      publicKeys: update.$setOnInsert.publicKeys || [],
    }));
    const reqNew = createMockReq({
      body: { email: 'new@example.com', name: 'New', publicKeyJwk: kp1.publicKeyJwk },
    });
    const resNew = createMockRes();
    await createPersonHandler(reqNew, resNew as any);
    assert.equal(resNew.statusCode, 201);
    assert.equal(resNew.body.keyRegistered, true);
    assert.equal('publicKeys' in resNew.body, false);

    // Simulate E11000 race -> falls back to Person.findOne({ email })
    t.mock.method(Person, 'findOneAndUpdate', async () => {
      const err: any = new Error('E11000');
      err.code = 11000;
      throw err;
    });
    t.mock.method(Person, 'findOne', async () => ({
      _id: personId,
      email: 'alice@example.com',
      name: 'Existing Alice',
    }));

    const pRace = await createPerson({ email: 'alice@example.com', name: 'Alice' });
    assert.equal(pRace.name, 'Alice');

    // Existing account with keyAttached === false masks stored name to input name
    t.mock.method(Balance, 'exists', async () => ({ _id: newObjectId() }));
    t.mock.method(Person, 'findOneAndUpdate', async () => ({
      _id: personId,
      email: 'alice@example.com',
      name: 'Secret Stored Name',
      publicKeys: [],
    }));
    const pMasked = await createPerson({
      email: 'alice@example.com',
      name: 'Probe Name',
      publicKeyJwk: kp2.publicKeyJwk,
    });
    assert.equal(pMasked.name, 'Probe Name');

    // Controller maps ValidationError to 400
    t.mock.method(Person, 'findOneAndUpdate', async () => {
      const err: any = new Error('Email is invalid');
      err.name = 'ValidationError';
      throw err;
    });
    const reqErr = createMockReq({ body: { email: 'bad@x.y', name: 'X' } });
    const resErr = createMockRes();
    await createPersonHandler(reqErr, resErr as any);
    assert.equal(resErr.statusCode, 400);

    // Anti-hijack: existing user with passkeys, recoveryCodes, or prior DeviceAuthRequest history -> key NOT attached
    t.mock.method(Balance, 'exists', async () => null);
    t.mock.method(Group, 'exists', async () => null);
    t.mock.method(DeviceAuthRequest, 'exists', async () => null);
    let hijackPushCalled = false;
    t.mock.method(Person, 'findOneAndUpdate', async (_f: any, update: any) => {
      if (update.$push) hijackPushCalled = true;
      return { _id: personId, email: 'pk@example.com', name: 'A', publicKeys: [], passkeys: [{ credentialId: 'c1' }], recoveryCodes: [] };
    });
    assert.equal((await createPerson({ email: 'pk@example.com', name: 'A', publicKeyJwk: kp2.publicKeyJwk })).publicKeys!.length, 0);
    assert.equal(hijackPushCalled, false);

    t.mock.method(Person, 'findOneAndUpdate', async (_f: any, update: any) => {
      if (update.$push) hijackPushCalled = true;
      return { _id: personId, email: 'rc@example.com', name: 'A', publicKeys: [], passkeys: [], recoveryCodes: [{ codeHash: 'h', usedAt: null }] };
    });
    assert.equal((await createPerson({ email: 'rc@example.com', name: 'A', publicKeyJwk: kp2.publicKeyJwk })).publicKeys!.length, 0);
    assert.equal(hijackPushCalled, false);

    t.mock.method(DeviceAuthRequest, 'exists', async () => ({ _id: newObjectId() }));
    t.mock.method(Person, 'findOneAndUpdate', async (_f: any, update: any) => {
      if (update.$push) hijackPushCalled = true;
      return { _id: personId, email: 'da@example.com', name: 'A', publicKeys: [], passkeys: [], recoveryCodes: [] };
    });
    assert.equal((await createPerson({ email: 'da@example.com', name: 'A', publicKeyJwk: kp2.publicKeyJwk })).publicKeys!.length, 0);
    assert.equal(hijackPushCalled, false);

    // Invalid pagination cursor throws 400 BadRequestError across getMyGroups, getExpensesForGroup, getSettlementHistory
    await assert.rejects(
      () => getMyGroups(personId, { paginated: true, before: 'bad-cursor' }),
      (err: any) => err instanceof BadRequestError && err.statusCode === 400
    );
    await assert.rejects(
      () => getExpensesForGroup(newObjectId(), { paginated: true, before: 'bad-cursor' }),
      (err: any) => err instanceof BadRequestError && err.statusCode === 400
    );
    await assert.rejects(
      () => getSettlementHistory(newObjectId(), { paginated: true, before: 'bad-cursor' }),
      (err: any) => err instanceof BadRequestError && err.statusCode === 400
    );
  });

  it('getMyGroups returns [] when user has no groups, excludes groupSecret, and saves account idempotency', async (t) => {
    const personId = newObjectId();
    let capturedSelect: any;
    t.mock.method(Group, 'find', () => {
      const chain: any = {
        select(s: any) {
          capturedSelect = s;
          return chain;
        },
        populate() {
          return chain;
        },
        lean() {
          return Promise.resolve([]);
        },
      };
      return chain;
    });
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

    const groups = await getMyGroups(personId);
    assert.deepEqual(groups, []);
    assert.equal(capturedSelect, '-groupSecret');

    const req = createMockReq({ params: {} });
    const res = createMockRes();
    res.locals.verifiedPersonId = personId;
    res.locals.idempotencyKey = 'n-my-groups';
    await getMyGroupsHandler(req, res as any);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body, []);
  });

  it('updatePersonName enforces cross-group uniqueness (409), updates when unique (200), and emits query:invalidate', async (t) => {
    const personId = newObjectId();
    const otherId = newObjectId();
    const groupId = newObjectId();

    t.mock.method(Group, 'find', () =>
      createQueryMock([
        {
          _id: groupId,
          name: 'Work Lunch',
          members: [
            { _id: personId, name: 'Alice' },
            { _id: otherId, name: 'Bob' },
          ],
        },
      ])
    );

    const reqConflict = createMockReq({ params: { groupId }, body: { name: '  bob ' } });
    const resConflict = createMockRes();
    resConflict.locals.verifiedPersonId = personId;
    await updateMyNameHandler(reqConflict, resConflict as any);
    assert.equal(resConflict.statusCode, 409);
    assert.match(resConflict.body.message, /Work Lunch/);

    const invEvents: any[] = [];
    t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
      invEvents.push({ ids, keys, actor });
      return true;
    });

    t.mock.method(Person, 'findByIdAndUpdate', async (_id: string, update: any) => ({
      _id: personId,
      name: update.name,
      email: 'alice@example.com',
    }));
    t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

    const reqOk = createMockReq({ params: { groupId }, body: { name: '  Alice Cooper  ' } });
    const resOk = createMockRes();
    resOk.locals.verifiedPersonId = personId;
    resOk.locals.verifiedKeyKid = 'kid-alice';
    resOk.locals.idempotencyKey = 'n-rename';
    await updateMyNameHandler(reqOk, resOk as any);
    assert.equal(resOk.statusCode, 200);
    assert.equal(resOk.body.name, 'Alice Cooper');
    assert.equal(invEvents.length, 2);
    assert.deepEqual(invEvents[0].keys, [
      ['group', groupId, 'detail'],
      ['group', groupId, 'expenses'],
      ['group', groupId, 'balances'],
      ['group', groupId, 'settlements'],
      ['group', groupId, 'settlementsHistory'],
      ['user', personId, 'groups'],
    ]);
    assert.deepEqual(invEvents[1].keys, [
      ['group', groupId, 'detail'],
      ['group', groupId, 'expenses'],
      ['group', groupId, 'balances'],
      ['group', groupId, 'settlements'],
      ['group', groupId, 'settlementsHistory'],
      ['user', otherId, 'groups'],
    ]);

    t.mock.method(Person, 'findByIdAndUpdate', async () => null);
    const res404 = createMockRes();
    res404.locals.verifiedPersonId = personId;
    await updateMyNameHandler(reqOk, res404 as any);
    assert.equal(res404.statusCode, 404);
  });
});

describe('src/index.ts HTTP app wiring & v2 endpoints', () => {
  it('enforces v2 routes, removes legacy routes, requires ECDSA for expense reads/addMember, and supports /users/me/groups & /users/device-auth/*', async (t) => {
    const prevPort = process.env.PORT;
    const prevCorsOrigins = process.env.CORS_ORIGINS;
    process.env.PORT = '0';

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

    const indexPath = require.resolve('@/index');
    delete require.cache[indexPath];
    require('@/index');

    try {
      for (let i = 0; i < 30 && (!capturedServer || !capturedServer.listening); i++) {
        await waitFor(15);
      }
      assert.ok(capturedServer?.listening, 'Expected HTTP server to listen on ephemeral port');
      const { port } = capturedServer!.address() as { port: number };
      const baseUrl = `http://127.0.0.1:${port}`;

      // 1. Root & /health
      const rootRes = await fetch(`${baseUrl}/`);
      assert.equal(rootRes.status, 200);
      assert.equal(await rootRes.text(), 'Welcome, to SplitWiser!');

      const origReadyState = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
      Object.defineProperty(mongoose.connection, 'readyState', { value: 0, configurable: true });
      const healthDown = await fetch(`${baseUrl}/health`);
      assert.equal(healthDown.status, 503);
      Object.defineProperty(mongoose.connection, 'readyState', { value: 1, configurable: true });
      const healthUp = await fetch(`${baseUrl}/health`);
      assert.equal(healthUp.status, 200);
      if (origReadyState) {
        Object.defineProperty(mongoose.connection, 'readyState', origReadyState);
      }

      // 2. Removed legacy & PII enumeration endpoints return 404
      const gid = newObjectId();
      const pid = newObjectId();
      assert.equal((await fetch(`${baseUrl}/users`)).status, 404);
      assert.equal((await fetch(`${baseUrl}/users/${pid}`)).status, 404);
      assert.equal((await fetch(`${baseUrl}/users/${pid}/groups`)).status, 404);
      assert.equal((await fetch(`${baseUrl}/groups/${gid}/device-auth/devices`)).status, 404);

      // 3. CORS dynamically loads and normalizes allowed origins from process.env.CORS_ORIGINS
      process.env.CORS_ORIGINS = 'https://dynamic-one.example';
      const corsAllowed = await fetch(`${baseUrl}/`, {
        headers: { Origin: 'https://dynamic-one.example' },
      });
      assert.equal(corsAllowed.headers.get('access-control-allow-origin'), 'https://dynamic-one.example');

      const corsRejected = await fetch(`${baseUrl}/`, {
        headers: { Origin: 'https://disallowed.example' },
      });
      assert.equal(corsRejected.headers.get('access-control-allow-origin'), null);

      process.env.CORS_ORIGINS = 'https://dynamic-two.example/, https://dynamic-one.example';
      const corsUpdated = await fetch(`${baseUrl}/`, {
        headers: { Origin: 'https://dynamic-two.example' },
      });
      assert.equal(corsUpdated.headers.get('access-control-allow-origin'), 'https://dynamic-two.example');

      // Malformed JSON returns 400 (not 500) AND retains CORS headers
      const badJsonRes = await fetch(`${baseUrl}/users`, {
        method: 'POST',
        headers: { Origin: 'https://dynamic-two.example', 'Content-Type': 'application/json' },
        body: '{"broken": ',
      });
      assert.equal(badJsonRes.status, 400);
      assert.equal(badJsonRes.headers.get('access-control-allow-origin'), 'https://dynamic-two.example');

      // 4. GET /groups/:groupId/expenses rejects x-group-secret alone (401), requires ECDSA headers
      const groupSecret = 'e2e-group-secret';
      const readWithSecretOnly = await fetch(`${baseUrl}/groups/${gid}/expenses`, {
        headers: { 'x-group-secret': groupSecret },
      });
      assert.equal(readWithSecretOnly.status, 401);

      // POST /groups/:groupId/members also rejects x-group-secret alone (401)
      const addMemberSecretOnly = await fetch(`${baseUrl}/groups/${gid}/members`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
        body: JSON.stringify({ member: { name: 'Bob', email: 'bob@example.com' } }),
      });
      assert.equal(addMemberSecretOnly.status, 401);

      // 5. Account-level GET /users/me/groups & GET /users/device-auth/devices work via Person.publicKeys[]
      const kp = generateTestKeyPair();
      const alice = newObjectId();
      const bob = newObjectId();

      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: alice,
          name: 'Alice',
          publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Laptop' }],
        })
      );
      t.mock.method(Group, 'find', () =>
        createQueryMock([{ _id: gid, name: 'Trip', members: [{ _id: alice, name: 'Alice' }] }])
      );
      t.mock.method(Balance, 'find', () => createQueryMock([]));
      t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock(null));
      let idempotencyCreateCount = 0;
      t.mock.method(IdempotencyRecord, 'create', async (doc: any) => {
        idempotencyCreateCount += 1;
        return doc;
      });
      t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));
      t.mock.method(IdempotencyRecord, 'updateOne', async () => ({}));

      const nMe = `nme-${newObjectId()}`;
      const tsMe = String(Date.now());
      const sigMe = kp.signHttp('GET', '/users/me/groups', nMe, '', tsMe);
      const myGroupsRes = await fetch(`${baseUrl}/users/me/groups`, {
        headers: { 'x-person-id': alice, 'x-nonce': nMe, 'x-timestamp': tsMe, 'x-signature': sigMe },
      });
      assert.equal(myGroupsRes.status, 200);
      const myGroupsJson: any = await myGroupsRes.json();
      assert.equal(myGroupsJson.length, 1);
      assert.equal(myGroupsJson[0].name, 'Trip');

      const nDev = `ndev-${newObjectId()}`;
      const tsDev = String(Date.now());
      const sigDev = kp.signHttp('GET', '/users/device-auth/devices', nDev, '', tsDev);
      const accDevsRes = await fetch(`${baseUrl}/users/device-auth/devices`, {
        headers: { 'x-person-id': alice, 'x-nonce': nDev, 'x-timestamp': tsDev, 'x-signature': sigDev },
      });
      assert.equal(accDevsRes.status, 200);
      const accDevsJson: any = await accDevsRes.json();
      assert.equal(accDevsJson.length, 1);
      assert.equal(accDevsJson[0].kid, kp.kid);
      assert.equal(idempotencyCreateCount, 0, 'GET routes must not create IdempotencyRecord entries');

      // 6. Signed GET /groups/:groupId/expenses & POST /groups/:groupId/expenses through real Express stack
      t.mock.method(Group, 'findById', () =>
        createQueryMock({ _id: gid, groupSecret, members: [alice, bob] })
      );
      t.mock.method(Balance, 'findOne', () =>
        createQueryMock({
          group: gid,
          person: alice,
          publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, trustedForAccount: true }],
        })
      );
      t.mock.method(Expense, 'find', () => createQueryMock([]));

      const nRead = `nread-${newObjectId()}`;
      const tsRead = String(Date.now());
      const sigRead = kp.signHttp('GET', `/groups/${gid}/expenses?paginated=1&limit=10`, nRead, '', tsRead);
      const expReadRes = await fetch(`${baseUrl}/groups/${gid}/expenses?paginated=1&limit=10`, {
        headers: { 'x-person-id': alice, 'x-nonce': nRead, 'x-timestamp': tsRead, 'x-signature': sigRead },
      });
      assert.equal(expReadRes.status, 200);
      const expPageJson: any = await expReadRes.json();
      assert.deepEqual(expPageJson, { items: [], nextCursor: null, hasMore: false });

      const session = createMockSession();
      t.mock.method(mongoose, 'startSession', async () => session as any);
      t.mock.method(Expense, 'create', async (docs: any[]) => [
        { _id: newObjectId(), ...docs[0] },
      ]);
      t.mock.method(Balance, 'find', () =>
        createQueryMock([
          { person: alice, amount: 0 },
          { person: bob, amount: 0 },
        ])
      );
      t.mock.method(Balance, 'bulkWrite', async () => ({}));

      const payloadStr = JSON.stringify({
        description: 'Pizza',
        amount: 20,
        split_details: [
          { id: alice, share: 10 },
          { id: bob, share: 10 },
        ],
      });
      const nonce = `e2e-${newObjectId()}`;
      const tsPost = String(Date.now());
      const sig = kp.signHttp('POST', `/groups/${gid}/expenses`, nonce, payloadStr, tsPost);

      const expRes = await fetch(`${baseUrl}/groups/${gid}/expenses`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nonce,
          'x-timestamp': tsPost,
          'x-signature': sig,
        },
        body: payloadStr,
      });
      assert.equal(expRes.status, 201);
      const expJson: any = await expRes.json();
      assert.equal(expJson.description, 'Pizza');
      assert.equal(expJson.amount, 20);

      // 7. PATCH /users/me/upi: enforces trusted device, validates UPI VPA, clears on "", emits invalidations, and surfaces in getMyGroups
      const kpUntrusted = generateTestKeyPair();
      t.mock.method(Person, 'findById', () =>
        createQueryMock({
          _id: alice,
          name: 'Alice',
          publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Laptop' }],
        })
      );
      t.mock.method(Group, 'find', () => createQueryMock([{ _id: gid, members: [{ _id: alice, name: 'Alice', upiId: 'alice@okaxis' }] }]));
      t.mock.method(Balance, 'find', () =>
        createQueryMock([
          { publicKeys: [{ kid: kpUntrusted.kid, jwk: kpUntrusted.publicKeyJwk, trustedForAccount: false }] },
        ])
      );

      const upiBody = JSON.stringify({ upiId: 'alice@okaxis' });
      const nUntrustedUpi = `nuu-${newObjectId()}`;
      const tsUntrustedUpi = String(Date.now());
      const resUntrustedUpi = await fetch(`${baseUrl}/users/me/upi`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nUntrustedUpi,
          'x-timestamp': tsUntrustedUpi,
          'x-signature': kpUntrusted.signHttp('PATCH', '/users/me/upi', nUntrustedUpi, upiBody, tsUntrustedUpi),
        },
        body: upiBody,
      });
      assert.equal(resUntrustedUpi.status, 403);

      // Invalid UPI format -> 400
      const badUpiBody = JSON.stringify({ upiId: 'not-a-upi' });
      const nBadUpi = `nbu-${newObjectId()}`;
      const tsBadUpi = String(Date.now());
      const resBadUpi = await fetch(`${baseUrl}/users/me/upi`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nBadUpi,
          'x-timestamp': tsBadUpi,
          'x-signature': kp.signHttp('PATCH', '/users/me/upi', nBadUpi, badUpiBody, tsBadUpi),
        },
        body: badUpiBody,
      });
      assert.equal(resBadUpi.status, 400);

      // Valid UPI update -> 200 and emits query:invalidate
      const invUpiEvents: any[] = [];
      t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][], actor?: any) => {
        invUpiEvents.push({ ids, keys, actor });
        return true;
      });
      t.mock.method(Person, 'findByIdAndUpdate', async (_id: string, update: any) => ({
        _id: alice,
        name: 'Alice',
        upiId: update.upiId,
      }));
      t.mock.method(Group, 'find', () =>
        createQueryMock([{ _id: gid, members: [alice, bob] }])
      );

      const nUpiOk = `nuo-${newObjectId()}`;
      const tsUpiOk = String(Date.now());
      const resUpiOk = await fetch(`${baseUrl}/users/me/upi`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nUpiOk,
          'x-timestamp': tsUpiOk,
          'x-signature': kp.signHttp('PATCH', '/users/me/upi', nUpiOk, upiBody, tsUpiOk),
        },
        body: upiBody,
      });
      assert.equal(resUpiOk.status, 200);
      assert.deepEqual(await resUpiOk.json(), { upiId: 'alice@okaxis' });
      assert.equal(invUpiEvents.length, 2);
      assert.deepEqual(invUpiEvents[1], {
        ids: [bob],
        keys: [
          ['group', gid, 'detail'],
          ['user', bob, 'groups'],
        ],
        actor: { personId: alice, kid: kp.kid },
      });

      // Empty string clears upiId to null
      const clearUpiBody = JSON.stringify({ upiId: '' });
      const nUpiClr = `nuc-${newObjectId()}`;
      const tsUpiClr = String(Date.now());
      const resUpiClr = await fetch(`${baseUrl}/users/me/upi`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'x-person-id': alice,
          'x-nonce': nUpiClr,
          'x-timestamp': tsUpiClr,
          'x-signature': kp.signHttp('PATCH', '/users/me/upi', nUpiClr, clearUpiBody, tsUpiClr),
        },
        body: clearUpiBody,
      });
      assert.equal(resUpiClr.status, 200);
      assert.deepEqual(await resUpiClr.json(), { upiId: null });
    } finally {
      if (prevPort === undefined) delete process.env.PORT;
      else process.env.PORT = prevPort;
      if (prevCorsOrigins === undefined) delete process.env.CORS_ORIGINS;
      else process.env.CORS_ORIGINS = prevCorsOrigins;

      if (capturedWss) {
        for (const c of capturedWss.clients) c.terminate();
        await new Promise<void>((resolve) => capturedWss.close(() => resolve()));
      }
      if (capturedServer) {
        await new Promise<void>((resolve) => capturedServer!.close(() => resolve()));
      }
    }
  });
});
