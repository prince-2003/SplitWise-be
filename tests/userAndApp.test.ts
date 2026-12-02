import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import {
  createPerson,
  getAllPeople,
  getGroupByPatientId,
  getPersonById,
  updatePersonName,
} from '@/services/user';
import {
  createPersonHandler,
  getGroupByPatientIdHandler,
  updateMyNameHandler,
} from '@/controllers/user';
import { Person } from '@/models/user';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { Expense } from '@/models/expenses';
import { IdempotencyRecord } from '@/models/idempotency';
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
  it('createPerson performs atomic upsert and handles 11000 duplicate key race', async (t) => {
    let capturedArgs: any;
    t.mock.method(Person, 'findOneAndUpdate', async (filter: any, update: any, opts: any) => {
      capturedArgs = { filter, update, opts };
      return { _id: newObjectId(), email: filter.email, name: update.$setOnInsert.name };
    });

    const p1 = await createPerson({ email: '  Alice@Example.COM ', name: '  Alice  ' } as any);
    assert.equal(p1.email, 'alice@example.com');
    assert.equal(p1.name, 'Alice');
    assert.deepEqual(capturedArgs.filter, { email: 'alice@example.com' });
    assert.deepEqual(capturedArgs.update, { $setOnInsert: { name: 'Alice', email: 'alice@example.com' } });
    assert.deepEqual(capturedArgs.opts, { upsert: true, new: true });

    // Simulate E11000 race -> falls back to Person.findOne({ email })
    t.mock.method(Person, 'findOneAndUpdate', async () => {
      const err: any = new Error('E11000');
      err.code = 11000;
      throw err;
    });
    t.mock.method(Person, 'findOne', async () => ({
      _id: newObjectId(),
      email: 'alice@example.com',
      name: 'Existing Alice',
    }));

    const pRace = await createPerson({ email: 'alice@example.com', name: 'Alice' } as any);
    assert.equal(pRace.name, 'Existing Alice');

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
  });

  it('getGroupByPatientId returns [] when user has no groups and excludes groupSecret', async (t) => {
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

    const groups = await getGroupByPatientId(personId);
    assert.deepEqual(groups, []);
    assert.equal(capturedSelect, '-groupSecret');

    const req = createMockReq({ params: { patientID: personId } });
    const res = createMockRes();
    await getGroupByPatientIdHandler(req, res as any);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body, []);

    const reqMissing = createMockReq({ params: {} });
    const resMissing = createMockRes();
    await getGroupByPatientIdHandler(reqMissing, resMissing as any);
    assert.equal(resMissing.statusCode, 400);
  });

  it('updatePersonName enforces cross-group uniqueness (409) and updates when unique (200)', async (t) => {
    const personId = newObjectId();
    const otherId = newObjectId();
    const groupId = newObjectId();

    // Another member in another group already uses the target name (case-insensitive)
    t.mock.method(Group, 'find', () =>
      createQueryMock([
        {
          _id: newObjectId(),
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

    // Unique name updates Person and saves idempotency result
    t.mock.method(Person, 'findByIdAndUpdate', async (_id: string, update: any) => ({
      _id: personId,
      name: update.name,
      email: 'alice@example.com',
    }));
    t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

    const reqOk = createMockReq({ params: { groupId }, body: { name: '  Alice Cooper  ' } });
    const resOk = createMockRes();
    resOk.locals.verifiedPersonId = personId;
    resOk.locals.idempotencyKey = 'n-rename';
    await updateMyNameHandler(reqOk, resOk as any);
    assert.equal(resOk.statusCode, 200);
    assert.equal(resOk.body.name, 'Alice Cooper');

    // Missing person returns 404
    t.mock.method(Person, 'findByIdAndUpdate', async () => null);
    const res404 = createMockRes();
    res404.locals.verifiedPersonId = personId;
    await updateMyNameHandler(reqOk, res404 as any);
    assert.equal(res404.statusCode, 404);
  });

  it('getAllPeople and getPersonById query Person and Balance', async (t) => {
    const personId = newObjectId();
    t.mock.method(Person, 'aggregate', async () => [{ _id: personId, name: 'Alice', groups: [] }]);
    const all = await getAllPeople();
    assert.equal(all.length, 1);

    t.mock.method(Person, 'findById', () => createQueryMock(null));
    assert.equal(await getPersonById(personId), null);

    t.mock.method(Person, 'findById', () => createQueryMock({ _id: personId, name: 'Alice' }));
    t.mock.method(Balance, 'find', () =>
      createQueryMock([{ group: { _id: newObjectId(), name: 'Trip' }, amount: 12.5 }])
    );
    const detail = await getPersonById(personId);
    assert.equal(detail.balances.length, 1);
    assert.equal(detail.balances[0].amount, 12.5);
  });
});

describe('src/index.ts HTTP app wiring & end-to-end signed request', () => {
  it('mounts health, root, CORS, rawBody capture, disabled GET /users, and signed POST /groups/:groupId/expenses', async (t) => {
    const prevPort = process.env.PORT;
    process.env.PORT = '0';

    let capturedServer: http.Server | undefined;
    let capturedWss: any;
    const origCreateServer = http.createServer;
    t.mock.method(http, 'createServer', ((...args: any[]) => {
      capturedServer = origCreateServer.apply(http, args as any);
      return capturedServer;
    }) as any);

    const wsMod = require('@/ws/deviceAuthWs');
    const origInitWs = wsMod.initDeviceAuthWs;
    t.mock.method(wsMod, 'initDeviceAuthWs', (srv: http.Server) => {
      capturedWss = origInitWs(srv);
      return capturedWss;
    });

    t.mock.method(mongoose, 'connect', async () => mongoose);

    // Load src/index.ts cleanly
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

      // 1. Root route
      const rootRes = await fetch(`${baseUrl}/`);
      assert.equal(rootRes.status, 200);
      assert.equal(await rootRes.text(), 'Welcome, to SplitWiser!');

      // 2. /health reflects mongoose.connection.readyState
      const origReadyState = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
      Object.defineProperty(mongoose.connection, 'readyState', { value: 0, configurable: true });
      const healthDown = await fetch(`${baseUrl}/health`);
      assert.equal(healthDown.status, 503);

      Object.defineProperty(mongoose.connection, 'readyState', { value: 1, configurable: true });
      const healthUp = await fetch(`${baseUrl}/health`);
      assert.equal(healthUp.status, 200);
      assert.equal(await healthUp.text(), 'OK');
      if (origReadyState) {
        Object.defineProperty(mongoose.connection, 'readyState', origReadyState);
      }

      // 3. Disabled PII enumeration endpoints return 404
      const getUsersRes = await fetch(`${baseUrl}/users`);
      assert.equal(getUsersRes.status, 404);
      const getUserByIdRes = await fetch(`${baseUrl}/users/${newObjectId()}`);
      assert.equal(getUserByIdRes.status, 404);

      // 4. CORS allows configured origin
      const corsRes = await fetch(`${baseUrl}/`, {
        headers: { Origin: 'http://localhost:5173' },
      });
      assert.equal(corsRes.headers.get('access-control-allow-origin'), 'http://localhost:5173');

      // 5. End-to-end signed POST /groups/:groupId/expenses through real Express middleware stack
      const groupId = newObjectId();
      const alice = newObjectId();
      const bob = newObjectId();
      const kp = generateTestKeyPair();
      const groupSecret = 'e2e-group-secret';

      t.mock.method(Group, 'findById', () =>
        createQueryMock({ _id: groupId, groupSecret, members: [alice, bob] })
      );
      t.mock.method(Balance, 'findOne', () =>
        createQueryMock({
          group: groupId,
          person: alice,
          publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, trustedForAccount: true }],
        })
      );
      t.mock.method(IdempotencyRecord, 'findOne', () => createQueryMock(null));
      t.mock.method(IdempotencyRecord, 'create', async (doc: any) => doc);
      t.mock.method(IdempotencyRecord, 'deleteOne', async () => ({ deletedCount: 1 }));
      t.mock.method(IdempotencyRecord, 'findOneAndUpdate', async () => ({}));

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
      const sig = kp.signHttp('POST', `/groups/${groupId}/expenses`, nonce, payloadStr);

      const expRes = await fetch(`${baseUrl}/groups/${groupId}/expenses`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-group-secret': groupSecret,
          'x-person-id': alice,
          'x-nonce': nonce,
          'x-signature': sig,
        },
        body: payloadStr,
      });
      assert.equal(expRes.status, 201);
      const expJson: any = await expRes.json();
      assert.equal(expJson.description, 'Pizza');
      assert.equal(expJson.amount, 20);
    } finally {
      if (prevPort === undefined) delete process.env.PORT;
      else process.env.PORT = prevPort;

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
