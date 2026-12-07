import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createApp } from '@/app';
import { Person } from '@/models/user';
import { createQueryMock, generateTestKeyPair, newObjectId } from './helpers/testUtils';

/**
 * Routing tests against the REAL assembled app (same middleware stack, limiters and router
 * mount order as production) — guards against routers shadowing each other at mount level.
 */
describe('app routing (fully-assembled app)', () => {
  let server: http.Server;
  let baseUrl = '';

  before(async () => {
    server = http.createServer(createApp());
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
  });

  const req = (method: string, path: string, opts: { body?: string; headers?: Record<string, string> } = {}) =>
    fetch(`${baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', ...(opts.headers ?? {}) },
      body: opts.body,
    });

  it('POST /groups/direct reaches the direct-group route instead of the expense router groupId 400', async () => {
    const res = await req('POST', '/groups/direct', { body: JSON.stringify({ friendId: newObjectId() }) });
    const body = await res.json().catch(() => ({}));
    assert.notEqual(body?.message, 'Invalid groupId format.');
    // authenticateAccountDevice on the groupRouter /direct route rejects missing signature headers
    assert.equal(res.status, 401);
  });

  it('POST /groups/direct passes auth + trusted-device and hits the directGroupSchema body validator', async (t) => {
    const meId = newObjectId();
    const kp = generateTestKeyPair();
    t.mock.method(Person, 'findById', () =>
      createQueryMock({
        _id: meId,
        name: 'Alice',
        email: 'alice@example.com',
        publicKeys: [{ kid: kp.kid, jwk: kp.publicKeyJwk, label: 'Laptop' }],
      })
    );

    const rawBody = JSON.stringify({ friendId: 'not-an-id' });
    const nonce = `approute-${newObjectId()}`;
    const ts = String(Date.now());
    const signature = kp.signHttp('POST', '/groups/direct', nonce, rawBody, ts);
    const res = await req('POST', '/groups/direct', {
      body: rawBody,
      headers: {
        'x-person-id': meId,
        'x-nonce': nonce,
        'x-timestamp': ts,
        'x-signature': signature,
      },
    });
    const body = await res.json();
    assert.equal(res.status, 400);
    // Error comes from validateBody(directGroupSchema), i.e. the /direct handler chain ran
    assert.match(body.message, /^friendId: /);
  });

  it('expense routes still validate :groupId strictly', async () => {
    for (const [method, path] of [
      ['GET', '/groups/not-an-id/expenses'],
      ['GET', '/groups/not-an-id/balances'],
      ['GET', '/groups/not-an-id/settlements'],
      ['GET', '/groups/not-an-id/settlements/history'],
      ['POST', '/groups/not-an-id/expenses'],
      ['POST', '/groups/not-an-id/settlements'],
      ['PUT', `/groups/not-an-id/expenses/${newObjectId()}`],
      ['DELETE', `/groups/not-an-id/expenses/${newObjectId()}`],
      ['POST', `/groups/not-an-id/expenses/${newObjectId()}/dispute`],
      ['DELETE', `/groups/not-an-id/settlements/${newObjectId()}`],
      ['GET', '/groups/direct/expenses'],
    ] as const) {
      const res = await req(method, path, { body: method === 'GET' ? undefined : '{}' });
      assert.equal(res.status, 400, `${method} ${path}`);
      assert.deepEqual(await res.json(), { message: 'Invalid groupId format.' }, `${method} ${path}`);
    }

    const badExpenseId = await req('PUT', `/groups/${newObjectId()}/expenses/not-an-id`, { body: '{}' });
    assert.equal(badExpenseId.status, 400);
    assert.deepEqual(await badExpenseId.json(), { message: 'Invalid expenseId format.' });
  });

  it('valid expense routes reach the expense router auth layer (401, not 404/400)', async () => {
    const groupId = newObjectId();
    for (const [method, path] of [
      ['GET', `/groups/${groupId}/expenses`],
      ['GET', `/groups/${groupId}/balances`],
      ['GET', `/groups/${groupId}/settlements/history`],
      ['POST', `/groups/${groupId}/expenses`],
      ['POST', `/groups/${groupId}/settlements`],
    ] as const) {
      const res = await req(method, path, { body: method === 'GET' ? undefined : '{}' });
      assert.equal(res.status, 401, `${method} ${path}`);
    }
  });

  it('group routes still route and validate correctly', async () => {
    const groupId = newObjectId();
    for (const [method, path] of [
      ['GET', `/groups/${groupId}/invite`],
      ['GET', `/groups/${groupId}/devices`],
      ['GET', `/groups/${groupId}/templates`],
      ['POST', `/groups/${groupId}/leave`],
      ['POST', '/groups'],
    ] as const) {
      const res = await req(method, path, { body: method === 'GET' ? undefined : '{}' });
      assert.equal(res.status, 401, `${method} ${path}`);
    }

    for (const [method, path] of [
      ['GET', '/groups/not-an-id'],
      ['GET', '/groups/not-an-id/invite'],
      ['POST', '/groups/not-an-id/join'],
      ['PATCH', '/groups/not-an-id'],
    ] as const) {
      const res = await req(method, path, { body: method === 'GET' ? undefined : '{}' });
      assert.equal(res.status, 400, `${method} ${path}`);
      assert.deepEqual(await res.json(), { message: 'Invalid groupId format.' }, `${method} ${path}`);
    }
  });

  it('GET /health and GET / still respond', async () => {
    const health = await req('GET', '/health');
    // No Mongo connection in tests -> the health route reports DB not ready
    assert.equal(health.status, 503);
    assert.equal(await health.text(), 'DB not ready');

    const root = await req('GET', '/');
    assert.equal(root.status, 200);
    assert.equal(await root.text(), 'Welcome, to SplitWiser!');
  });
});
