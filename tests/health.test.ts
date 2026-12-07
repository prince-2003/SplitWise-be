import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { createApp } from '@/app';

describe('health endpoints (/livez, /readyz, legacy /health)', () => {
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

  it('GET /livez is 200 without any DB connection', async () => {
    assert.notEqual(mongoose.connection.readyState, 1);
    const res = await fetch(`${baseUrl}/livez`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: 'ok' });
  });

  it('GET /readyz and /health report 503 while Mongo is not connected', async () => {
    const ready = await fetch(`${baseUrl}/readyz`);
    assert.equal(ready.status, 503);
    assert.deepEqual(await ready.json(), { status: 'not_ready', checks: { mongo: 'not_connected' } });

    const legacy = await fetch(`${baseUrl}/health`);
    assert.equal(legacy.status, 503);
    assert.equal(await legacy.text(), 'DB not ready');
  });

  it('GET /readyz and /health report ready when Mongo is connected and pings', async () => {
    const conn = mongoose.connection as any;
    const originalReadyState = Object.getOwnPropertyDescriptor(conn, 'readyState');
    const originalDb = Object.getOwnPropertyDescriptor(conn, 'db');
    Object.defineProperty(conn, 'readyState', { value: 1, configurable: true });
    Object.defineProperty(conn, 'db', {
      value: { admin: () => ({ ping: async () => ({ ok: 1 }) }) },
      configurable: true,
      writable: true,
    });
    try {
      const ready = await fetch(`${baseUrl}/readyz`);
      assert.equal(ready.status, 200);
      assert.deepEqual(await ready.json(), { status: 'ready', checks: { mongo: 'ok' } });

      const legacy = await fetch(`${baseUrl}/health`);
      assert.equal(legacy.status, 200);
      assert.equal(await legacy.text(), 'OK');
    } finally {
      if (originalReadyState) Object.defineProperty(conn, 'readyState', originalReadyState);
      else delete conn.readyState;
      if (originalDb) Object.defineProperty(conn, 'db', originalDb);
      else delete conn.db;
    }
  });
});
