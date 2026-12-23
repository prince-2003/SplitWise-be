import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'net';
import {
  getCoordinationAdapter,
  INCR_WINDOW_LUA,
  MinimalRedisConnection,
  resetCoordinationAdapter,
} from '@/utils/coordination';

function parseCommands(buf: Buffer): { cmds: string[][]; rest: Buffer } {
  const cmds: string[][] = [];
  let off = 0;
  outer: while (off < buf.length) {
    if (buf[off] !== 0x2a) break;
    let eol = buf.indexOf('\r\n', off);
    if (eol < 0) break;
    const n = Number(buf.toString('utf8', off + 1, eol));
    let cur = eol + 2;
    const args: string[] = [];
    for (let i = 0; i < n; i++) {
      eol = buf.indexOf('\r\n', cur);
      if (eol < 0) break outer;
      const len = Number(buf.toString('utf8', cur + 1, eol));
      const start = eol + 2;
      if (buf.length < start + len + 2) break outer;
      args.push(buf.toString('utf8', start, start + len));
      cur = start + len + 2;
    }
    cmds.push(args);
    off = cur;
  }
  return { cmds, rest: buf.subarray(off) };
}

type Handler = (args: string[], sock: net.Socket) => string | null;

async function fakeRedis(handler: Handler) {
  const received: string[][] = [];
  const sockets = new Set<net.Socket>();
  let connections = 0;
  const server = net.createServer((sock) => {
    connections += 1;
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.on('error', () => {});
    let buf = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const { cmds, rest } = parseCommands(buf);
      buf = rest;
      for (const args of cmds) {
        received.push(args);
        const reply = handler(args, sock);
        if (reply !== null) sock.write(reply);
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as net.AddressInfo).port;
  return {
    url: `redis://127.0.0.1:${port}`,
    received,
    connections: () => connections,
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

const prevUrl = process.env.REDIS_URL;
const prevTimeout = process.env.REDIS_COMMAND_TIMEOUT_MS;
afterEach(async () => {
  await resetCoordinationAdapter();
  if (prevUrl === undefined) delete process.env.REDIS_URL;
  else process.env.REDIS_URL = prevUrl;
  if (prevTimeout === undefined) delete process.env.REDIS_COMMAND_TIMEOUT_MS;
  else process.env.REDIS_COMMAND_TIMEOUT_MS = prevTimeout;
});

describe('coordination Redis adapter hardening', () => {
  it('times out a stalled command, fails all in-flight replies, then reconnects cleanly', async () => {
    // Like a hung Redis: once stalled, a socket answers nothing further (replies stay in order).
    const stalledSockets = new WeakSet<net.Socket>();
    const srv = await fakeRedis((args, sock) => {
      if (args[0] === 'STALL') stalledSockets.add(sock);
      if (stalledSockets.has(sock)) return null;
      if (args[0] === 'ECHO') return `$${Buffer.byteLength(args[1])}\r\n${args[1]}\r\n`;
      return '+OK\r\n';
    });
    const conn = new MinimalRedisConnection(srv.url, undefined, undefined, undefined, {
      commandTimeoutMs: 400,
    });
    try {
      assert.equal(await conn.command(['ECHO', 'a']), 'a');
      const started = Date.now();
      await conn.connect();
      const [stalled, queued] = conn.rawSendMany([['STALL'], ['ECHO', 'queued']]);
      await assert.rejects(stalled, /timed out/);
      // The reply queued behind the stalled one must not be delivered out of order.
      await assert.rejects(queued, /timed out/);
      assert.ok(Date.now() - started < 5000, 'timeout should fire promptly');
      // Next command uses a fresh socket and gets ITS OWN reply.
      assert.equal(await conn.command(['ECHO', 'b']), 'b');
      assert.equal(await conn.command(['ECHO', 'c']), 'c');
      assert.equal(srv.connections(), 2);
    } finally {
      await conn.close();
      await srv.close();
    }
  });

  it('bounds connect/AUTH and never keeps an unauthenticated socket', async () => {
    const srv = await fakeRedis((args) => (args[0] === 'AUTH' ? null : '+OK\r\n'));
    const conn = new MinimalRedisConnection(
      srv.url.replace('redis://', 'redis://:pw@'),
      undefined,
      undefined,
      undefined,
      { commandTimeoutMs: 400 }
    );
    try {
      await assert.rejects(conn.command(['PING']), /timed out|closed/);
      assert.equal(conn.isConnected(), false);
      assert.ok(!srv.received.some((c) => c[0] === 'PING'), 'no command after failed AUTH');
    } finally {
      await conn.close();
      await srv.close();
    }
  });

  it('incrementWindow uses one atomic EVAL (INCR + PEXPIRE) instead of separate commands', async () => {
    let n = 0;
    const srv = await fakeRedis((args) => (args[0] === 'EVAL' ? `:${++n}\r\n` : '+OK\r\n'));
    process.env.REDIS_URL = srv.url;
    try {
      const adapter = getCoordinationAdapter();
      assert.equal(await adapter.incrementWindow('ip:1.2.3.4', 60_000), 1);
      assert.equal(await adapter.incrementWindow('ip:1.2.3.4', 60_000), 2);
      const evals = srv.received.filter((c) => c[0] === 'EVAL');
      assert.equal(evals.length, 2);
      assert.deepEqual(evals[0], ['EVAL', INCR_WINDOW_LUA, '1', 'rl:ip:1.2.3.4', '60000']);
      assert.match(INCR_WINDOW_LUA, /INCR/);
      assert.match(INCR_WINDOW_LUA, /PEXPIRE/);
      assert.match(INCR_WINDOW_LUA, /PTTL/);
      assert.ok(!srv.received.some((c) => c[0] === 'INCR' || c[0] === 'PEXPIRE'));
    } finally {
      await resetCoordinationAdapter();
      await srv.close();
    }
  });

  it('consumeNonce falls back to memory on Redis errors (replays still caught); rate limits fail OPEN', async () => {
    let healthy = true;
    const srv = await fakeRedis((args) => {
      if (!healthy) return null;
      if (args[0] === 'SET') return '+OK\r\n';
      return '-ERR unknown\r\n';
    });
    process.env.REDIS_URL = srv.url;
    process.env.REDIS_COMMAND_TIMEOUT_MS = '500';
    try {
      const adapter = getCoordinationAdapter();
      assert.equal(await adapter.consumeNonce('n-ok', 60_000), true);
      const set = srv.received.find((c) => c[0] === 'SET')!;
      assert.deepEqual(set, ['SET', 'nonce:n-ok', '1', 'PX', '60000', 'NX']);

      healthy = false;
      // Redis stalled: a fresh nonce is accepted via memory, and its replay is still rejected.
      assert.equal(await adapter.consumeNonce('n-fresh', 60_000), true);
      assert.equal(await adapter.consumeNonce('n-fresh', 60_000), false);
      // A nonce already used while Redis was healthy is still rejected (memory saw it too).
      assert.equal(await adapter.consumeNonce('n-ok', 60_000), false);

      // Windowed counters stay available via the per-instance fallback.
      assert.equal(await adapter.incrementWindow('ip:x', 60_000), 1);
      assert.equal(await adapter.incrementWindow('ip:x', 60_000), 2);

      // Redis error replies on the counter also fail open.
      healthy = true;
      assert.equal(await adapter.incrementWindow('ip:y', 60_000), 1);
    } finally {
      await resetCoordinationAdapter();
      await srv.close();
    }
  });

  it('delivers to local subscribers while the subscriber connection is down', async () => {
    const srv = await fakeRedis((args, sock) => {
      if (args[0] !== 'SUBSCRIBE') return ':0\r\n'; // PUBLISH succeeds but reaches nobody
      sock.destroy();
      return null;
    });
    process.env.REDIS_URL = srv.url;
    try {
      const adapter = getCoordinationAdapter();
      const got: unknown[] = [];
      adapter.subscribe('ch', (p) => got.push(p));
      await new Promise((r) => setTimeout(r, 100));
      await adapter.publish('ch', { n: 1 });
      assert.deepEqual(got, [{ n: 1 }]);
    } finally {
      await resetCoordinationAdapter();
      await srv.close();
    }
  });
});
