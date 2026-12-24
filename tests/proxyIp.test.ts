import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import express from 'express';
import { createApp } from '@/app';
import { extractWsClientIp } from '@/ws/rooms';
import { getTrustProxyHops } from '@/utils/env';

type Probe = { expressIp: string | undefined; wsIp: string };

async function withApp(hops: number, fn: (port: number, host: string) => Promise<void>, host: string) {
  const app = express();
  app.set('trust proxy', hops);
  app.get('/ip', (req, res) => {
    res.json({ expressIp: req.ip, wsIp: extractWsClientIp(req, hops) } satisfies Probe);
  });
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, host, r));
  try {
    await fn((server.address() as any).port, host);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
}

function probe(host: string, port: number, headers: http.OutgoingHttpHeaders | string[]): Promise<Probe> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, path: '/ip', method: 'GET', agent: false, headers: headers as any }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch {
          reject(new Error(`status ${res.statusCode} body=${data} headers=${JSON.stringify(headers)}`));
        }
      });
    });
    req.on('error', reject);
    req.end();
  });
}

const XFF_CASES: (http.OutgoingHttpHeaders | string[])[] = [
  {},
  { 'X-Forwarded-For': '' },
  { 'X-Forwarded-For': '203.0.113.7' },
  { 'X-Forwarded-For': '1.1.1.1, 203.0.113.7' },
  { 'X-Forwarded-For': 'spoofed, 1.1.1.1 ,  203.0.113.7' },
  { 'X-Forwarded-For': '9.9.9.9,,8.8.8.8, ' },
  { 'X-Forwarded-For': '::ffff:10.0.0.1, 2001:db8::1' },
  { 'X-Forwarded-For': ' , ' },
  // Duplicate XFF headers (Node joins them with ", ")
  ['Host', 'localhost', 'X-Forwarded-For', '5.5.5.5', 'X-Forwarded-For', '6.6.6.6, 7.7.7.7'],
];

describe('extractWsClientIp matches Express req.ip for numeric trust proxy', () => {
  for (const host of ['127.0.0.1', '::1']) {
    for (const hops of [0, 1, 2, 3]) {
      it(`host=${host} hops=${hops}`, async () => {
        await withApp(
          hops,
          async (port) => {
            for (const headers of XFF_CASES) {
              const got = await probe(host, port, headers);
              assert.equal(got.wsIp, got.expressIp, `hops=${hops} headers=${JSON.stringify(headers)}`);
            }
          },
          host
        );
      });
    }
  }

  it('hops=0 ignores X-Forwarded-For (no spoofing without a proxy)', () => {
    const req = {
      headers: { 'x-forwarded-for': '6.6.6.6' },
      socket: { remoteAddress: '198.51.100.20' },
    } as any;
    assert.equal(extractWsClientIp(req, 0), '198.51.100.20');
    assert.equal(extractWsClientIp(req, 1), '6.6.6.6');
    assert.equal(extractWsClientIp(req, 5), '6.6.6.6');
    assert.equal(extractWsClientIp({ headers: {}, socket: {} } as any, 1), 'unknown');
  });

  it('defaults to TRUST_PROXY_HOPS via getTrustProxyHops()', () => {
    const prev = process.env.TRUST_PROXY_HOPS;
    const req = {
      headers: { 'x-forwarded-for': '1.1.1.1, 2.2.2.2' },
      socket: { remoteAddress: '10.0.0.2' },
    } as any;
    try {
      process.env.TRUST_PROXY_HOPS = '0';
      assert.equal(getTrustProxyHops(), 0);
      assert.equal(extractWsClientIp(req), '10.0.0.2');
      process.env.TRUST_PROXY_HOPS = '2';
      assert.equal(extractWsClientIp(req), '1.1.1.1');
      delete process.env.TRUST_PROXY_HOPS;
      assert.equal(extractWsClientIp(req), '2.2.2.2');
    } finally {
      if (prev === undefined) delete process.env.TRUST_PROXY_HOPS;
      else process.env.TRUST_PROXY_HOPS = prev;
    }
  });
});

/** Requests left for the client under the real app's rate limit, after each request in turn. */
async function remainingAfter(headerSets: http.OutgoingHttpHeaders[]): Promise<number[]> {
  const server = http.createServer(createApp());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as any;
  try {
    const left: number[] = [];
    for (const headers of headerSets) {
      const res = await fetch(`http://127.0.0.1:${port}/livez`, { headers: headers as any });
      left.push(Number(/r=(\d+)/.exec(res.headers.get('ratelimit') ?? '')?.[1]));
    }
    return left;
  } finally {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
}

const ws = (headers: http.IncomingHttpHeaders) =>
  extractWsClientIp({ headers, socket: { remoteAddress: '10.0.0.2' } } as any, 1);

describe('client address on Render', () => {
  const prev = process.env.RENDER;
  beforeEach(() => {
    process.env.RENDER = 'true';
  });
  afterEach(() => {
    if (prev === undefined) delete process.env.RENDER;
    else process.env.RENDER = prev;
  });

  it('counts one client as one, whatever proxy address or X-Forwarded-For it arrives with', async () => {
    const [first, second, third] = await remainingAfter([
      { 'CF-Connecting-IP': '203.0.113.10', 'X-Forwarded-For': '203.0.113.10, 172.70.0.1' },
      { 'CF-Connecting-IP': '203.0.113.10', 'X-Forwarded-For': '203.0.113.10, 172.70.0.2' },
      { 'CF-Connecting-IP': '203.0.113.10', 'X-Forwarded-For': '6.6.6.6' },
    ]);
    assert.deepEqual([second, third], [first - 1, first - 2]);
  });

  it('counts two clients behind the same proxy apart', async () => {
    const [first, second] = await remainingAfter([
      { 'CF-Connecting-IP': '203.0.113.21', 'X-Forwarded-For': '203.0.113.21, 172.70.0.3' },
      { 'CF-Connecting-IP': '203.0.113.22', 'X-Forwarded-For': '203.0.113.22, 172.70.0.3' },
    ]);
    assert.equal(second, first);
  });

  it('uses the same address for websockets', () => {
    assert.equal(ws({ 'cf-connecting-ip': '203.0.113.7', 'x-forwarded-for': '6.6.6.6' }), '203.0.113.7');
    assert.equal(ws({ 'cf-connecting-ip': '2001:db8::1', 'x-forwarded-for': '6.6.6.6' }), '2001:db8::1');
  });

  it('falls back to the proxy hops when the header is missing or is not one address', () => {
    for (const bad of [undefined, '', 'nonsense', '1.1.1.1, 2.2.2.2', '1.1.1.1:80']) {
      assert.equal(ws({ 'cf-connecting-ip': bad, 'x-forwarded-for': '9.9.9.9, 172.70.0.4' }), '172.70.0.4', String(bad));
    }
  });

  it('ignores the header anywhere else, where the caller could have written it', async () => {
    delete process.env.RENDER;
    assert.equal(ws({ 'cf-connecting-ip': '203.0.113.7', 'x-forwarded-for': '198.51.100.9' }), '198.51.100.9');
    const [first, second] = await remainingAfter([
      { 'CF-Connecting-IP': '203.0.113.31', 'X-Forwarded-For': '198.51.100.31' },
      { 'CF-Connecting-IP': '203.0.113.32', 'X-Forwarded-For': '198.51.100.31' },
    ]);
    assert.equal(second, first - 1);
  });
});
