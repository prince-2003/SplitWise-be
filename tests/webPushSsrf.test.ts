import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'events';
import net from 'net';
import { isBlockedPushIp, pushNetDeps, webPushTransport } from '@/utils/webPush';

const ENDPOINT = 'https://push.example.com/send/abc?x=1';
const origLookup = pushNetDeps.lookup;
const origRequest = pushNetDeps.request;

function stubDns(records: { address: string; family: number }[]) {
  let calls = 0;
  pushNetDeps.lookup = async () => {
    calls += 1;
    return records;
  };
  return () => calls;
}

/** Captures https.request options and answers with `status` without touching the network. */
function stubRequest(status = 201) {
  const captured: { options: any; body?: Buffer }[] = [];
  pushNetDeps.request = ((options: any, cb: (res: any) => void) => {
    const entry: { options: any; body?: Buffer } = { options };
    captured.push(entry);
    const req = new EventEmitter() as any;
    req.end = (body: Buffer) => {
      entry.body = body;
      const res = new EventEmitter() as any;
      res.statusCode = status;
      res.resume = () => {};
      setImmediate(() => cb(res));
    };
    return req;
  }) as any;
  return captured;
}

const send = () =>
  webPushTransport.send(ENDPOINT, {
    headers: { Authorization: 'vapid t=x', TTL: '60' },
    body: new Uint8Array([1, 2, 3]),
  });

afterEach(() => {
  pushNetDeps.lookup = origLookup;
  pushNetDeps.request = origRequest;
});

describe('webPush SSRF hardening', () => {
  it('classifies special-purpose IPv4/IPv6 ranges (incl. mapped, NAT64, 6to4, Teredo, site-local)', () => {
    const blocked = [
      '0.1.2.3', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1',
      '172.31.255.255', '192.0.0.8', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1',
      '198.19.255.1', '198.51.100.7', '203.0.113.9', '224.0.0.1', '240.0.0.1', '255.255.255.255',
      '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::FFFF:169.254.169.254',
      '0:0:0:0:0:ffff:a00:1', '::10.0.0.1', '::8.8.8.8', '64:ff9b::a9fe:a9fe',
      '64:ff9b::8.8.8.8', '64:ff9b:1::1', '100::1', '2001::1', '2001:0:4136:e378::1',
      '2001:db8::1', '2002:a9fe:a9fe::1', '2002:808:808::1', 'fc00::1', 'fd12:3456::1',
      'fe80::1', 'fe80::1%eth0', 'febf::1', 'fec0::1', 'feff::1', 'ff02::1', '4000::1',
      'not-an-ip', '', '1.2.3', '::ffff:999.1.1.1',
    ];
    for (const ip of blocked) assert.equal(isBlockedPushIp(ip), true, `expected blocked: ${ip}`);

    const allowed = [
      '8.8.8.8', '1.1.1.1', '172.15.0.1', '172.32.0.1', '100.63.255.255', '100.128.0.1',
      '198.17.0.1', '198.20.0.1', '::ffff:8.8.8.8', '::ffff:808:808', '2606:4700:4700::1111',
      '2a00:1450:4001:80b::200a', '2001:4860:4860::8888',
    ];
    for (const ip of allowed) assert.equal(isBlockedPushIp(ip), false, `expected allowed: ${ip}`);
  });

  it('rejects when ANY resolved address is non-public (mixed answers)', async () => {
    const mixes: { address: string; family: number }[][] = [
      [{ address: '8.8.8.8', family: 4 }, { address: '169.254.169.254', family: 4 }],
      [{ address: '2606:4700::1', family: 6 }, { address: '::ffff:10.0.0.5', family: 6 }],
      [{ address: '8.8.8.8', family: 4 }, { address: '64:ff9b::a9fe:a9fe', family: 6 }],
      [{ address: '2002:0a00:0001::1', family: 6 }],
      [],
    ];
    for (const records of mixes) {
      stubDns(records);
      const captured = stubRequest();
      await assert.rejects(send(), /non-public|resolution failed/);
      assert.equal(captured.length, 0, 'no request may be issued');
    }
  });

  it('pins the connection to the validated IP while keeping hostname for Host/SNI', async () => {
    const dnsCalls = stubDns([
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1::1', family: 6 },
    ]);
    const captured = stubRequest(201);
    const res = await send();
    assert.deepEqual(res, { status: 201 });
    assert.equal(dnsCalls(), 1, 'host is resolved exactly once');
    assert.equal(captured.length, 1);
    const opts = captured[0].options;
    assert.equal(opts.hostname, 'push.example.com');
    assert.equal(opts.servername, 'push.example.com');
    assert.equal(opts.port, 443);
    assert.equal(opts.path, '/send/abc?x=1');
    assert.equal(opts.method, 'POST');
    assert.equal(opts.agent, false);
    assert.equal(opts.headers.Authorization, 'vapid t=x');
    assert.equal(opts.headers['Content-Length'], '3');
    assert.deepEqual([...captured[0].body!], [1, 2, 3]);

    // Custom lookup returns ONLY the pinned address, in both callback shapes.
    await new Promise<void>((resolve) =>
      opts.lookup('push.example.com', { all: true }, (err: any, addrs: any) => {
        assert.equal(err, null);
        assert.deepEqual(addrs, [{ address: '93.184.216.34', family: 4 }]);
        resolve();
      })
    );
    await new Promise<void>((resolve) =>
      opts.lookup('push.example.com', {}, (err: any, addr: any, fam: any) => {
        assert.equal(err, null);
        assert.equal(addr, '93.184.216.34');
        assert.equal(fam, 4);
        resolve();
      })
    );
  });

  it('the pinned lookup really steers Node socket connects (no second DNS query)', async () => {
    // Use a loopback "validated" address purely to prove the lookup override drives connect().
    let accepted = false;
    const server = net.createServer((s) => {
      accepted = true;
      s.destroy();
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address() as net.AddressInfo;
    stubDns([{ address: '8.8.8.8', family: 4 }]);
    const captured = stubRequest(204);
    await send();
    const realLookup = captured[0].options.lookup;
    const pinnedToLoopback = (h: string, o: any, cb: any) =>
      realLookup(h, o, (err: any, a: any, f: any) =>
        Array.isArray(a)
          ? cb(err, a.map(() => ({ address: '127.0.0.1', family: 4 })))
          : cb(err, '127.0.0.1', f)
      );
    await new Promise<void>((resolve, reject) => {
      const sock = net.connect({ host: 'does-not-exist.invalid', port, lookup: pinnedToLoopback as any });
      sock.on('connect', () => {
        sock.destroy();
        resolve();
      });
      sock.on('error', reject);
    });
    await new Promise<void>((r) => server.close(() => r()));
    assert.equal(accepted, true);
  });

  it('keeps URL guards, blocks redirects, and passes through 404/410', async () => {
    stubDns([{ address: '8.8.8.8', family: 4 }]);
    for (const bad of [
      'http://push.example.com/x',
      'https://push.example.com:8443/x',
      'https://u:p@push.example.com/x',
      'https://169.254.169.254/x',
      'https://[::1]/x',
      'https://metadata.internal/x',
    ]) {
      stubRequest();
      await assert.rejects(
        webPushTransport.send(bad, { headers: {}, body: new Uint8Array() }),
        /unsafe push endpoint/
      );
    }
    stubRequest(302);
    await assert.rejects(send(), /redirect blocked/);
    stubRequest(410);
    assert.deepEqual(await send(), { status: 410 });
    stubRequest(404);
    assert.deepEqual(await send(), { status: 404 });
  });
});
