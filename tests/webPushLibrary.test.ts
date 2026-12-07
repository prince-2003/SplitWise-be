import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createECDH, createPublicKey, generateKeyPairSync, randomBytes, verify } from 'crypto';
// http_ece is web-push's own ECE implementation; used here as the "browser" side.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const ece = require('http_ece');
import {
  buildWebPushRequest,
  pushTopicFor,
  resolveVapidKeys,
} from '@/utils/webPush';

/** A fresh browser-side push subscription (p256dh key pair + auth secret). */
function makeSubscription() {
  const ua = createECDH('prime256v1');
  ua.generateKeys();
  const auth = randomBytes(16);
  return {
    ua,
    auth,
    sub: {
      endpoint: 'https://fcm.googleapis.com/fcm/send/abc123',
      keys: {
        p256dh: ua.getPublicKey().toString('base64url'),
        auth: auth.toString('base64url'),
      },
    },
  };
}

/** A VAPID key pair in the raw base64url form web-push and browsers use. */
function makeVapid() {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    publicKey: ecdh.getPublicKey().toString('base64url'),
    privateKey: ecdh.getPrivateKey().toString('base64url'),
    subject: 'mailto:ops@example.com',
  };
}

function verifyVapidJwt(authorization: string, vapidPublicKey: string, endpoint: string) {
  const m = /^vapid t=([^,]+), k=(.+)$/.exec(authorization);
  assert.ok(m, `unexpected Authorization header: ${authorization}`);
  const [, jwt, k] = m!;
  assert.equal(k, vapidPublicKey);
  const [h, p, sig] = jwt.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  assert.equal(header.alg, 'ES256');
  assert.equal(claims.aud, new URL(endpoint).origin);
  assert.equal(claims.sub, 'mailto:ops@example.com');
  assert.ok(claims.exp > Date.now() / 1000, 'JWT must not be expired');
  assert.ok(claims.exp <= Date.now() / 1000 + 24 * 3600, 'JWT exp must be <= 24h');

  const pub = Buffer.from(vapidPublicKey, 'base64url');
  const key = createPublicKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      x: pub.subarray(1, 33).toString('base64url'),
      y: pub.subarray(33, 65).toString('base64url'),
    },
    format: 'jwk',
  });
  const ok = verify(
    'sha256',
    Buffer.from(`${h}.${p}`, 'utf8'),
    { key, dsaEncoding: 'ieee-p1363' },
    Buffer.from(sig, 'base64url')
  );
  assert.equal(ok, true, 'VAPID JWT signature must verify with the public key');
}

describe('web-push library integration', () => {
  it('produces an aes128gcm body the subscriber can decrypt and a valid VAPID JWT', () => {
    const { ua, auth, sub } = makeSubscription();
    const vapid = makeVapid();
    const payload = JSON.stringify({ kind: 'nudge', groupId: 'g1', title: 'Splitr' });

    const req = buildWebPushRequest(sub, payload, vapid, {
      ttlSeconds: 86400,
      urgency: 'normal',
      topic: pushTopicFor('nudge', 'g1'),
    });

    assert.equal(req.headers['Content-Encoding'], 'aes128gcm');
    assert.equal(req.headers['Content-Type'], 'application/octet-stream');
    assert.equal(req.headers.TTL, '86400');
    assert.equal(req.headers.Urgency, 'normal');
    assert.equal(req.headers.Topic, pushTopicFor('nudge', 'g1'));
    // Every header value is a string, ready for https.request.
    for (const v of Object.values(req.headers)) assert.equal(typeof v, 'string');

    const plaintext = ece.decrypt(Buffer.from(req.body), {
      version: 'aes128gcm',
      privateKey: ua,
      authSecret: auth,
    });
    assert.equal(plaintext.toString('utf8'), payload);

    verifyVapidJwt(req.headers.Authorization, vapid.publicKey, sub.endpoint);
  });

  it('accepts a PEM VAPID private key and derives the same raw key', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const jwk = publicKey.export({ format: 'jwk' });
    const rawPub = Buffer.concat([
      Buffer.from([0x04]),
      Buffer.from(jwk.x!, 'base64url'),
      Buffer.from(jwk.y!, 'base64url'),
    ]).toString('base64url');

    const resolved = resolveVapidKeys(rawPub, pem);
    assert.equal(resolved.publicKey, rawPub);
    assert.equal(Buffer.from(resolved.privateKey, 'base64url').length, 32);

    const { sub } = makeSubscription();
    const req = buildWebPushRequest(sub, '{}', {
      publicKey: rawPub,
      privateKey: pem,
      subject: 'mailto:ops@example.com',
    });
    verifyVapidJwt(req.headers.Authorization, rawPub, sub.endpoint);
  });

  it('rejects malformed VAPID keys and subscription keys', () => {
    const vapid = makeVapid();
    assert.throws(() => resolveVapidKeys('short', vapid.privateKey), /VAPID_PUBLIC_KEY/);
    assert.throws(() => resolveVapidKeys(vapid.publicKey, 'short'), /VAPID_PRIVATE_KEY/);

    const { sub } = makeSubscription();
    assert.throws(() =>
      buildWebPushRequest({ ...sub, keys: { ...sub.keys, p256dh: 'bad' } }, '{}', vapid)
    );
  });

  it('derives a short, id-free collapse topic per kind and group', () => {
    const t = pushTopicFor('settlement_pending', '65f1c0ffee0000000000abcd');
    assert.ok(t.length <= 32);
    assert.match(t, /^[A-Za-z0-9_-]+$/);
    assert.ok(!t.includes('65f1c0ffee'));
    assert.equal(t, pushTopicFor('settlement_pending', '65f1c0ffee0000000000abcd'));
    assert.notEqual(t, pushTopicFor('nudge', '65f1c0ffee0000000000abcd'));
  });
});
