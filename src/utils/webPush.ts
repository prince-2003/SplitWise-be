import {
  createCipheriv,
  createECDH,
  createPrivateKey,
  hkdfSync,
  KeyObject,
  randomBytes,
  sign,
} from 'crypto';
import { Person } from '@/models/user';
import { logger, serializeError } from '@/utils/logger';

const pushLogger = logger.child({ component: 'webPush' });

export interface VapidConfig {
  enabled: boolean;
  publicKey: string | null;
  privateKey: string | null;
  subject: string;
}

export interface NudgePushPayload {
  kind: 'nudge';
  groupId: string;
  title: 'Splitr';
  body: 'You have a new payment reminder';
  url: string;
}

export interface WebPushSubscriptionInput {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
}

export const webPushTransport = {
  send: async (
    endpoint: string,
    requestInit: { headers: Record<string, string>; body: Uint8Array }
  ): Promise<{ status: number }> => {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: requestInit.headers,
      body: Buffer.from(requestInit.body),
    });
    return { status: res.status };
  },
};

function toBase64UrlBuffer(input: string): Buffer {
  const normalized = input.trim().replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  return Buffer.from(normalized, 'base64url');
}

export function getVapidConfig(): VapidConfig {
  const publicKey = process.env.VAPID_PUBLIC_KEY?.trim() || null;
  const privateKey = process.env.VAPID_PRIVATE_KEY?.trim() || null;
  const subject = process.env.VAPID_SUBJECT?.trim() || 'mailto:support@splitr.app';

  if (!publicKey || !privateKey) {
    return {
      enabled: false,
      publicKey: null,
      privateKey: null,
      subject,
    };
  }

  return {
    enabled: true,
    publicKey,
    privateKey,
    subject,
  };
}

export function getPublicVapidInfo(): { enabled: boolean; publicKey: string | null } {
  const cfg = getVapidConfig();
  return {
    enabled: cfg.enabled,
    publicKey: cfg.enabled ? cfg.publicKey : null,
  };
}

/**
 * Builds a strictly privacy-safe Web Push payload containing zero amounts, emails, or PII.
 */
export function buildNudgePushPayload(groupId: string): NudgePushPayload {
  const cleanGroupId = String(groupId);
  return {
    kind: 'nudge',
    groupId: cleanGroupId,
    title: 'Splitr',
    body: 'You have a new payment reminder',
    url: `/?group=${cleanGroupId}`,
  };
}

function loadVapidPrivateKey(publicKey: string, privateKey: string): KeyObject {
  if (privateKey.includes('BEGIN')) {
    return createPrivateKey(privateKey);
  }
  const pubBuf = toBase64UrlBuffer(publicKey);
  if (pubBuf.length !== 65 || pubBuf[0] !== 0x04) {
    throw new Error('Invalid VAPID_PUBLIC_KEY format.');
  }
  const privBuf = toBase64UrlBuffer(privateKey);
  if (privBuf.length !== 32) {
    throw new Error('Invalid VAPID_PRIVATE_KEY format.');
  }
  return createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      x: pubBuf.subarray(1, 33).toString('base64url'),
      y: pubBuf.subarray(33, 65).toString('base64url'),
      d: privBuf.toString('base64url'),
    },
    format: 'jwk',
  });
}

export function createVapidAuthHeader(
  endpoint: string,
  config: { publicKey: string; privateKey: string; subject: string },
  ttlSeconds = 12 * 3600
): string {
  const audience = new URL(endpoint).origin;
  const headerB64 = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' }), 'utf8').toString(
    'base64url'
  );
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payloadB64 = Buffer.from(
    JSON.stringify({ aud: audience, exp, sub: config.subject }),
    'utf8'
  ).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const keyObj = loadVapidPrivateKey(config.publicKey, config.privateKey);
  const sigB64 = sign('sha256', Buffer.from(signingInput, 'utf8'), {
    key: keyObj,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url');

  return `vapid t=${signingInput}.${sigB64}, k=${config.publicKey}`;
}

export function encryptWebPushPayload(
  subscription: WebPushSubscriptionInput,
  plaintext: string | Buffer
): Buffer {
  const uaPublic = toBase64UrlBuffer(subscription.keys.p256dh);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) {
    throw new Error('Invalid push subscription p256dh key.');
  }
  const authSecret = toBase64UrlBuffer(subscription.keys.auth);
  if (authSecret.length !== 16) {
    throw new Error('Invalid push subscription auth secret.');
  }

  const ecdh = createECDH('prime256v1');
  const asPublic = ecdh.generateKeys();
  const ecdhSecret = ecdh.computeSecret(uaPublic);
  const salt = randomBytes(16);

  const keyInfo = Buffer.concat([
    Buffer.from('WebPush: info\0', 'utf8'),
    uaPublic,
    asPublic,
  ]);
  const ikm = Buffer.from(hkdfSync('sha256', ecdhSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(
    hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16)
  );
  const nonce = Buffer.from(
    hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12)
  );

  const plaintextBuf = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  const padded = Buffer.concat([plaintextBuf, Buffer.from([0x02])]);

  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final(), cipher.getAuthTag()]);

  const header = Buffer.alloc(16 + 4 + 1 + asPublic.length);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header.writeUInt8(asPublic.length, 20);
  asPublic.copy(header, 21);

  return Buffer.concat([header, encrypted]);
}

export async function sendPushToPerson(
  personId: string,
  payload: Pick<NudgePushPayload, 'groupId'>
): Promise<{ enabled: boolean; sent: number; pruned: number }> {
  const cfg = getVapidConfig();
  if (!cfg.enabled || !cfg.publicKey || !cfg.privateKey) {
    return { enabled: false, sent: 0, pruned: 0 };
  }

  const safePayload = buildNudgePushPayload(payload.groupId);
  const person = await Person.findById(personId).select('+pushSubscriptions').lean();
  const subs = Array.isArray(person?.pushSubscriptions) ? person.pushSubscriptions : [];
  if (subs.length === 0) {
    return { enabled: true, sent: 0, pruned: 0 };
  }

  const serializedPayload = JSON.stringify(safePayload);
  const expiredEndpoints: string[] = [];
  let sent = 0;

  for (const sub of subs) {
    if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) continue;
    try {
      const authHeader = createVapidAuthHeader(sub.endpoint, {
        publicKey: cfg.publicKey,
        privateKey: cfg.privateKey,
        subject: cfg.subject,
      });
      const body = encryptWebPushPayload(sub, serializedPayload);
      const result = await webPushTransport.send(sub.endpoint, {
        headers: {
          Authorization: authHeader,
          'Content-Encoding': 'aes128gcm',
          'Content-Type': 'application/octet-stream',
          TTL: '86400',
          Urgency: 'normal',
        },
        body,
      });

      if (result.status === 404 || result.status === 410) {
        expiredEndpoints.push(sub.endpoint);
      } else if (result.status >= 200 && result.status < 300) {
        sent += 1;
      } else {
        pushLogger.warn('web_push.unexpected_status', {
          personId,
          status: result.status,
        });
      }
    } catch (err) {
      pushLogger.warn('web_push.dispatch_error', {
        personId,
        error: serializeError(err),
      });
    }
  }

  if (expiredEndpoints.length > 0) {
    await Person.updateOne(
      { _id: personId },
      { $pull: { pushSubscriptions: { endpoint: { $in: expiredEndpoints } } } }
    );
    pushLogger.info('web_push.expired_subscriptions_pruned', {
      personId,
      prunedCount: expiredEndpoints.length,
    });
  }

  return {
    enabled: true,
    sent,
    pruned: expiredEndpoints.length,
  };
}
