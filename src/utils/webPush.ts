import { createHash, createPrivateKey } from 'crypto';
import dns from 'dns';
import type { ClientRequest, IncomingMessage } from 'http';
import https from 'https';
import net from 'net';
import webpush, { type Urgency } from 'web-push';
import type { NoticeKind } from '@/models/nudge';
import { Person } from '@/models/user';
import { getCoordinationAdapter } from '@/utils/coordination';
import { logger, serializeError } from '@/utils/logger';
import type { SecurityAlertEvent } from '@contract/index';
import type { LookupFunction } from 'net';

/** `dns.lookup` callback; Node calls it in either shape. */
type LookupDone = (err: null, address: unknown, family?: number) => void;

const pushLogger = logger.child({ component: 'webPush' });

const PUSH_REQUEST_TIMEOUT_MS = 5000;

/** Special-purpose / non-globally-routable IPv4 ranges (RFC 6890 et al.). */
const BLOCKED_V4_CIDRS: [string, number][] = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
  ['255.255.255.255', 32],
];

/**
 * Special-purpose IPv6 ranges. Every translation/tunnel prefix that can embed an IPv4
 * address (v4-compatible, NAT64, 6to4, Teredo) is blocked outright; IPv4-mapped
 * (::ffff:0:0/96) is unwrapped and re-checked against the IPv4 list instead.
 */
const BLOCKED_V6_CIDRS: [string, number][] = [
  ['::', 128],
  ['::1', 128],
  ['::', 96], // IPv4-compatible (deprecated)
  ['64:ff9b::', 96], // NAT64 well-known prefix
  ['64:ff9b:1::', 48], // NAT64 local-use
  ['100::', 64], // discard-only
  ['2001::', 32], // Teredo
  ['2001:db8::', 32], // documentation
  ['2002::', 16], // 6to4
  ['fc00::', 7], // ULA
  ['fe80::', 10], // link-local
  ['fec0::', 10], // site-local (deprecated)
  ['ff00::', 8], // multicast
];

const blockedV4 = new net.BlockList();
for (const [addr, prefix] of BLOCKED_V4_CIDRS) blockedV4.addSubnet(addr, prefix, 'ipv4');
const blockedV6 = new net.BlockList();
for (const [addr, prefix] of BLOCKED_V6_CIDRS) blockedV6.addSubnet(addr, prefix, 'ipv6');
const globalUnicastV6 = new net.BlockList();
globalUnicastV6.addSubnet('2000::', 3, 'ipv6');

/** Expands an IPv6 literal (optionally with an embedded dotted quad) into 8 hextets. */
function expandIPv6(ip: string): number[] | null {
  let s = ip;
  const dotted = s.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dotted) {
    if (net.isIPv4(dotted[1]) === false) return null;
    const o = dotted[1].split('.').map(Number);
    s = `${s.slice(0, -dotted[1].length)}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  const out = groups.map((g) => (/^[0-9a-f]{1,4}$/i.test(g) ? parseInt(g, 16) : NaN));
  return out.length === 8 && out.every((n) => !Number.isNaN(n)) ? out : null;
}

/**
 * True when `ip` is not a publicly routable unicast address (fails closed on anything
 * unparsable). Exported for tests.
 */
export function isBlockedPushIp(ip: string): boolean {
  const clean = String(ip).trim().toLowerCase().replace(/%.*$/, '');
  const version = net.isIP(clean);
  if (version === 4) {
    return blockedV4.check(clean, 'ipv4');
  }
  if (version === 6) {
    const h = expandIPv6(clean);
    if (!h) return true;
    // ::ffff:a.b.c.d (IPv4-mapped) → judge by the embedded IPv4 address.
    if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) {
      const v4 = `${h[6] >> 8}.${h[6] & 0xff}.${h[7] >> 8}.${h[7] & 0xff}`;
      return blockedV4.check(v4, 'ipv4');
    }
    const canonical = h.map((x) => x.toString(16)).join(':');
    if (blockedV6.check(canonical, 'ipv6')) return true;
    // Defense in depth: only 2000::/3 is allocated global unicast.
    return !globalUnicastV6.check(canonical, 'ipv6');
  }
  return true;
}

export function isValidPushEndpointUrl(raw: string): boolean {
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:') return false;
    if (url.username || url.password) return false;
    if (url.port && url.port !== '443') return false;
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host || !host.includes('.')) return false;
    if (net.isIP(host) !== 0) return false;
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localdomain')
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** Network primitives used by the push transport; replaceable in tests. */
export const pushNetDeps = {
  lookup: (hostname: string): Promise<{ address: string; family: number }[]> =>
    dns.promises.lookup(hostname, { all: true, verbatim: true }),
  request: https.request as (
    options: https.RequestOptions,
    callback: (res: IncomingMessage) => void
  ) => ClientRequest,
};

/**
 * Resolves the push host exactly once and returns a validated address to pin the
 * connection to. Rejects if ANY resolved address is non-public, so a rebinding/split
 * DNS answer cannot smuggle an internal target in alongside a public one.
 */
export async function resolvePinnedPushAddress(
  endpoint: string
): Promise<{ url: URL; address: string; family: 4 | 6 }> {
  if (!isValidPushEndpointUrl(endpoint)) {
    throw new Error('Blocked unsafe push endpoint URL.');
  }
  const url = new URL(endpoint);
  const records = await pushNetDeps.lookup(url.hostname);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('Push endpoint DNS resolution failed.');
  }
  for (const r of records) {
    if (!r || typeof r.address !== 'string' || isBlockedPushIp(r.address)) {
      throw new Error('Push endpoint resolves to a non-public network address.');
    }
  }
  const pinned = records[0];
  return { url, address: pinned.address, family: net.isIP(pinned.address) === 6 ? 6 : 4 };
}

function withDeadline<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(new Error('Push request timed out.'));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new Error('Push request timed out.'));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (v) => {
        signal.removeEventListener('abort', onAbort);
        resolve(v);
      },
      (e) => {
        signal.removeEventListener('abort', onAbort);
        reject(e);
      }
    );
  });
}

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
    const signal = AbortSignal.timeout(PUSH_REQUEST_TIMEOUT_MS);
    const { url, address, family } = await withDeadline(
      resolvePinnedPushAddress(endpoint),
      signal
    );
    const body = Buffer.from(requestInit.body);
    return new Promise<{ status: number }>((resolve, reject) => {
      const req = pushNetDeps.request(
        {
          protocol: 'https:',
          // Hostname (not the IP) drives the Host header, TLS SNI and certificate checks;
          // the custom lookup pins the TCP connection to the already-validated address so
          // no second DNS resolution can happen.
          hostname: url.hostname,
          servername: url.hostname,
          port: 443,
          path: `${url.pathname}${url.search}`,
          method: 'POST',
          headers: { ...requestInit.headers, 'Content-Length': String(body.length) },
          agent: false,
          signal,
          lookup: ((_host: string, opts: { all?: boolean } | LookupDone, cb: LookupDone) => {
            const done = typeof opts === 'function' ? opts : cb;
            if (opts && typeof opts === 'object' && opts.all) {
              done(null, [{ address, family }]);
            } else {
              done(null, address, family);
            }
          }) as unknown as LookupFunction,
        },
        (res) => {
          const status = res.statusCode ?? 0;
          res.resume(); // discard body; we only need the status
          if (status >= 300 && status < 400) {
            reject(new Error('Push endpoint redirect blocked.'));
            return;
          }
          resolve({ status });
        }
      );
      req.on('error', reject);
      req.end(body);
    });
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

export interface ExpenseConfirmPushPayload {
  kind: 'expense_confirm';
  groupId: string;
  title: 'Splitr';
  body: 'Someone added an expense listing you as payer. Confirm it in Splitr';
  url: string;
}

/**
 * Privacy-safe push asking a named payer to confirm a pending expense (no amounts, names or PII).
 */
export function buildExpenseConfirmPushPayload(groupId: string): ExpenseConfirmPushPayload {
  const cleanGroupId = String(groupId);
  return {
    kind: 'expense_confirm',
    groupId: cleanGroupId,
    title: 'Splitr',
    body: 'Someone added an expense listing you as payer. Confirm it in Splitr',
    url: `/?group=${cleanGroupId}`,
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

export interface ExpenseDisputedPushPayload {
  kind: 'expense_disputed';
  groupId: string;
  title: 'Splitr';
  body: 'Someone flagged an expense you added. Review it in Splitr';
  tag: string;
  url: string;
}

/** Privacy-safe push telling an expense's creator it was flagged (no amounts, names or reasons). */
export function buildExpenseDisputedPushPayload(groupId: string): ExpenseDisputedPushPayload {
  const cleanGroupId = String(groupId);
  return {
    kind: 'expense_disputed',
    groupId: cleanGroupId,
    title: 'Splitr',
    body: 'Someone flagged an expense you added. Review it in Splitr',
    tag: `splitr-flag-${cleanGroupId}`,
    url: `/?group=${cleanGroupId}`,
  };
}

const NOTICE_BODIES: Record<NoticeKind, string> = {
  expense_added: 'Someone added an expense that includes you. Check it in Splitr',
  expense_edited: 'Someone changed an expense that includes you. Check it in Splitr',
  expense_deleted: 'Someone deleted an expense that included you. Check it in Splitr',
  payment_voided: 'Someone undid a payment you made or received. Check it in Splitr',
};

/** Privacy-safe push about a changed expense or undone payment (no amounts, names or titles). */
export function buildNoticePushPayload(kind: NoticeKind, groupId: string) {
  const cleanGroupId = String(groupId);
  return {
    kind,
    groupId: cleanGroupId,
    title: 'Splitr',
    body: NOTICE_BODIES[kind],
    tag: `splitr-notice-${cleanGroupId}`,
    url: `/?group=${cleanGroupId}`,
  };
}

export interface SettlementPendingPushPayload {
  kind: 'settlement_pending';
  groupId: string;
  title: 'Splitr';
  body: 'A payment to you is waiting for your confirmation';
  tag: string;
  url: string;
}

/**
 * Privacy-safe payload telling a creditor that a debtor recorded a payment to them.
 * Like the nudge payload it carries zero amounts, names, emails, or other PII.
 */
export function buildSettlementPendingPushPayload(groupId: string): SettlementPendingPushPayload {
  const cleanGroupId = String(groupId);
  return {
    kind: 'settlement_pending',
    groupId: cleanGroupId,
    title: 'Splitr',
    body: 'A payment to you is waiting for your confirmation',
    tag: `splitr-settlement-${cleanGroupId}`,
    url: `/?group=${cleanGroupId}`,
  };
}

export interface MemberRecoveryIssuedPushPayload {
  kind: 'member_recovery_issued';
  groupId: string;
  title: 'Splitr';
  body: 'A recovery link was created for your account. If you did not request it, review your devices.';
  tag: string;
  url: string;
}

/**
 * Security alert sent when a group owner issues a device-recovery link for this member.
 * Fixed text only: no owner name, group name, email or token ever goes into the push.
 */
export function buildMemberRecoveryIssuedPushPayload(
  groupId: string
): MemberRecoveryIssuedPushPayload {
  const cleanGroupId = String(groupId);
  return {
    kind: 'member_recovery_issued',
    groupId: cleanGroupId,
    title: 'Splitr',
    body: 'A recovery link was created for your account. If you did not request it, review your devices.',
    tag: `splitr-recovery-${cleanGroupId}`,
    url: '/',
  };
}

/**
 * web-push wants the raw base64url key pair. The raw form is used as-is; for
 * deployments that configured a PEM private key, the raw P-256 scalar is derived.
 * Memoised per configured key pair so a fan-out doesn't re-parse keys per device.
 */
let resolvedVapidKeysCache: {
  input: string;
  keys: { publicKey: string; privateKey: string };
} | null = null;

export function resolveVapidKeys(
  publicKey: string,
  privateKey: string
): { publicKey: string; privateKey: string } {
  const input = `${publicKey}\n${privateKey}`;
  if (resolvedVapidKeysCache?.input === input) return resolvedVapidKeysCache.keys;

  const pubBuf = toBase64UrlBuffer(publicKey);
  if (pubBuf.length !== 65 || pubBuf[0] !== 0x04) {
    throw new Error('Invalid VAPID_PUBLIC_KEY format.');
  }
  let raw: Buffer;
  if (privateKey.includes('BEGIN')) {
    const jwk = createPrivateKey(privateKey).export({ format: 'jwk' });
    if (jwk.crv !== 'P-256' || typeof jwk.d !== 'string') {
      throw new Error('VAPID_PRIVATE_KEY must be a P-256 (prime256v1) key.');
    }
    raw = Buffer.from(jwk.d, 'base64url');
  } else {
    raw = toBase64UrlBuffer(privateKey);
  }
  if (raw.length !== 32) {
    throw new Error('Invalid VAPID_PRIVATE_KEY format.');
  }
  const keys = {
    publicKey: pubBuf.toString('base64url'),
    privateKey: raw.toString('base64url'),
  };
  resolvedVapidKeysCache = { input, keys };
  return keys;
}

export interface DeviceApprovalPushPayload {
  kind: 'device_approval_request';
  title: 'New sign-in request';
  body: string;
  tag: 'splitr-device-approval';
  url: '/';
}

const UNKNOWN_DEVICE_LABEL = 'a new device';

/**
 * The device label is typed by whoever requests the sign-in, so it is attacker-controlled text
 * shown in an OS notification. Only letters, spaces, parentheses and hyphens survive (no digits,
 * so no fake "approval code"; no dots, slashes or colons, so no URLs), max 40 characters.
 */
export function sanitizePushDeviceLabel(label: string | null | undefined): string {
  const cleaned = String(label ?? '')
    .normalize('NFKC')
    .replace(/[^\p{L} ()-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 40)
    .trim();
  return /\p{L}{2,}/u.test(cleaned) ? cleaned : UNKNOWN_DEVICE_LABEL;
}

/**
 * Security push to the account's trusted devices when a new device asks to sign in. Never
 * carries the approval code (the approver must read it off the new device's screen), the email,
 * or anything else that would help an attacker phish the approval.
 */
export function buildDeviceApprovalPushPayload(deviceLabel?: string | null): DeviceApprovalPushPayload {
  return {
    kind: 'device_approval_request',
    title: 'New sign-in request',
    body: `Someone is trying to sign in to Splitr on ${sanitizePushDeviceLabel(deviceLabel)}. Open Splitr to approve or deny.`,
    tag: 'splitr-device-approval',
    url: '/',
  };
}

export interface RecoverySignInPushPayload {
  kind: 'recovery_sign_in';
  title: 'New device signed in';
  body: string;
  tag: 'splitr-recovery-sign-in';
  url: '/';
}

/** Security push after a sign-in with the recovery email. Carries no address, only the device name. */
export function buildRecoverySignInPushPayload(deviceLabel?: string | null): RecoverySignInPushPayload {
  return {
    kind: 'recovery_sign_in',
    title: 'New device signed in',
    body: `Your recovery email was used to sign in on ${sanitizePushDeviceLabel(deviceLabel)}. If this wasn't you, open Splitr and check your devices.`,
    tag: 'splitr-recovery-sign-in',
    url: '/',
  };
}

/** The new device has no push subscription yet, so this reaches the other devices only. */
export function sendRecoverySignInPush(personId: string, deviceLabel?: string | null) {
  return deliverPush(personId, buildRecoverySignInPushPayload(deviceLabel), {
    urgency: 'high',
    topic: pushTopicFor('recovery_sign_in', personId),
    onlyTrustedDevices: true,
  });
}

export interface SecurityAlertPushPayload {
  kind: 'security_alert';
  title: string;
  body: string;
  tag: 'splitr-security-alert';
  url: '/';
}

const SECURITY_ALERT_PUSH: Record<SecurityAlertEvent, (device: string) => [title: string, what: string]> = {
  passkey_sign_in: (device) => ['New device signed in', `A passkey was used to sign in on ${device}.`],
  backup_code_sign_in: (device) => ['New device signed in', `A backup code was used to sign in on ${device}.`],
  link_sign_in: (device) => ['New device signed in', `A sign-in link was used on ${device}.`],
  email_code_sign_in: (device) => ['New device signed in', `An emailed code was used to sign in on ${device}.`],
  passkey_added: () => ['Passkey added', 'A passkey was added to your account.'],
  backup_codes_created: () => ['New backup codes', 'New backup codes were created for your account.'],
};

export function buildSecurityAlertPushPayload(
  event: SecurityAlertEvent,
  deviceLabel?: string | null
): SecurityAlertPushPayload {
  const [title, what] = SECURITY_ALERT_PUSH[event](sanitizePushDeviceLabel(deviceLabel));
  return {
    kind: 'security_alert',
    title,
    body: `${what} If this wasn't you, open Splitr and check your devices, passkeys and backup codes.`,
    tag: 'splitr-security-alert',
    url: '/',
  };
}

/** To every trusted device except the one that did it. */
export function sendSecurityAlertPush(
  personId: string,
  { event, kid, deviceLabel }: { event: SecurityAlertEvent; kid?: string; deviceLabel?: string }
) {
  return deliverPush(personId, buildSecurityAlertPushPayload(event, deviceLabel), {
    urgency: 'high',
    topic: pushTopicFor('security_alert', personId),
    onlyTrustedDevices: true,
    exceptKid: kid,
  });
}

export type PushKind =
  | 'nudge'
  | 'settlement_pending'
  | 'expense_confirm'
  | 'expense_disputed'
  | NoticeKind
  | 'member_recovery_issued'
  | 'device_approval_request'
  | 'recovery_sign_in'
  | 'security_alert';

/**
 * Push-service collapse key: an undelivered message for the same kind+group is
 * replaced instead of piling up while the device is offline. Hashed so no ids
 * leak to the push service; web-push requires <= 32 base64url characters.
 */
export function pushTopicFor(kind: PushKind, groupId: string): string {
  return createHash('sha256').update(`${kind}:${groupId}`).digest('base64url').slice(0, 32);
}

/**
 * Builds the encrypted (aes128gcm) body and VAPID-signed headers using the
 * `web-push` library. Only request construction is delegated: the HTTP send
 * stays on {@link webPushTransport}, which pins DNS and blocks SSRF targets.
 */
export function buildWebPushRequest(
  subscription: WebPushSubscriptionInput,
  payload: string,
  config: { publicKey: string; privateKey: string; subject: string },
  options: { ttlSeconds?: number; urgency?: Urgency; topic?: string } = {}
): { headers: Record<string, string>; body: Uint8Array } {
  const details = webpush.generateRequestDetails(
    { endpoint: subscription.endpoint, keys: subscription.keys },
    payload,
    {
      vapidDetails: {
        subject: config.subject,
        ...resolveVapidKeys(config.publicKey, config.privateKey),
      },
      TTL: options.ttlSeconds ?? 86400,
      urgency: options.urgency ?? 'normal',
      contentEncoding: 'aes128gcm',
      ...(options.topic ? { topic: options.topic } : {}),
    }
  );
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(details.headers ?? {})) {
    if (value !== undefined && value !== null) headers[name] = String(value);
  }
  return { headers, body: details.body ? new Uint8Array(details.body) : new Uint8Array() };
}

export async function sendPushToPerson(
  personId: string,
  payload: Pick<NudgePushPayload, 'groupId'> & {
    kind?: 'nudge' | 'settlement_pending' | 'expense_confirm' | 'expense_disputed' | NoticeKind | 'member_recovery_issued';
  }
): Promise<{ enabled: boolean; sent: number; pruned: number }> {
  // Always rebuild from a fixed template so callers can never leak amounts/PII into a push.
  const safePayload =
    payload.kind === 'settlement_pending'
      ? buildSettlementPendingPushPayload(payload.groupId)
      : payload.kind === 'expense_confirm'
        ? buildExpenseConfirmPushPayload(payload.groupId)
        : payload.kind === 'expense_disputed'
          ? buildExpenseDisputedPushPayload(payload.groupId)
        : payload.kind === 'member_recovery_issued'
          ? buildMemberRecoveryIssuedPushPayload(payload.groupId)
        : payload.kind && payload.kind !== 'nudge'
          ? buildNoticePushPayload(payload.kind, payload.groupId)
          : buildNudgePushPayload(payload.groupId);
  return deliverPush(personId, safePayload, {
    // Security alerts should wake the device; everything else can wait for
    // the push service's normal (battery-friendly) delivery.
    urgency: safePayload.kind === 'member_recovery_issued' ? 'high' : 'normal',
    topic: pushTopicFor(safePayload.kind, safePayload.groupId),
  });
}

/** Approval pushes per account per window (on top of the approval-request resend cooldown). */
export const MAX_DEVICE_APPROVAL_PUSHES = 3;
export const DEVICE_APPROVAL_PUSH_WINDOW_MS = 10 * 60 * 1000;

/**
 * Tells the account's trusted devices (subscriptions registered by a still-current account key,
 * or legacy ones without a kid) that a new device is asking to sign in. Capped per account so a
 * stranger repeatedly typing someone's email cannot spam their phone.
 */
export async function sendDeviceApprovalPush(
  personId: string,
  deviceLabel?: string | null
): Promise<{ enabled: boolean; sent: number; pruned: number; capped?: boolean }> {
  const cfg = getVapidConfig();
  if (!cfg.enabled) return { enabled: false, sent: 0, pruned: 0 };
  const count = await getCoordinationAdapter().incrementWindow(
    `approval-push:${personId}`,
    DEVICE_APPROVAL_PUSH_WINDOW_MS
  );
  if (count > MAX_DEVICE_APPROVAL_PUSHES) {
    pushLogger.info('web_push.device_approval_capped', { personId, count });
    return { enabled: true, sent: 0, pruned: 0, capped: true };
  }
  return deliverPush(personId, buildDeviceApprovalPushPayload(deviceLabel), {
    urgency: 'high',
    topic: pushTopicFor('device_approval_request', personId),
    // Shorter TTL: the request itself expires in minutes.
    ttlSeconds: 600,
    onlyTrustedDevices: true,
  });
}

async function deliverPush(
  personId: string,
  safePayload: { kind: PushKind },
  opts: {
    urgency: Urgency;
    topic: string;
    ttlSeconds?: number;
    onlyTrustedDevices?: boolean;
    exceptKid?: string;
  }
): Promise<{ enabled: boolean; sent: number; pruned: number }> {
  const cfg = getVapidConfig();
  if (!cfg.enabled || !cfg.publicKey || !cfg.privateKey) {
    return { enabled: false, sent: 0, pruned: 0 };
  }

  const person = await Person.findById(personId).select('+pushSubscriptions').lean();
  let subs = Array.isArray(person?.pushSubscriptions) ? person.pushSubscriptions : [];
  if (opts.onlyTrustedDevices) {
    const trustedKids = new Set(
      (Array.isArray(person?.publicKeys) ? person.publicKeys : []).map((k) => k?.kid)
    );
    subs = subs.filter((s) => !s?.kid || trustedKids.has(s.kid));
  }
  if (opts.exceptKid) subs = subs.filter((s) => s?.kid !== opts.exceptKid);
  if (subs.length === 0) {
    return { enabled: true, sent: 0, pruned: 0 };
  }

  const serializedPayload = JSON.stringify(safePayload);
  const expiredEndpoints: string[] = [];
  let sent = 0;

  for (const sub of subs) {
    if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) continue;
    try {
      const request = buildWebPushRequest(
        { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } },
        serializedPayload,
        { publicKey: cfg.publicKey, privateKey: cfg.privateKey, subject: cfg.subject },
        {
          ttlSeconds: opts.ttlSeconds ?? 86400,
          urgency: opts.urgency,
          topic: opts.topic,
        }
      );
      const result = await webPushTransport.send(sub.endpoint, request);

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
