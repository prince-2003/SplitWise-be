import { createHash, randomBytes } from 'crypto';
import type { InlineImage } from './template';

/**
 * Minimal Gmail API sender over HTTPS (SMTP is blocked on the host).
 *
 * - Access token: OAuth2 refresh-token grant against oauth2.googleapis.com, cached in-process until
 *   shortly before it expires (one refresh per ~hour, not per email).
 * - Send: users.messages.send with a base64url RFC 2822 MIME message (multipart/alternative).
 *
 * Nothing in this module logs; callers decide what to log. Errors carry only an HTTP status and a
 * short machine-readable reason, never the recipient, message body, tokens or credentials.
 */

export const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GMAIL_SEND_URL = 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send';
export const GMAIL_HTTP_TIMEOUT_MS = 10_000;
/** Refresh the cached access token this long before Google says it expires. */
const TOKEN_EXPIRY_SKEW_MS = 60_000;

export interface GmailConfig {
  clientId: string;
  clientSecret: string;
  refreshToken: string;
  /** Bare sender address, e.g. `no-reply@example.com`. */
  sender: string;
  /** Display name for the From header (default "Splitr"). */
  senderName?: string;
}

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
  html: string;
  /** Images referenced from the HTML as cid:<cid>; sent in a multipart/related part. */
  inlineImages?: InlineImage[];
}

export class EmailSendError extends Error {
  constructor(
    readonly stage: 'token' | 'send',
    readonly status: number | null,
    readonly reason: string
  ) {
    super(`Email ${stage} failed (${status ?? 'network'}: ${reason})`);
    this.name = 'EmailSendError';
  }
}

type FetchLike = typeof fetch;

// Deliberately strict: no quotes, spaces, angle brackets, commas or CR/LF, so the value can be
// placed in an address header verbatim (header injection is impossible).
const SIMPLE_ADDRESS = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

export function isSimpleEmailAddress(value: string): boolean {
  return typeof value === 'string' && value.length <= 254 && SIMPLE_ADDRESS.test(value);
}

/** RFC 2047 "B" encoding for header text that is not plain printable ASCII. */
export function encodeHeaderText(value: string): string {
  if (/[\r\n]/.test(value)) {
    throw new Error('Header values must not contain line breaks.');
  }
  if (/^[\x20-\x7E]*$/.test(value)) return value;
  // Split on whole code points so no encoded-word exceeds ~75 chars or cuts a UTF-8 sequence.
  const words: string[] = [];
  let chunk = '';
  for (const ch of Array.from(value)) {
    if (Buffer.byteLength(chunk + ch, 'utf8') > 45) {
      words.push(chunk);
      chunk = '';
    }
    chunk += ch;
  }
  if (chunk) words.push(chunk);
  return words
    .map((w) => `=?UTF-8?B?${Buffer.from(w, 'utf8').toString('base64')}?=`)
    .join('\r\n ');
}

function formatDisplayName(name: string): string {
  if (/^[A-Za-z0-9 !#$%&'*+/=?^_`{|}~-]+$/.test(name)) return name;
  if (/^[\x20-\x7E]*$/.test(name) && !/[\r\n]/.test(name)) {
    return `"${name.replace(/(["\\])/g, '\\$1')}"`;
  }
  return encodeHeaderText(name);
}

function base64Lines(value: string | Buffer): string {
  const b64 = (typeof value === 'string' ? Buffer.from(value, 'utf8') : value).toString('base64');
  return (b64.match(/.{1,76}/g) || []).join('\r\n');
}

export function toBase64Url(value: string | Buffer): string {
  return Buffer.from(value).toString('base64url');
}

/** Builds an RFC 2822 multipart/alternative message (CRLF line endings, base64 bodies). */
export function buildMimeMessage(
  config: Pick<GmailConfig, 'sender' | 'senderName'>,
  email: OutgoingEmail
): string {
  if (!isSimpleEmailAddress(config.sender)) throw new Error('Invalid sender address.');
  if (!isSimpleEmailAddress(email.to)) throw new Error('Invalid recipient address.');
  const boundary = `splitr_${randomBytes(12).toString('hex')}`;
  const headers = [
    `From: ${formatDisplayName(config.senderName || 'Splitr')} <${config.sender}>`,
    `To: <${email.to}>`,
    `Subject: ${encodeHeaderText(email.subject)}`,
    // Date and Message-ID are left to Gmail: a self-made @gmail.com Message-ID looks forged.
    'MIME-Version: 1.0',
    'Auto-Submitted: auto-generated',
    'X-Auto-Response-Suppress: All',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
  ];
  const textPart = (b: string, type: string, body: string) =>
    [
      `--${b}`,
      `Content-Type: ${type}; charset=UTF-8`,
      'Content-Transfer-Encoding: base64',
      '',
      base64Lines(body),
    ].join('\r\n');
  // Only well-formed CIDs/filenames reach the headers (no quotes, spaces or line breaks).
  const images = (email.inlineImages ?? []).filter(
    (img) => /^[A-Za-z0-9._@-]+$/.test(img.cid) && /^[A-Za-z0-9._-]+$/.test(img.filename)
  );
  // multipart/alternative { text/plain, HTML } where HTML is text/html or, with inline images,
  // multipart/related { text/html, image/png with Content-ID ... }.
  let htmlPart: string;
  if (images.length === 0) {
    htmlPart = textPart(boundary, 'text/html', email.html);
  } else {
    const related = `splitr_rel_${randomBytes(12).toString('hex')}`;
    htmlPart = [
      `--${boundary}`,
      `Content-Type: multipart/related; boundary="${related}"`,
      '',
      textPart(related, 'text/html', email.html),
      ...images.map((img) =>
        [
          `--${related}`,
          `Content-Type: ${img.contentType}; name="${img.filename}"`,
          'Content-Transfer-Encoding: base64',
          `Content-ID: <${img.cid}>`,
          `Content-Disposition: inline; filename="${img.filename}"`,
          '',
          base64Lines(Buffer.from(img.base64, 'base64')),
        ].join('\r\n')
      ),
      `--${related}--`,
    ].join('\r\n');
  }
  return [
    ...headers,
    '',
    textPart(boundary, 'text/plain', email.text),
    htmlPart,
    `--${boundary}--`,
    '',
  ].join('\r\n');
}

let cachedToken: { key: string; value: string; expiresAt: number } | null = null;

/** Test hook: forget the cached access token. */
export function resetGmailTokenCache(): void {
  cachedToken = null;
}

const cacheKey = (config: GmailConfig) =>
  createHash('sha256').update(`${config.clientId}\n${config.refreshToken}`).digest('hex');

/** Keeps only a short identifier-like reason from a Google error body (never free text). */
function safeReason(raw: unknown): string {
  if (typeof raw !== 'string') return 'unknown';
  const cleaned = raw.replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 40);
  return cleaned || 'unknown';
}

/** The fields used from Google's replies. */
type GoogleReply = { access_token?: string; expires_in?: number; id?: string; error?: string | { status?: string; message?: string } } | null;

async function readJson(res: Response): Promise<GoogleReply> {
  try {
    return (await res.json()) as GoogleReply;
  } catch {
    return null;
  }
}

async function postWithTimeout(fetchImpl: FetchLike, url: string, init: RequestInit) {
  return fetchImpl(url, { ...init, signal: AbortSignal.timeout(GMAIL_HTTP_TIMEOUT_MS) });
}

export async function getGmailAccessToken(
  config: GmailConfig,
  fetchImpl: FetchLike = fetch,
  nowMs: number = Date.now()
): Promise<string> {
  const key = cacheKey(config);
  if (cachedToken && cachedToken.key === key && cachedToken.expiresAt > nowMs) {
    return cachedToken.value;
  }
  let res: Response;
  try {
    res = await postWithTimeout(fetchImpl, GOOGLE_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: config.clientId,
        client_secret: config.clientSecret,
        refresh_token: config.refreshToken,
      }).toString(),
    });
  } catch (err) {
    throw new EmailSendError('token', null, (err as Error)?.name === 'TimeoutError' ? 'timeout' : 'network');
  }
  const body = await readJson(res);
  if (!res.ok || typeof body?.access_token !== 'string' || !body.access_token) {
    throw new EmailSendError('token', res.status, safeReason(body?.error));
  }
  const expiresInSec = Number(body.expires_in);
  const lifetimeMs = Number.isFinite(expiresInSec) && expiresInSec > 0 ? expiresInSec * 1000 : 3_600_000;
  cachedToken = {
    key,
    value: body.access_token,
    expiresAt: nowMs + Math.max(0, lifetimeMs - TOKEN_EXPIRY_SKEW_MS),
  };
  return body.access_token;
}

/** Sends one message; retries once with a fresh token if Gmail rejects the cached one (401). */
export async function sendGmailMessage(
  config: GmailConfig,
  email: OutgoingEmail,
  fetchImpl: FetchLike = fetch
): Promise<{ id: string | null }> {
  const raw = toBase64Url(buildMimeMessage(config, email));
  for (let attempt = 1; attempt <= 2; attempt++) {
    const token = await getGmailAccessToken(config, fetchImpl);
    let res: Response;
    try {
      res = await postWithTimeout(fetchImpl, GMAIL_SEND_URL, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ raw }),
      });
    } catch (err) {
      throw new EmailSendError('send', null, (err as Error)?.name === 'TimeoutError' ? 'timeout' : 'network');
    }
    if (res.status === 401 && attempt === 1) {
      resetGmailTokenCache();
      continue;
    }
    const body = await readJson(res);
    if (!res.ok) {
      throw new EmailSendError('send', res.status, safeReason((body?.error as { status?: string } | undefined)?.status ?? body?.error));
    }
    return { id: typeof body?.id === 'string' ? body.id : null };
  }
  throw new EmailSendError('send', 401, 'unauthorized');
}
