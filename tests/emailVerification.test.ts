import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createECDH, generateKeyPairSync, randomBytes } from 'crypto';
import { createDeviceLinkToken } from '@/services/group/devices';
import { createApp } from '@/app';
import { Person } from '@/models/user';
import {
  EMAIL_CODE_ERRORS,
  MAX_EMAIL_CODE_SENDS_PER_IP,
} from '@/services/emailVerification';
import { unlockInvitedGroups } from '@/services/deviceAuth/accountLinks';
import { getMyGroups } from '@/services/user';
import { emailDelivery, EmailUnavailableError, renderCodeEmail } from '@/utils/email';
import {
  buildMimeMessage,
  encodeHeaderText,
  GMAIL_SEND_URL,
  GOOGLE_TOKEN_URL,
  resetGmailTokenCache,
  sendGmailMessage,
} from '@/utils/email/gmail';
import { escapeHtml } from '@/utils/email/template';
import {
  buildDeviceApprovalPushPayload,
  MAX_DEVICE_APPROVAL_PUSHES,
  sendDeviceApprovalPush,
  webPushTransport,
} from '@/utils/webPush';
import { resetCoordinationAdapter } from '@/utils/coordination';
import { buildDeletedEmail } from '@/utils/accountConstants';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { redactSensitive } from '@/utils/logger';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';

type Actor = { personId: string; keyPair: TestKeyPair };

interface Harness {
  db: InMemoryMongoStore;
  baseUrl: string;
  /** Codes "emailed" so far (the delivery seam is mocked: nothing is ever sent). */
  sent: { to: string; code: string; purpose: string }[];
  close: () => Promise<void>;
}

async function boot(t: any): Promise<Harness> {
  const db = new InMemoryMongoStore();
  db.install(t);
  await resetCoordinationAdapter();
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyGroupKicked', () => true);
  const sent: Harness['sent'] = [];
  t.mock.method(emailDelivery, 'sendCodeEmail', async (input: any) => {
    sent.push({ to: input.to, code: input.code, purpose: input.purpose });
    return 'logged';
  });
  const server = http.createServer(createApp());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const { port } = server.address() as { port: number };
  return {
    db,
    baseUrl: `http://127.0.0.1:${port}`,
    sent,
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()));
      await resetCoordinationAdapter();
    },
  };
}

async function post(baseUrl: string, path: string, body: unknown, headers: Record<string, string> = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null, headers: res.headers };
}

async function signedFetch(
  baseUrl: string,
  method: string,
  apiPath: string,
  actor: Actor,
  body?: unknown,
  extraHeaders: Record<string, string> = {}
) {
  const rawBody = body !== undefined ? JSON.stringify(body) : '';
  const nonce = `n-${newObjectId()}`;
  const timestamp = String(Date.now());
  const headers: Record<string, string> = {
    'x-person-id': actor.personId,
    'x-nonce': nonce,
    'x-timestamp': timestamp,
    'x-signature': actor.keyPair.signHttp(method, apiPath, nonce, rawBody, timestamp),
    ...extraHeaders,
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${apiPath}`, {
    method,
    headers,
    ...(body !== undefined ? { body: rawBody } : {}),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null, headers: res.headers };
}

/** request + verify over HTTP; returns the emailProofToken. */
async function proveEmail(h: Harness, email: string, purpose = 'sign_in') {
  await resetCoordinationAdapter(); // fresh send limits: these flows are not about rate limiting
  const req = await post(h.baseUrl, '/users/email-code/request', { email, purpose });
  assert.equal(req.status, 202, JSON.stringify(req.json));
  const code = h.sent[h.sent.length - 1].code;
  const ver = await post(h.baseUrl, '/users/email-code/verify', { email, purpose, code });
  assert.equal(ver.status, 200, JSON.stringify(ver.json));
  return ver.json.emailProofToken as string;
}

async function signUp(h: Harness, name: string, email: string, kp = generateTestKeyPair()): Promise<Actor> {
  const res = await post(h.baseUrl, '/users', {
    name,
    email,
    publicKeyJwk: kp.publicKeyJwk,
    emailProofToken: await seedEmailProof(email),
  });
  assert.equal(res.status, 201);
  assert.equal(res.json.keyRegistered, true);
  return { personId: res.json._id, keyPair: kp };
}

const personKey = (kp: TestKeyPair, label = 'Old phone') => {
  const { safeJwk, kid } = parsePublicKeyJwk(kp.publicKeyJwk);
  return { kid, jwk: safeJwk, label, addedAt: new Date().toISOString() };
};
const balanceKey = (kp: TestKeyPair, trustedForAccount: boolean) => ({
  ...personKey(kp),
  trustedForAccount,
});

/** Gives an existing member a live claim link (as if it had been issued before they signed up). */
function openSeat(db: InMemoryMongoStore, groupId: string, personId: string): string {
  const seat = db.collections.balances.find((b) => String(b.person) === personId && String(b.group) === groupId);
  seat.claimToken = `tok-${newObjectId()}`;
  seat.claimTokenExpiresAt = new Date(Date.now() + 60 * 60 * 1000);
  return seat.claimToken;
}

/** A pre-verification ("legacy") account: trusted key, no emailVerifiedAt, one group it already uses. */
function seedLegacyAccount(db: InMemoryMongoStore, email: string, kp: TestKeyPair, upiId: string | null = null) {
  const personId = newObjectId();
  const groupId = newObjectId();
  db.collections.persons.push({
    _id: personId,
    name: 'Legacy',
    email,
    publicKeys: [personKey(kp)],
    upiId,
    emailVerifiedAt: null,
  });
  db.collections.groups.push({
    _id: groupId,
    name: 'Old group',
    owner: personId,
    members: [personId],
    groupSecret: `sec-${groupId}`,
  });
  db.collections.balances.push({
    _id: newObjectId(),
    person: personId,
    group: groupId,
    publicKeys: [balanceKey(kp, true)],
    claimToken: null,
  });
  return { personId, groupId };
}

describe('email codes: request / verify', () => {
  it('happy path: 202 for any email, 6-digit code, single-use code -> single-use proof; nothing stored in clear', async (t) => {
    const h = await boot(t);
    try {
      const req = await post(h.baseUrl, '/users/email-code/request', { email: '  Ann@Example.COM ' });
      assert.equal(req.status, 202);
      assert.deepEqual(req.json, { sent: true, expiresInSeconds: 600, resendAfterSeconds: 60 });
      assert.equal(h.sent.length, 1);
      assert.equal(h.sent[0].to, 'ann@example.com');
      assert.equal(h.sent[0].purpose, 'sign_in');
      assert.match(h.sent[0].code, /^\d{6}$/);

      const stored = JSON.stringify(h.db.collections.emailVerifications);
      assert.equal(stored.includes('ann@example.com'), false, 'email must be stored hashed');
      assert.equal(stored.includes(`"${h.sent[0].code}"`), false, 'code must be stored hashed');

      const ver = await post(h.baseUrl, '/users/email-code/verify', {
        email: 'ann@example.com',
        code: h.sent[0].code,
      });
      assert.equal(ver.status, 200);
      assert.equal(ver.json.expiresInSeconds, 900);
      assert.ok(Buffer.from(ver.json.emailProofToken, 'base64url').length >= 32);
      assert.equal(JSON.stringify(h.db.collections.emailVerifications).includes(ver.json.emailProofToken), false);

      // The code is single-use.
      const again = await post(h.baseUrl, '/users/email-code/verify', {
        email: 'ann@example.com',
        code: h.sent[0].code,
      });
      assert.equal(again.status, 400);
      assert.equal(again.json.code, EMAIL_CODE_ERRORS.EXPIRED);
    } finally {
      await h.close();
    }
  });

  it('wrong code counts attempts; the 5th wrong guess kills the code (even the right one then fails)', async (t) => {
    const h = await boot(t);
    try {
      await post(h.baseUrl, '/users/email-code/request', { email: 'bo@example.com' });
      const code = h.sent[0].code;
      const wrong = code === '000000' ? '111111' : '000000';
      for (let i = 1; i <= 4; i++) {
        const r = await post(h.baseUrl, '/users/email-code/verify', { email: 'bo@example.com', code: wrong });
        assert.equal(r.status, 400);
        assert.equal(r.json.code, EMAIL_CODE_ERRORS.INVALID);
        assert.equal(r.json.attemptsRemaining, 5 - i);
      }
      const fifth = await post(h.baseUrl, '/users/email-code/verify', { email: 'bo@example.com', code: wrong });
      assert.equal(fifth.json.code, EMAIL_CODE_ERRORS.ATTEMPTS_EXCEEDED);
      const right = await post(h.baseUrl, '/users/email-code/verify', { email: 'bo@example.com', code });
      assert.equal(right.status, 400);
      assert.equal(right.json.code, EMAIL_CODE_ERRORS.EXPIRED);

      // Malformed codes never reach the service.
      const bad = await post(h.baseUrl, '/users/email-code/verify', { email: 'bo@example.com', code: '12ab56' });
      assert.equal(bad.status, 400);
    } finally {
      await h.close();
    }
  });

  it('expired code and expired proof are rejected; a new code replaces the previous one', async (t) => {
    const h = await boot(t);
    try {
      await post(h.baseUrl, '/users/email-code/request', { email: 'cy@example.com' });
      h.db.collections.emailVerifications[0].codeExpiresAt = new Date(Date.now() - 1000);
      const expired = await post(h.baseUrl, '/users/email-code/verify', {
        email: 'cy@example.com',
        code: h.sent[0].code,
      });
      assert.equal(expired.json.code, EMAIL_CODE_ERRORS.EXPIRED);

      // New code (after the cooldown) supersedes the old one.
      await resetCoordinationAdapter();
      await post(h.baseUrl, '/users/email-code/request', { email: 'cy@example.com' });
      await resetCoordinationAdapter();
      await post(h.baseUrl, '/users/email-code/request', { email: 'cy@example.com' });
      const [, older, newer] = h.sent.map((s) => s.code);
      if (older !== newer) {
        const stale = await post(h.baseUrl, '/users/email-code/verify', { email: 'cy@example.com', code: older });
        assert.equal(stale.status, 400);
      }
      const ok = await post(h.baseUrl, '/users/email-code/verify', { email: 'cy@example.com', code: newer });
      assert.equal(ok.status, 200);

      // Proof past its 15 minutes cannot create an account.
      h.db.collections.emailVerifications[0].proofExpiresAt = new Date(Date.now() - 1000);
      const kp = generateTestKeyPair();
      const late = await post(h.baseUrl, '/users', {
        name: 'Cy',
        email: 'cy@example.com',
        publicKeyJwk: kp.publicKeyJwk,
        emailProofToken: ok.json.emailProofToken,
      });
      assert.equal(late.status, 400);
      assert.equal(late.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
      assert.equal(h.db.collections.persons.length, 0);
    } finally {
      await h.close();
    }
  });

  it('rate limits: 60 s cooldown, 3 sends per email per hour, 10 per IP per hour (429 + Retry-After)', async (t) => {
    const h = await boot(t);
    const realNow = Date.now.bind(Date);
    let offset = 0;
    t.mock.method(Date, 'now', () => realNow() + offset);
    try {
      const first = await post(h.baseUrl, '/users/email-code/request', { email: 'dee@example.com' });
      assert.equal(first.status, 202);
      const cooldown = await post(h.baseUrl, '/users/email-code/request', { email: 'dee@example.com' });
      assert.equal(cooldown.status, 429);
      assert.equal(cooldown.json.code, EMAIL_CODE_ERRORS.COOLDOWN);
      assert.equal(cooldown.headers.get('retry-after'), '60');

      offset += 61_000;
      assert.equal((await post(h.baseUrl, '/users/email-code/request', { email: 'dee@example.com' })).status, 202);
      offset += 61_000;
      assert.equal((await post(h.baseUrl, '/users/email-code/request', { email: 'dee@example.com' })).status, 202);
      offset += 61_000;
      const fourth = await post(h.baseUrl, '/users/email-code/request', { email: 'dee@example.com' });
      assert.equal(fourth.status, 429);
      assert.equal(fourth.json.code, EMAIL_CODE_ERRORS.RATE_LIMITED);
      assert.equal(h.sent.length, 3);

      // Per IP: 10 requests per hour across any addresses (5 used above, incl. the refused ones).
      let status = 0;
      let i = 0;
      while (status !== 429 && i < 20) {
        status = (await post(h.baseUrl, '/users/email-code/request', { email: `ip${i++}@example.com` })).status;
      }
      assert.equal(status, 429);
      assert.equal(5 + i, MAX_EMAIL_CODE_SENDS_PER_IP + 1);
    } finally {
      await h.close();
    }
  });

  it('a new request re-sends a still-valid code (never overwrites it) and send counters survive a restart', async (t) => {
    const h = await boot(t);
    try {
      await post(h.baseUrl, '/users/email-code/request', { email: 'eve@example.com' });
      const doc = () => h.db.collections.emailVerifications[0];
      const hash = doc().codeHash;
      const wrong = h.sent[0].code === '000000' ? '111111' : '000000';
      await post(h.baseUrl, '/users/email-code/verify', { email: 'eve@example.com', code: wrong });
      assert.equal(doc().attempts, 1);

      await resetCoordinationAdapter(); // "restart": in-memory cooldowns and counters are gone
      assert.equal((await post(h.baseUrl, '/users/email-code/request', { email: 'eve@example.com' })).status, 202);
      assert.equal(h.sent.length, 2);
      assert.equal(h.sent[1].code, h.sent[0].code, 'same code re-sent');
      assert.equal(doc().codeHash, hash);
      assert.equal(doc().attempts, 1, 'a resend does not reset the attempt budget');
      assert.equal(doc().sendCount, 2);

      await resetCoordinationAdapter();
      assert.equal((await post(h.baseUrl, '/users/email-code/request', { email: 'eve@example.com' })).status, 202);
      await resetCoordinationAdapter();
      const fourth = await post(h.baseUrl, '/users/email-code/request', { email: 'eve@example.com' });
      assert.equal(fourth.status, 429);
      assert.equal(fourth.json.code, EMAIL_CODE_ERRORS.RATE_LIMITED);

      const ok = await post(h.baseUrl, '/users/email-code/verify', { email: 'eve@example.com', code: h.sent[0].code });
      assert.equal(ok.status, 200);
    } finally {
      await h.close();
    }
  });

  it('daily guess cap counts only guesses against a live code (calls without a code cost the owner nothing)', async (t) => {
    const h = await boot(t);
    const realNow = Date.now.bind(Date);
    let offset = 0;
    t.mock.method(Date, 'now', () => realNow() + offset);
    try {
      for (let i = 0; i < 40; i++) {
        const r = await post(h.baseUrl, '/users/email-code/verify', { email: 'gus@example.com', code: '123456' });
        assert.equal(r.json.code, EMAIL_CODE_ERRORS.EXPIRED);
      }
      // 6 codes x 5 wrong guesses = 30 counted guesses (the daily cap), then the next guess is refused.
      for (let c = 0; c < 7; c++) {
        offset += 61 * 60_000; // past the cooldown and the hourly send window
        assert.equal((await post(h.baseUrl, '/users/email-code/request', { email: 'gus@example.com' })).status, 202);
        const code = h.sent[h.sent.length - 1].code;
        const wrong = code === '000000' ? '111111' : '000000';
        if (c < 6) {
          for (let i = 0; i < 5; i++) {
            await post(h.baseUrl, '/users/email-code/verify', { email: 'gus@example.com', code: wrong });
          }
        } else {
          const capped = await post(h.baseUrl, '/users/email-code/verify', { email: 'gus@example.com', code });
          assert.equal(capped.status, 429);
          assert.equal(capped.json.code, EMAIL_CODE_ERRORS.RATE_LIMITED);
          // Tripping the cap must not destroy the stored code, nor use up one of its tries.
          for (let i = 0; i < 5; i++) {
            await post(h.baseUrl, '/users/email-code/verify', { email: 'gus@example.com', code: wrong });
          }
          assert.ok(h.db.collections.emailVerifications[0].codeHash);
          assert.equal(h.db.collections.emailVerifications[0].attempts, 0);
        }
      }
    } finally {
      await h.close();
    }
  });

  it('does not reveal whether an account exists (known, unknown and deleted addresses look identical)', async (t) => {
    const h = await boot(t);
    try {
      await signUp(h, 'Known', 'known@example.com');
      const deleted = buildDeletedEmail(newObjectId());
      h.db.collections.persons.push({ _id: newObjectId(), name: 'Deleted user', email: deleted, publicKeys: [] });

      const bodies: string[] = [];
      for (const email of ['known@example.com', 'nobody@example.com', deleted]) {
        const r = await post(h.baseUrl, '/users/email-code/request', { email });
        assert.equal(r.status, 202);
        bodies.push(JSON.stringify(r.json));
      }
      assert.equal(new Set(bodies).size, 1);
      // Deleted-account placeholders are not mailboxes: nothing is sent there.
      assert.deepEqual(h.sent.map((s) => s.to), ['known@example.com', 'nobody@example.com']);

      // POST /users without proof: identical answer for a new and an existing email, and no write.
      const kp = generateTestKeyPair();
      const forNew = await post(h.baseUrl, '/users', { name: 'X', email: 'nobody@example.com', publicKeyJwk: kp.publicKeyJwk });
      const forKnown = await post(h.baseUrl, '/users', { name: 'X', email: 'known@example.com', publicKeyJwk: kp.publicKeyJwk });
      assert.deepEqual(forNew.json, { keyRegistered: false });
      assert.deepEqual(forKnown.json, { keyRegistered: false });
      assert.equal(h.db.collections.persons.some((p) => p.email === 'nobody@example.com'), false);
    } finally {
      await h.close();
    }
  });

  it('answers 503 EMAIL_UNAVAILABLE in production when Gmail credentials are missing', async (t) => {
    const h = await boot(t);
    const prev = process.env.NODE_ENV;
    const prevPepper = process.env.RECOVERY_CODE_PEPPER;
    process.env.NODE_ENV = 'production';
    process.env.RECOVERY_CODE_PEPPER = 'test-pepper-test-pepper-test-pepper-1234';
    try {
      const r = await post(h.baseUrl, '/users/email-code/request', { email: 'eve@example.com' });
      assert.equal(r.status, 503);
      assert.equal(r.json.code, EMAIL_CODE_ERRORS.UNAVAILABLE);
      assert.equal(h.sent.length, 0);
    } finally {
      process.env.NODE_ENV = prev;
      if (prevPepper === undefined) delete process.env.RECOVERY_CODE_PEPPER;
      else process.env.RECOVERY_CODE_PEPPER = prevPepper;
      await h.close();
    }
  });
});

describe('account creation and squatting', () => {
  it('POST /users for a new email: no proof -> nothing created; proof -> verified account; proof is single-use and bound to email + purpose', async (t) => {
    const h = await boot(t);
    try {
      const kp = generateTestKeyPair();
      const noProof = await post(h.baseUrl, '/users', { name: 'Fay', email: 'fay@example.com', publicKeyJwk: kp.publicKeyJwk });
      assert.deepEqual(noProof.json, { keyRegistered: false });
      assert.equal(h.db.collections.persons.length, 0);

      // A proof for another address, or for the verify_email purpose, is not accepted.
      const otherProof = await proveEmail(h, 'other@example.com');
      const wrongEmail = await post(h.baseUrl, '/users', {
        name: 'Fay', email: 'fay@example.com', publicKeyJwk: kp.publicKeyJwk, emailProofToken: otherProof,
      });
      assert.equal(wrongEmail.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
      const verifyPurpose = await proveEmail(h, 'fay@example.com', 'verify_email');
      const wrongPurpose = await post(h.baseUrl, '/users', {
        name: 'Fay', email: 'fay@example.com', publicKeyJwk: kp.publicKeyJwk, emailProofToken: verifyPurpose,
      });
      assert.equal(wrongPurpose.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);

      const proof = await proveEmail(h, 'fay@example.com');
      const created = await post(h.baseUrl, '/users', {
        name: 'Fay', email: 'fay@example.com', publicKeyJwk: kp.publicKeyJwk, emailProofToken: proof,
      });
      assert.equal(created.status, 201);
      assert.equal(created.json.keyRegistered, true);
      assert.equal(created.json.emailVerified, true);
      assert.equal(created.json.created, true);
      const person = h.db.collections.persons.find((p) => p.email === 'fay@example.com');
      assert.ok(person.emailVerifiedAt instanceof Date);
      assert.equal(person.publicKeys[0].kid, kp.kid);

      // Replaying the same proof (e.g. with another device key) fails.
      const replay = await post(h.baseUrl, '/users', {
        name: 'Fay', email: 'fay@example.com', publicKeyJwk: generateTestKeyPair().publicKeyJwk, emailProofToken: proof,
      });
      assert.equal(replay.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
    } finally {
      await h.close();
    }
  });

  it('squatter rule: the inbox owner wins over an unverified account, but only with explicit consent', async (t) => {
    const h = await boot(t);
    try {
      const squatterKp = generateTestKeyPair();
      const { personId, groupId } = seedLegacyAccount(h.db, 'gil@example.com', squatterKp, 'squatter@upi');
      const squatter = { personId, keyPair: squatterKp };
      assert.equal((await signedFetch(h.baseUrl, 'GET', '/users/me/groups', squatter)).status, 200);

      const ownerKp = generateTestKeyPair();
      const proof = await proveEmail(h, 'gil@example.com');
      const body = { name: 'Gil', email: 'gil@example.com', publicKeyJwk: ownerKp.publicKeyJwk, emailProofToken: proof };
      const conflict = await post(h.baseUrl, '/users', body);
      assert.equal(conflict.status, 409);
      assert.equal(conflict.json.code, 'EMAIL_ACCOUNT_HAS_OTHER_DEVICES');
      assert.equal(conflict.json.otherDeviceCount, 1);
      // Nothing changed yet, and the proof is still usable for the confirmed retry.
      assert.equal(h.db.collections.persons[0].publicKeys[0].kid, squatterKp.kid);

      const won = await post(h.baseUrl, '/users', { ...body, replaceExistingDevices: true });
      assert.equal(won.status, 201);
      assert.equal(won.json._id, personId);
      assert.equal(won.json.replacedDevices, true);
      assert.equal(won.json.upiId, null, 'a UPI ID set by the replaced devices is cleared');
      assert.ok(won.json.groups.some((g: any) => g.groupId === groupId));

      const p = h.db.collections.persons.find((x) => x._id === personId);
      assert.deepEqual(p.publicKeys.map((k: any) => k.kid), [ownerKp.kid]);
      assert.ok(p.emailVerifiedAt instanceof Date);
      const bal = h.db.collections.balances.find((b) => b.group === groupId);
      assert.deepEqual(bal.publicKeys.map((k: any) => k.kid), [ownerKp.kid]);

      assert.equal((await signedFetch(h.baseUrl, 'GET', '/users/me/groups', squatter)).status, 403);
      assert.equal(
        (await signedFetch(h.baseUrl, 'GET', '/users/me/groups', { personId, keyPair: ownerKp })).status,
        200
      );
    } finally {
      await h.close();
    }
  });

  it('an inbox alone can add a device to a verified account but never sign its devices out', async (t) => {
    const h = await boot(t);
    try {
      const owner = await signUp(h, 'Hal', 'hal@example.com');
      const newKp = generateTestKeyPair();
      const proof = await proveEmail(h, 'hal@example.com');
      const r = await post(h.baseUrl, '/users', {
        name: 'Hal', email: 'hal@example.com', publicKeyJwk: newKp.publicKeyJwk,
        emailProofToken: proof, replaceExistingDevices: true,
      });
      assert.equal(r.status, 201);
      assert.equal(r.json.keyRegistered, true);
      assert.equal(r.json.replacedDevices, false);
      const p = h.db.collections.persons.find((x) => x._id === owner.personId);
      assert.deepEqual(p.publicKeys.map((k: any) => k.kid), [owner.keyPair.kid, newKp.kid]);
    } finally {
      await h.close();
    }
  });
});

describe('verified-email gating of invites', () => {
  it('unlock-invited skips email-invited groups for an unverified account until it verifies; access it already had is kept', async (t) => {
    const h = await boot(t);
    try {
      const legacyKp = generateTestKeyPair();
      const { personId, groupId: oldGroup } = seedLegacyAccount(h.db, 'ivy@example.com', legacyKp, 'ivy@upi');
      const ivy = { personId, keyPair: legacyKp };

      const inviter = await signUp(h, 'Jo', 'jo@example.com');
      const created = await signedFetch(h.baseUrl, 'POST', '/groups', inviter, {
        name: 'Trip', category: 'trip',
        members: [{ name: 'Jo', email: 'jo@example.com' }, { name: 'Ivy', email: 'ivy@example.com' }],
      });
      assert.equal(created.status, 201);
      const tripId = created.json.group._id;

      const before = await signedFetch(h.baseUrl, 'POST', '/users/device-auth/unlock-invited', ivy, {
        publicKeyJwk: legacyKp.publicKeyJwk,
      });
      assert.equal(before.status, 200);
      assert.deepEqual(before.json.groups.map((g: any) => g.groupId), [oldGroup]);
      assert.equal(before.json.lockedGroupCount, 1);

      const listed = await getMyGroups(personId);
      const trip = (listed as any[]).find((g) => String(g._id) === tripId);
      assert.equal(trip.emailVerificationRequired, true);
      assert.equal(trip.members.some((m: any) => 'upiId' in m), false, 'no payment handles while locked');
      assert.equal((listed as any[]).find((g) => String(g._id) === oldGroup).emailVerificationRequired, undefined);

      // Verify once from the signed-in device: code (purpose verify_email) -> proof -> signed POST.
      const status0 = await signedFetch(h.baseUrl, 'GET', '/users/me/email-verification', ivy);
      assert.deepEqual(status0.json, { emailVerified: false, emailVerifiedAt: null });
      const proof = await proveEmail(h, 'ivy@example.com', 'verify_email');
      const verified = await signedFetch(h.baseUrl, 'POST', '/users/me/email-verification', ivy, {
        emailProofToken: proof,
      });
      assert.equal(verified.status, 200);
      assert.equal(verified.json.emailVerified, true);
      // Nothing was revoked: same device, same UPI ID.
      const p = h.db.collections.persons.find((x) => x._id === personId);
      assert.equal(p.publicKeys[0].kid, legacyKp.kid);
      assert.equal(p.upiId, 'ivy@upi');

      const after = await signedFetch(h.baseUrl, 'POST', '/users/device-auth/unlock-invited', ivy, {
        publicKeyJwk: legacyKp.publicKeyJwk,
      });
      assert.deepEqual(after.json.groups.map((g: any) => g.groupId).sort(), [oldGroup, tripId].sort());
      assert.equal(after.json.lockedGroupCount, 0);

      // The same proof cannot be replayed.
      const replay = await signedFetch(h.baseUrl, 'POST', '/users/me/email-verification', ivy, {
        emailProofToken: proof,
      });
      assert.equal(replay.status, 200, 'already verified is idempotent');
    } finally {
      await h.close();
    }
  });

  it('verify-my-email requires a proof for the account email and a trusted device', async (t) => {
    const h = await boot(t);
    try {
      const legacyKp = generateTestKeyPair();
      const { personId } = seedLegacyAccount(h.db, 'kai@example.com', legacyKp);
      const kai = { personId, keyPair: legacyKp };

      const foreign = await proveEmail(h, 'attacker@example.com', 'verify_email');
      const r1 = await signedFetch(h.baseUrl, 'POST', '/users/me/email-verification', kai, { emailProofToken: foreign });
      assert.equal(r1.status, 400);
      assert.equal(r1.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
      const signIn = await proveEmail(h, 'kai@example.com', 'sign_in');
      const r2 = await signedFetch(h.baseUrl, 'POST', '/users/me/email-verification', kai, { emailProofToken: signIn });
      assert.equal(r2.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
      assert.equal(h.db.collections.persons[0].emailVerifiedAt, null);

      // A group-only key (e.g. from a claim link) cannot verify the account's email.
      const groupOnlyKp = generateTestKeyPair();
      h.db.collections.balances[0].publicKeys.push(balanceKey(groupOnlyKp, false));
      const proof = await proveEmail(h, 'kai@example.com', 'verify_email');
      const r3 = await signedFetch(h.baseUrl, 'POST', '/users/me/email-verification',
        { personId, keyPair: groupOnlyKp }, { emailProofToken: proof });
      assert.equal(r3.status, 403);
      assert.equal(h.db.collections.persons[0].emailVerifiedAt, null);

      // unlockInvitedGroups (service) reports the lock too.
      const res = await unlockInvitedGroups(personId, legacyKp.publicKeyJwk);
      assert.equal(res.lockedGroupCount, 0);
    } finally {
      await h.close();
    }
  });
});

describe('owner recovery links', () => {
  it("need a code from the member's own inbox, so the owner cannot use one to act as the member", async (t) => {
    const h = await boot(t);
    try {
      const olga = await signUp(h, 'Olga', 'olga@example.com');
      const kai = await signUp(h, 'Kai', 'kai@example.com');
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', olga, {
        name: 'Flat', category: 'apartment',
        members: [
          { name: 'Olga', email: 'olga@example.com' },
          { name: 'Kai', email: 'kai@example.com' },
        ],
      });
      const groupId = g.json.group._id;
      const secret = { 'x-group-secret': g.json.groupSecret };
      const seat = () =>
        h.db.collections.balances.find((b) => String(b.person) === kai.personId && String(b.group) === groupId);
      const issue = async () => {
        const res = await signedFetch(h.baseUrl, 'POST', `/groups/${groupId}/members/${kai.personId}/recover`, olga);
        assert.equal(res.status, 200, JSON.stringify(res.json));
        return res.json.linkToken as string;
      };
      const complete = (linkToken: string, kp: TestKeyPair, extra: object = {}) =>
        post(h.baseUrl, `/groups/${groupId}/devices/complete`, { linkToken, publicKeyJwk: kp.publicKeyJwk, ...extra }, secret);

      // The attack: the owner opens the link herself with her own key.
      const link = await issue();
      const kp = generateTestKeyPair();
      const bare = await complete(link, kp, { canChooseDevice: true });
      assert.equal(bare.status, 409, JSON.stringify(bare.json));
      assert.equal(bare.json.code, 'LINK_REQUIRES_EMAIL_VERIFICATION');
      assert.equal(bare.json.maskedEmail, 'ka***@example.com');
      assert.equal(JSON.stringify(bare.json).includes('kai@example.com'), false);
      const asKai = { personId: kai.personId, keyPair: kp };
      assert.equal((await signedFetch(h.baseUrl, 'GET', `/groups/${groupId}/expenses`, asKai)).status, 403);

      // Not her own inbox, not Kai's proof for another purpose; the link survives every refusal.
      for (const proof of [
        'x'.repeat(43),
        await proveEmail(h, 'olga@example.com', 'group_recovery'),
        await proveEmail(h, 'kai@example.com', 'sign_in'),
        await proveEmail(h, 'kai@example.com', 'verify_email'),
      ]) {
        const refused = await complete(link, kp, { emailProofToken: proof });
        assert.equal(refused.status, 400, JSON.stringify(refused.json));
        assert.equal(refused.json.code, 'EMAIL_PROOF_INVALID');
      }
      assert.equal(seat().deviceLinkToken, link);
      assert.equal(seat().publicKeys?.length ?? 0, 0);

      // Kai's inbox gets the code and it opens this one group only.
      const proof = await proveEmail(h, 'kai@example.com', 'group_recovery');
      assert.deepEqual(h.sent.at(-1)!.to, 'kai@example.com');
      const signIn = await post(h.baseUrl, '/users', {
        name: 'Kai', email: 'kai@example.com', publicKeyJwk: kp.publicKeyJwk, emailProofToken: proof,
      });
      assert.equal(signIn.json.code, 'EMAIL_PROOF_INVALID', 'a recovery code is not a sign-in code');
      const done = await complete(link, kp, { emailProofToken: proof });
      assert.equal(done.status, 200, JSON.stringify(done.json));
      assert.equal(done.json.trustedForAccount, false);
      assert.equal((await signedFetch(h.baseUrl, 'GET', `/groups/${groupId}/expenses`, asKai)).status, 200);
      assert.equal((await signedFetch(h.baseUrl, 'GET', '/users/me/groups', asKai)).status, 403);

      // Link and proof both work once.
      assert.equal((await complete(link, kp, { emailProofToken: proof })).status, 403);
      const second = await issue();
      const replay = await complete(second, generateTestKeyPair(), { emailProofToken: proof });
      assert.equal(replay.json.code, 'EMAIL_PROOF_INVALID');
      assert.equal(seat().deviceLinkToken, second);
    } finally {
      await h.close();
    }
  });

  it('a link made by the member still opens without a code, also from a group-only device', async (t) => {
    const h = await boot(t);
    try {
      const kai = await signUp(h, 'Kai', 'kai@example.com');
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', kai, {
        name: 'Flat', category: 'apartment', members: [{ name: 'Kai', email: 'kai@example.com' }],
      });
      const groupId = g.json.group._id;
      const groupOnly = generateTestKeyPair();
      h.db.collections.balances.find((b) => String(b.group) === groupId).publicKeys.push(balanceKey(groupOnly, false));
      for (const [keyPair, trusted] of [[kai.keyPair, true], [groupOnly, false]] as const) {
        const link = await createDeviceLinkToken(groupId, kai.personId, trusted, keyPair.kid);
        const done = await post(h.baseUrl, `/groups/${groupId}/devices/complete`, {
          linkToken: link.linkToken, publicKeyJwk: generateTestKeyPair().publicKeyJwk,
        }, { 'x-group-secret': g.json.groupSecret });
        assert.equal(done.status, 200, JSON.stringify(done.json));
        assert.equal(done.json.trustedForAccount, trusted);
      }
    } finally {
      await h.close();
    }
  });
});

describe('claim links', () => {
  it('a claim link alone proves nothing: a placeholder needs an email code (scenario 14), a protected account more than that', async (t) => {
    const h = await boot(t);
    try {
      const lea = await signUp(h, 'Lea', 'lea@example.com');
      const kai = await signUp(h, 'Kai', 'kai@example.com');
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', lea, {
        name: 'Flat', category: 'apartment',
        members: [
          { name: 'Lea', email: 'lea@example.com' },
          { name: 'Max', email: 'max@example.com' },
          { name: 'Kai', email: 'kai@example.com' },
        ],
      });
      assert.equal(g.status, 201, JSON.stringify(g.json));
      const groupId = g.json.group._id;
      const secret = { 'x-group-secret': g.json.groupSecret };
      const claimPath = `/groups/${groupId}/claim`;
      const maxId = g.json.group.members[1];
      const maxToken = g.json.claimTokens[maxId];
      const seat = (personId: string) =>
        h.db.collections.balances.find((b) => String(b.person) === personId && String(b.group) === groupId);

      // Preview: who the seat is for, email masked, nothing else.
      const preview = await post(h.baseUrl, `${claimPath}/preview`, { claimToken: maxToken }, secret);
      assert.equal(preview.status, 200);
      assert.deepEqual(Object.keys(preview.json).sort(), ['expiresAt', 'maskedEmail', 'name', 'personId']);
      assert.equal(preview.json.maskedEmail, 'ma***@example.com');
      assert.equal(preview.json.name, 'Max');

      // (b) placeholder: the bare link is refused and nothing is written; a proof for another inbox
      // does not help; a proof for max@ binds the key with full account trust.
      const maxKp = generateTestKeyPair();
      const bare = await post(h.baseUrl, claimPath, { claimToken: maxToken, publicKeyJwk: maxKp.publicKeyJwk }, secret);
      assert.equal(bare.status, 409);
      assert.equal(bare.json.code, 'CLAIM_REQUIRES_EMAIL_VERIFICATION');
      assert.equal(bare.json.maskedEmail, 'ma***@example.com');
      assert.equal(JSON.stringify(bare.json).includes('max@example.com'), false);
      assert.equal(seat(maxId).publicKeys?.length ?? 0, 0);
      assert.equal(seat(maxId).claimToken, maxToken);
      const wrongInbox = await post(h.baseUrl, claimPath, {
        claimToken: maxToken, publicKeyJwk: maxKp.publicKeyJwk, emailProofToken: await proveEmail(h, 'eve@example.com'),
      }, secret);
      assert.equal(wrongInbox.status, 400);
      assert.equal(wrongInbox.json.code, 'EMAIL_PROOF_INVALID');
      assert.equal(seat(maxId).claimToken, maxToken);
      const claimed = await post(h.baseUrl, claimPath, {
        claimToken: maxToken, publicKeyJwk: maxKp.publicKeyJwk, emailProofToken: await proveEmail(h, 'max@example.com'),
      }, secret);
      assert.equal(claimed.status, 200, JSON.stringify(claimed.json));
      assert.equal(claimed.json.status, 'claimed');
      assert.equal(claimed.json.trustedForAccount, true);
      assert.equal(claimed.json.emailVerified, true);
      assert.ok(claimed.json.groups.some((x: any) => x.groupId === groupId && x.groupSecret === g.json.groupSecret));
      assert.ok((await Person.findById(maxId).lean())!.emailVerifiedAt);
      const max = { personId: maxId, keyPair: maxKp };
      assert.equal((await signedFetch(h.baseUrl, 'GET', '/users/me/groups', max)).status, 200);
      const reuse = await post(h.baseUrl, claimPath, { claimToken: maxToken, publicKeyJwk: maxKp.publicKeyJwk }, secret);
      assert.equal(reuse.status, 403);

      // (c) protected account: the inbox proof is not enough, and before it the answer is the same as in (b).
      assert.equal(g.json.group.members[2], kai.personId);
      h.db.collections.persons.find((p) => p._id === kai.personId).recoveryEmail = 'kai.backup@example.org';
      const kaiToken = openSeat(h.db, groupId, kai.personId);
      const strangerKp = generateTestKeyPair();
      const kaiBare = await post(h.baseUrl, claimPath, { claimToken: kaiToken, publicKeyJwk: strangerKp.publicKeyJwk }, secret);
      assert.equal(kaiBare.status, 409);
      assert.equal(kaiBare.json.code, 'CLAIM_REQUIRES_EMAIL_VERIFICATION');
      assert.equal(kaiBare.json.maskedEmail, 'ka***@example.com');
      const kaiProof = await post(h.baseUrl, claimPath, {
        claimToken: kaiToken, publicKeyJwk: strangerKp.publicKeyJwk, emailProofToken: await proveEmail(h, 'kai@example.com'),
      }, secret);
      assert.equal(kaiProof.status, 409);
      assert.equal(kaiProof.json.code, 'CLAIM_REQUIRES_DEVICE_APPROVAL');
      assert.equal(h.db.collections.persons.find((p) => p._id === kai.personId).publicKeys.length, 1);
      assert.equal(seat(kai.personId).claimToken, kaiToken);

      // (a) signed requests: another account is told to switch; Kai's own device claims the seat.
      const mismatch = await signedFetch(h.baseUrl, 'POST', claimPath, lea, {
        claimToken: kaiToken, publicKeyJwk: lea.keyPair.publicKeyJwk,
      }, secret);
      assert.equal(mismatch.status, 409);
      assert.equal(mismatch.json.code, 'CLAIM_ACCOUNT_MISMATCH');
      const signed = await signedFetch(h.baseUrl, 'POST', claimPath, kai, {
        claimToken: kaiToken, publicKeyJwk: kai.keyPair.publicKeyJwk,
      }, secret);
      assert.equal(signed.status, 200, JSON.stringify(signed.json));
      assert.equal(signed.json.status, 'claimed');
      assert.equal(signed.json.trustedForAccount, true);
      assert.deepEqual(signed.json.groups, [{ groupId, groupSecret: g.json.groupSecret }]);
      assert.equal(seat(kai.personId).claimToken, null);
      assert.ok(seat(kai.personId).publicKeys.some((k: any) => k.trustedForAccount === true));
    } finally {
      await h.close();
    }
  });

  it('an unverified account cannot claim with its own device, and needs explicit consent to replace its devices', async (t) => {
    const h = await boot(t);
    try {
      const lea = await signUp(h, 'Lea', 'lea@example.com');
      const oldKp = generateTestKeyPair();
      const legacy = seedLegacyAccount(h.db, 'uma@example.com', oldKp);
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', lea, {
        name: 'Trip', category: 'trip',
        members: [{ name: 'Lea', email: 'lea@example.com' }, { name: 'Uma', email: 'uma@example.com' }],
      });
      assert.equal(g.status, 201, JSON.stringify(g.json));
      const groupId = g.json.group._id;
      const token = openSeat(h.db, groupId, legacy.personId);
      const kp = generateTestKeyPair();
      const secret = { 'x-group-secret': g.json.groupSecret };
      // Its own signed-in device is not enough: the account never proved it owns uma@.
      const signedUnverified = await signedFetch(h.baseUrl, 'POST', `/groups/${groupId}/claim`,
        { personId: legacy.personId, keyPair: oldKp }, { claimToken: token, publicKeyJwk: oldKp.publicKeyJwk }, secret);
      assert.equal(signedUnverified.status, 409);
      assert.equal(signedUnverified.json.code, 'CLAIM_REQUIRES_EMAIL_VERIFICATION');
      const noConsent = await post(h.baseUrl, `/groups/${groupId}/claim`, {
        claimToken: token, publicKeyJwk: kp.publicKeyJwk, emailProofToken: await proveEmail(h, 'uma@example.com'),
      }, secret);
      assert.equal(noConsent.status, 409);
      assert.equal(noConsent.json.code, 'EMAIL_ACCOUNT_HAS_OTHER_DEVICES');
      const consent = await post(h.baseUrl, `/groups/${groupId}/claim`, {
        claimToken: token, publicKeyJwk: kp.publicKeyJwk, emailProofToken: await proveEmail(h, 'uma@example.com'),
        replaceExistingDevices: true,
      }, secret);
      assert.equal(consent.status, 200, JSON.stringify(consent.json));
      assert.equal(consent.json.replacedDevices, true);
      const { kid } = parsePublicKeyJwk(kp.publicKeyJwk);
      assert.deepEqual(h.db.collections.persons.find((p) => p._id === legacy.personId).publicKeys.map((k: any) => k.kid), [kid]);
    } finally {
      await h.close();
    }
  });

  it('the invite-link view of a group never shows UPI IDs (members still see them)', async (t) => {
    const h = await boot(t);
    try {
      const lea = await signUp(h, 'Lea', 'lea@example.com');
      h.db.collections.persons.find((p) => p._id === lea.personId).upiId = 'lea.pay@okbank';
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', lea, {
        name: 'Flat', category: 'apartment',
        members: [{ name: 'Lea', email: 'lea@example.com' }, { name: 'Max', email: 'max@example.com' }],
      });
      const groupId = g.json.group._id;
      const viaLink = await fetch(`${h.baseUrl}/groups/${groupId}`, { headers: { 'x-group-secret': g.json.groupSecret } });
      assert.equal(viaLink.status, 200);
      const linkText = await viaLink.text();
      assert.equal(linkText.includes('okbank'), false);
      assert.equal(linkText.includes('upiId'), false);
      assert.equal(linkText.includes('@example.com'), false); // no member emails either
      const asMember = await signedFetch(h.baseUrl, 'GET', `/groups/${groupId}`, lea);
      assert.equal(asMember.status, 200);
      assert.equal(JSON.stringify(asMember.json).includes('lea.pay@okbank'), true);
    } finally {
      await h.close();
    }
  });

  it('re-issue: any trusted member may mint a new link, the previous link dies, 5 per hour per invitee', async (t) => {
    const h = await boot(t);
    try {
      const owner = await signUp(h, 'Ned', 'ned@example.com');
      const bystander = await signUp(h, 'Pia', 'pia@example.com');
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', owner, {
        name: 'Club', category: 'party',
        members: [
          { name: 'Ned', email: 'ned@example.com' },
          { name: 'Pia', email: 'pia@example.com' },
          { name: 'Quinn', email: 'quinn@example.com' },
        ],
      });
      const groupId = g.json.group._id;
      const secret = { 'x-group-secret': g.json.groupSecret };
      const unlock = await signedFetch(h.baseUrl, 'POST', '/users/device-auth/unlock-invited', bystander, {
        publicKeyJwk: bystander.keyPair.publicKeyJwk,
      });
      assert.equal(unlock.status, 200);
      const quinnId = g.json.group.members[2];
      const firstToken = g.json.claimTokens[quinnId];
      const reissuePath = `/groups/${groupId}/members/${quinnId}/invite`;

      // A group-only guest key cannot mint links.
      const guestKp = generateTestKeyPair();
      const join = await post(h.baseUrl, `/groups/${groupId}/join`, {
        name: 'Guest', email: 'guest@example.com', publicKeyJwk: guestKp.publicKeyJwk,
      }, secret);
      assert.equal(join.status, 200, JSON.stringify(join.json));
      assert.equal(join.json.trustedForAccount, false);
      const byGuest = await signedFetch(h.baseUrl, 'POST', reissuePath, { personId: join.json.personId, keyPair: guestKp });
      assert.equal(byGuest.status, 403);

      const byPia = await signedFetch(h.baseUrl, 'POST', reissuePath, bystander);
      assert.equal(byPia.status, 200, JSON.stringify(byPia.json));
      assert.ok(byPia.json.claimToken);
      assert.notEqual(byPia.json.claimToken, firstToken);
      assert.equal((await post(h.baseUrl, `/groups/${groupId}/claim/preview`, { claimToken: firstToken }, secret)).status, 403);
      assert.equal((await post(h.baseUrl, `/groups/${groupId}/claim/preview`, { claimToken: byPia.json.claimToken }, secret)).status, 200);

      for (let i = 2; i <= 5; i++) {
        assert.equal((await signedFetch(h.baseUrl, 'POST', reissuePath, owner)).status, 200);
      }
      const limited = await signedFetch(h.baseUrl, 'POST', reissuePath, bystander);
      assert.equal(limited.status, 429);
      assert.equal(limited.json.code, 'INVITE_REISSUE_RATE_LIMITED');
      assert.ok(Number(limited.headers.get('retry-after')) > 0);
    } finally {
      await h.close();
    }
  });

  it('a deleted account can be neither invited, re-invited nor re-claimed', async (t) => {
    const h = await boot(t);
    try {
      const owner = await signUp(h, 'Rae', 'rae@example.com');
      const deleted = buildDeletedEmail(newObjectId());
      const create = await signedFetch(h.baseUrl, 'POST', '/groups', owner, {
        name: 'X', category: 'party',
        members: [{ name: 'Rae', email: 'rae@example.com' }, { name: 'Gone', email: deleted }],
      });
      assert.equal(create.status, 400);
      assert.equal(create.json.message, 'This email cannot be used.');

      // A member whose account was deleted later: no new claim link can revive the seat.
      const ok = await signedFetch(h.baseUrl, 'POST', '/groups', owner, {
        name: 'Y', category: 'party',
        members: [{ name: 'Rae', email: 'rae@example.com' }, { name: 'Sol', email: 'sol@example.com' }],
      });
      assert.equal(ok.status, 201);
      const solId = ok.json.group.members[1];
      const oldToken = ok.json.claimTokens[solId];
      const sol = h.db.collections.persons.find((p) => p._id === solId);
      sol.email = buildDeletedEmail(solId);
      const reissue = await signedFetch(h.baseUrl, 'POST', `/groups/${ok.json.group._id}/members/${solId}/invite`, owner);
      assert.equal(reissue.status, 400);
      const claim = await post(h.baseUrl, `/groups/${ok.json.group._id}/claim`, {
        claimToken: oldToken, publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      }, { 'x-group-secret': ok.json.groupSecret });
      assert.equal(claim.status, 403);
    } finally {
      await h.close();
    }
  });
});

describe('joining with an email that already has an account', () => {
  it('only a signed request from that account joins with it; an unsigned device gets EMAIL_IN_USE', async (t) => {
    const h = await boot(t);
    try {
      const lea = await signUp(h, 'Lea', 'lea@example.com');
      const kai = await signUp(h, 'Kai', 'kai@example.com');
      await signUp(h, 'Zed', 'zed@example.com');
      const g = await signedFetch(h.baseUrl, 'POST', '/groups', lea, {
        name: 'Flat', category: 'apartment', members: [{ name: 'Lea', email: 'lea@example.com' }],
      });
      const groupId = g.json.group._id;
      const secret = { 'x-group-secret': g.json.groupSecret };
      const joinPath = `/groups/${groupId}/join`;

      const unsigned = await post(h.baseUrl, joinPath, {
        name: 'Kai', email: 'kai@example.com', publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      }, secret);
      assert.equal(unsigned.status, 409);
      assert.equal(unsigned.json.code, 'EMAIL_IN_USE');

      const othersEmail = await signedFetch(h.baseUrl, 'POST', joinPath, kai, {
        name: 'Kai', email: 'zed@example.com', publicKeyJwk: kai.keyPair.publicKeyJwk,
      }, secret);
      assert.equal(othersEmail.status, 403);
      assert.equal(othersEmail.json.code, 'JOIN_ACCOUNT_MISMATCH');

      const otherKey = await signedFetch(h.baseUrl, 'POST', joinPath, kai, {
        name: 'Kai', email: 'kai@example.com', publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      }, secret);
      assert.equal(otherKey.status, 400);

      const own = await signedFetch(h.baseUrl, 'POST', joinPath, kai, {
        name: 'Kai', email: 'kai@example.com', publicKeyJwk: kai.keyPair.publicKeyJwk,
      }, secret);
      assert.equal(own.status, 200, JSON.stringify(own.json));
      assert.equal(own.json.personId, kai.personId);
      assert.equal(own.json.trustedForAccount, true);
      assert.equal((await signedFetch(h.baseUrl, 'GET', `/groups/${groupId}/expenses`, kai)).status, 200);
    } finally {
      await h.close();
    }
  });
});

describe('new-device sign-in: approval first', () => {
  it('pushes "New sign-in request" to trusted devices only, never the code, capped per account; the pending list has no code', async (t) => {
    const h = await boot(t);
    const prevEnv = {
      pub: process.env.VAPID_PUBLIC_KEY, priv: process.env.VAPID_PRIVATE_KEY, sub: process.env.VAPID_SUBJECT,
    };
    const vapid = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }) as any;
    process.env.VAPID_PUBLIC_KEY = Buffer.concat([
      Buffer.from([0x04]), Buffer.from(vapid.x, 'base64url'), Buffer.from(vapid.y, 'base64url'),
    ]).toString('base64url');
    process.env.VAPID_PRIVATE_KEY = vapid.d;
    process.env.VAPID_SUBJECT = 'mailto:ops@splitr.app';
    try {
      const lea = await signUp(h, 'Lea', 'lea@example.com');
      const sub = await signedFetch(h.baseUrl, 'POST', '/users/me/push-subscribe', lea, {
        endpoint: 'https://push.example.test/lea-phone',
        keys: { p256dh: createECDH('prime256v1').generateKeys().toString('base64url'), auth: randomBytes(16).toString('base64url') },
        deviceLabel: 'Lea phone',
      });
      assert.equal(sub.status, 200, JSON.stringify(sub.json));
      // A subscription left behind by a device that is no longer on the account.
      const leaDoc = h.db.collections.persons.find((p) => p._id === lea.personId);
      leaDoc.pushSubscriptions.push({ ...leaDoc.pushSubscriptions[0], endpoint: 'https://push.example.test/old-laptop', kid: 'revoked-kid' });

      const calls: string[] = [];
      t.mock.method(webPushTransport, 'send', async (endpoint: string) => {
        calls.push(endpoint);
        return { status: 201 };
      });
      const waitForCalls = async (n: number) => {
        for (let i = 0; i < 100 && calls.length < n; i++) await new Promise((r) => setTimeout(r, 10));
        await new Promise((r) => setTimeout(r, 30));
      };

      const label = 'Pixel 8 call +1 555 0100';
      const req = await post(h.baseUrl, '/users/device-auth/request', {
        email: 'lea@example.com', publicKeyJwk: generateTestKeyPair().publicKeyJwk, deviceLabel: label,
      });
      assert.equal(req.status, 200, JSON.stringify(req.json));
      await waitForCalls(1);
      assert.deepEqual(calls, ['https://push.example.test/lea-phone']);

      // Unknown emails look the same to the caller and push nothing.
      const unknown = await post(h.baseUrl, '/users/device-auth/request', {
        email: 'nobody@example.com', publicKeyJwk: generateTestKeyPair().publicKeyJwk, deviceLabel: label,
      });
      assert.equal(unknown.status, 200);
      assert.deepEqual(Object.keys(unknown.json).sort(), Object.keys(req.json).sort());
      await waitForCalls(2);
      assert.equal(calls.length, 1);

      // The payload is fixed text; the label is reduced to letters so no code or link can ride on it.
      const payload = buildDeviceApprovalPushPayload(label);
      assert.deepEqual(payload, {
        kind: 'device_approval_request',
        title: 'New sign-in request',
        body: 'Someone is trying to sign in to Splitr on Pixel call. Open Splitr to approve or deny.',
        tag: 'splitr-device-approval',
        url: '/',
      });
      assert.doesNotMatch(JSON.stringify(payload), /\d/);
      assert.equal(buildDeviceApprovalPushPayload('https://evil.example/123456').body.includes('123456'), false);
      assert.match(buildDeviceApprovalPushPayload('123456').body, /on a new device\./);

      // The pending list for the trusted device: label and times only, never the code.
      const pending = await signedFetch(h.baseUrl, 'GET', '/users/device-auth/pending', lea);
      assert.equal(pending.status, 200);
      assert.equal(pending.json.length, 1);
      assert.deepEqual(Object.keys(pending.json[0]).sort(), ['_id', 'createdAt', 'deviceLabel', 'expiresAt']);

      // Cap: at most MAX_DEVICE_APPROVAL_PUSHES per account per window.
      await resetCoordinationAdapter();
      calls.length = 0;
      const results = [];
      for (let i = 0; i <= MAX_DEVICE_APPROVAL_PUSHES; i++) {
        results.push(await sendDeviceApprovalPush(lea.personId, 'Laptop'));
      }
      assert.equal(calls.length, MAX_DEVICE_APPROVAL_PUSHES);
      assert.equal(results[results.length - 1].capped, true);
    } finally {
      for (const [k, v] of [['VAPID_PUBLIC_KEY', prevEnv.pub], ['VAPID_PRIVATE_KEY', prevEnv.priv], ['VAPID_SUBJECT', prevEnv.sub]] as const) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await h.close();
    }
  });

  it('a device can sign itself out (account switching): DELETE /users/device-auth/devices/:ownKid', async (t) => {
    const h = await boot(t);
    try {
      const lea = await signUp(h, 'Lea', 'lea@example.com');
      const { kid } = parsePublicKeyJwk(lea.keyPair.publicKeyJwk);
      assert.equal((await signedFetch(h.baseUrl, 'GET', '/users/me/groups', lea)).status, 200);
      const out = await signedFetch(h.baseUrl, 'DELETE', `/users/device-auth/devices/${encodeURIComponent(kid)}`, lea);
      assert.equal(out.status, 204);
      assert.equal(h.db.collections.persons.find((p) => p._id === lea.personId).publicKeys.length, 0);
      const after = await signedFetch(h.baseUrl, 'GET', '/users/me/groups', lea);
      assert.ok(after.status === 401 || after.status === 403, String(after.status));
    } finally {
      await h.close();
    }
  });
});

describe('Gmail sender and template', () => {
  const config = {
    clientId: 'client-id',
    clientSecret: 'client-secret',
    refreshToken: 'refresh-token',
    sender: 'no-reply@splitr.test',
    senderName: 'Splitr',
  };

  it('builds an RFC 2822 multipart/alternative message with RFC 2047 headers', () => {
    const rendered = renderCodeEmail('123456', 'sign_in');
    const mime = buildMimeMessage(config, { to: 'user@example.com', ...rendered, subject: 'Café code 123456' });
    assert.match(mime, /^From: Splitr <no-reply@splitr\.test>\r\n/);
    assert.match(mime, /\r\nTo: <user@example\.com>\r\n/);
    assert.match(mime, /\r\nSubject: =\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=\r\n/);
    assert.match(mime, /\r\nMIME-Version: 1\.0\r\n/);
    const boundary = /boundary="([^"]+)"/.exec(mime)![1];
    const parts = mime.split(`--${boundary}`);
    assert.equal(parts.length, 4); // preamble, text, html, closing
    const decode = (part: string) => Buffer.from(part.split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64').toString('utf8');
    assert.match(parts[1], /Content-Type: text\/plain; charset=UTF-8/);
    assert.ok(decode(parts[1]).includes('123456'));
    // HTML + embedded logo travel as multipart/related inside the alternative.
    assert.match(parts[2], /^\r\nContent-Type: multipart\/related; boundary="([^"]+)"/);
    const related = /multipart\/related; boundary="([^"]+)"/.exec(parts[2])![1];
    const rel = parts[2].split(`--${related}`);
    assert.equal(rel.length, 4); // container header, html, image, closing
    assert.match(rel[1], /Content-Type: text\/html; charset=UTF-8/);
    assert.ok(decode(rel[1]).includes('123456'));
    assert.ok(decode(rel[1]).includes('cid:splitr-logo@splitr'));
    assert.match(rel[2], /Content-Type: image\/png; name="splitr-logo\.png"/);
    assert.match(rel[2], /\r\nContent-ID: <splitr-logo@splitr>\r\n/);
    assert.match(rel[2], /\r\nContent-Disposition: inline; filename="splitr-logo\.png"\r\n/);
    const logoBytes = Buffer.from(rel[2].split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64');
    assert.equal(logoBytes.toString('base64'), rendered.inlineImages[0].base64);
    // Without inline images the HTML is a plain text/html alternative.
    const plain = buildMimeMessage(config, { to: 'user@example.com', ...rendered, inlineImages: [] });
    assert.doesNotMatch(plain, /multipart\/related/);
    assert.match(plain, /Content-Type: text\/html; charset=UTF-8/);
    // Malformed CIDs never reach the headers.
    const bad = buildMimeMessage(config, {
      to: 'user@example.com',
      ...rendered,
      inlineImages: [{ ...rendered.inlineImages[0], cid: 'x>\r\nBcc: y@z.z' }],
    });
    assert.doesNotMatch(bad, /Bcc:/);
    assert.equal(encodeHeaderText('Your Splitr code: 123456'), 'Your Splitr code: 123456');
    assert.throws(() => encodeHeaderText('a\r\nBcc: x@y.z'));
    assert.throws(() => buildMimeMessage(config, { to: 'a@b.c>\r\nBcc: x@y.z', ...rendered }));
  });

  it('gets a token with the refresh-token grant, caches it, sends base64url raw MIME and retries once on 401', async () => {
    resetGmailTokenCache();
    const calls: { url: string; init: any }[] = [];
    const sendStatuses = [200, 401, 200];
    const fakeFetch = (async (url: string, init: any) => {
      calls.push({ url, init });
      if (url === GOOGLE_TOKEN_URL) {
        return new Response(JSON.stringify({ access_token: `at-${calls.length}`, expires_in: 3600 }), { status: 200 });
      }
      const status = sendStatuses.shift() ?? 200;
      return new Response(JSON.stringify(status === 200 ? { id: 'msg-1' } : { error: { status: 'UNAUTHENTICATED' } }), { status });
    }) as unknown as typeof fetch;

    const email = { to: 'user@example.com', ...renderCodeEmail('654321') };
    const r1 = await sendGmailMessage(config, email, fakeFetch);
    assert.equal(r1.id, 'msg-1');
    assert.equal(calls[0].url, GOOGLE_TOKEN_URL);
    const form = new URLSearchParams(calls[0].init.body);
    assert.equal(form.get('grant_type'), 'refresh_token');
    assert.equal(form.get('client_id'), 'client-id');
    assert.equal(form.get('client_secret'), 'client-secret');
    assert.equal(form.get('refresh_token'), 'refresh-token');
    assert.equal(calls[1].url, GMAIL_SEND_URL);
    assert.equal(calls[1].init.headers.Authorization, 'Bearer at-1');
    assert.ok(calls[1].init.signal, 'requests carry a timeout signal');
    const raw = JSON.parse(calls[1].init.body).raw as string;
    assert.match(raw, /^[A-Za-z0-9_-]+$/);
    assert.ok(Buffer.from(raw, 'base64url').toString('utf8').includes('Subject: Your Splitr code: 654321'));

    // Second send reuses the cached token; a 401 forces exactly one refresh + retry.
    await sendGmailMessage(config, email, fakeFetch);
    const urls = calls.map((c) => (c.url === GOOGLE_TOKEN_URL ? 'token' : 'send'));
    assert.deepEqual(urls, ['token', 'send', 'send', 'token', 'send']);

    // Errors carry no secrets.
    resetGmailTokenCache();
    const failing = (async () => new Response(JSON.stringify({ error: 'invalid_grant', error_description: 'Token has been expired' }), { status: 400 })) as unknown as typeof fetch;
    await assert.rejects(sendGmailMessage(config, email, failing), (err: any) => {
      assert.equal(err.stage, 'token');
      assert.equal(err.reason, 'invalid_grant');
      assert.equal(/refresh-token|client-secret|user@example/.test(String(err.message)), false);
      return true;
    });
  });

  it('template: subject, preheader, HTML logo, no images or links, escaping; production without creds refuses to send', async () => {
    const r = renderCodeEmail('042317', 'sign_in');
    assert.equal(r.subject, 'Your Splitr code: 042317');
    assert.ok(r.html.includes('Your sign-in code'));
    assert.ok(r.html.includes('Expires in 10 minutes.'));
    // Only the embedded logo (cid:, nothing remote, so no tracking pixel) and no links; nothing
    // points at the shared *.vercel.app domain that spam filters distrust.
    const imgs = r.html.match(/<img [^>]*>/g) || [];
    assert.equal(imgs.length, 1);
    assert.match(imgs[0], /src="cid:splitr-logo@splitr"/);
    assert.ok(!/src="https?:/.test(r.html), 'no remote images');
    assert.equal((r.html.match(/<a /g) || []).length, 0, 'no links');
    assert.ok(!r.html.includes('vercel.app') && !r.text.includes('vercel.app'));
    assert.equal(r.inlineImages.length, 1);
    const png = Buffer.from(r.inlineImages[0].base64, 'base64');
    assert.equal(png.subarray(1, 4).toString('ascii'), 'PNG');
    assert.equal(png.readUInt32BE(16), 96, 'logo is 96px wide');
    assert.ok(r.text.includes('042317') && r.text.includes("Please don't reply to this email."));
    assert.ok(renderCodeEmail('123456', 'verify_email').html.includes('Confirm your email'));
    assert.throws(() => renderCodeEmail('<b>1</b>'));
    assert.equal(escapeHtml(`<a href="x">'&'</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');

    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await assert.rejects(
        emailDelivery.sendCodeEmail({ to: 'a@b.co', code: '123456', purpose: 'sign_in', emailHashPrefix: 'x' }),
        EmailUnavailableError
      );
    } finally {
      process.env.NODE_ENV = prev;
    }
  });

  it('log redaction covers codes and proof tokens', () => {
    const out = redactSensitive({
      code: '123456',
      emailProofToken: 'abc',
      proofTokenHash: 'def',
      codeHash: 'ghi',
      email: 'a@b.co',
      maskedEmail: 'ab***@b.co',
    }) as Record<string, unknown>;
    const input: any = { code: '123456', emailProofToken: 'abc', proofTokenHash: 'def', codeHash: 'ghi', email: 'a@b.co', maskedEmail: 'ab***@b.co' };
    for (const k of Object.keys(input)) {
      assert.notEqual(out[k], input[k], k);
    }
  });
});
