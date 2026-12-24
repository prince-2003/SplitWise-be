import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createApp } from '@/app';
import { EMAIL_CODE_ERRORS } from '@/services/emailVerification';
import { mailboxOf, maskRecoveryEmail } from '@/services/recoveryEmail';
import { deleteMyAccount, exportMyData } from '@/services/user';
import { resetCoordinationAdapter } from '@/utils/coordination';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { emailDelivery } from '@/utils/email';
import { renderCodeEmail, renderNoticeEmail } from '@/utils/email/template';
import type { NoticeEmail } from '@/utils/email/template';
import { redactSensitive } from '@/utils/logger';
import * as webPush from '@/utils/webPush';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { seedEmailProof } from './helpers/emailProof';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';

const MAIN = 'priya.main@gmail.com';
const RECOVERY = 'rohit.backup@outlook.com';
const GENERIC = { sent: true, expiresInSeconds: 600, resendAfterSeconds: 60 };

async function boot(t: any, deviceCount = 1) {
  const db = new InMemoryMongoStore();
  db.install(t);
  await resetCoordinationAdapter();
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  const alerts: any[] = [];
  t.mock.method(wsMod, 'notifyRecoverySignIn', (personId: string, event: any) => alerts.push({ personId, ...event }) > 0);
  const pushes: any[] = [];
  t.mock.method(webPush, 'sendRecoverySignInPush', async (personId: string, label: string) => {
    pushes.push({ personId, label });
    return { enabled: true, sent: 1, pruned: 0 };
  });
  const codes: { to: string; code: string; purpose: string }[] = [];
  t.mock.method(emailDelivery, 'sendCodeEmail', async (input: any) => {
    codes.push(input);
    return 'logged';
  });
  const notices: { to: string; notice: NoticeEmail }[] = [];
  t.mock.method(emailDelivery, 'sendNoticeEmail', async (input: any) => {
    notices.push(input);
    return 'logged';
  });

  const devices = Array.from({ length: deviceCount }, () => generateTestKeyPair());
  const personId = newObjectId();
  db.collections.persons.push({
    _id: personId,
    name: 'Priya',
    email: MAIN,
    emailVerifiedAt: new Date(),
    publicKeys: devices.map((kp, i) => ({
      kid: kp.kid,
      jwk: parsePublicKeyJwk(kp.publicKeyJwk).safeJwk,
      label: `Device ${i}`,
      addedAt: new Date(Date.now() - (100 - i) * 86_400_000).toISOString(),
    })),
    recoveryEmail: null,
  });

  const server = http.createServer(createApp());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
    await resetCoordinationAdapter();
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  const call = async (method: string, path: string, body?: unknown, signer?: TestKeyPair) => {
    const raw = body === undefined ? '' : JSON.stringify(body);
    const nonce = `n-${newObjectId()}`;
    const timestamp = String(Date.now());
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: {
        ...(raw ? { 'Content-Type': 'application/json' } : {}),
        ...(signer
          ? {
              'x-person-id': personId,
              'x-nonce': nonce,
              'x-timestamp': timestamp,
              'x-key-id': signer.kid,
              'x-signature': signer.signHttp(method, path, nonce, raw, timestamp),
            }
          : {}),
      },
      ...(raw ? { body: raw } : {}),
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null, text };
  };
  const person = () => db.collections.persons[0];
  const withRecovery = (address = RECOVERY, daysOld = 30) => {
    person().recoveryEmail = address;
    person().recoveryEmailAddedAt = new Date(Date.now() - daysOld * 86_400_000);
  };
  /** Runs request + verify for a correct recovery address; returns everything sign-in needs. */
  const proveRecovery = async (recoveryEmail = RECOVERY) => {
    await resetCoordinationAdapter();
    const base = { email: MAIN, recoveryEmail };
    const req = await call('POST', '/users/recovery-email/request', base);
    assert.equal(req.status, 202, req.text);
    await waitFor(5);
    const ver = await call('POST', '/users/recovery-email/verify', { ...base, code: codes.at(-1)!.code });
    assert.equal(ver.status, 200, ver.text);
    const kp = generateTestKeyPair();
    return { kp, body: { ...base, recoveryProofToken: ver.json.recoveryProofToken, publicKeyJwk: kp.publicKeyJwk, deviceLabel: 'New phone' } };
  };
  return { db, personId, devices, person, call, codes, notices, pushes, alerts, withRecovery, proveRecovery };
}

type Ctx = Awaited<ReturnType<typeof boot>>;

const addRecovery = async (ctx: Ctx, email: string, emailProofToken?: string) => {
  await resetCoordinationAdapter();
  const req = await ctx.call('POST', '/users/me/recovery-email/code', { email, emailProofToken }, ctx.devices[0]);
  assert.equal(req.status, 202, req.text);
  const res = await ctx.call('PUT', '/users/me/recovery-email', { email, code: ctx.codes.at(-1)!.code, emailProofToken }, ctx.devices[0]);
  await waitFor(5);
  return res;
};

type Action = 'change_recovery' | 'delete_account';
const askChangeCode = (ctx: Ctx, action: Action, inbox: 'main' | 'recovery') =>
  ctx.call('POST', '/users/me/change-code', { action, inbox }, ctx.devices[0]);

/** Enters the code emailed to one of the account's own inboxes; returns the proof. */
const proveChange = async (ctx: Ctx, action: Action, inbox: 'main' | 'recovery' = 'main'): Promise<string> => {
  await resetCoordinationAdapter();
  const req = await askChangeCode(ctx, action, inbox);
  assert.equal(req.status, 202, req.text);
  const ver = await ctx.call(
    'POST', '/users/me/change-code/verify', { action, inbox, code: ctx.codes.at(-1)!.code }, ctx.devices[0]
  );
  assert.equal(ver.status, 200, ver.text);
  return ver.json.emailProofToken;
};

describe('recovery email address helpers', () => {
  it('treats dot, suffix, case and googlemail variants as one mailbox', () => {
    assert.equal(mailboxOf(' Priya.Main+split@GoogleMail.com '), mailboxOf('priyamain@gmail.com'));
    assert.equal(mailboxOf('a+x@corp.com'), mailboxOf('a@corp.com'));
    assert.notEqual(mailboxOf('a.b@corp.com'), mailboxOf('ab@corp.com'));
  });

  it('masks without ever showing the whole address', () => {
    assert.equal(maskRecoveryEmail('rohi@gmail.com'), 'r•••i@gmail.com');
    assert.equal(maskRecoveryEmail('ab@gmail.com'), 'a•••@gmail.com');
    assert.equal(maskRecoveryEmail('a@gmail.com'), '•••@gmail.com');
    assert.equal(maskRecoveryEmail(null), null);
  });
});

describe('managing the recovery email', () => {
  it('needs a signed-in trusted device and a code sent to the new address; the API only ever returns it masked', async (t) => {
    const ctx = await boot(t);
    const [device] = ctx.devices;
    for (const [method, path, body] of [
      ['GET', '/users/me/recovery-email', undefined],
      ['POST', '/users/me/recovery-email/code', { email: RECOVERY }],
      ['PUT', '/users/me/recovery-email', { email: RECOVERY, code: '123456' }],
      ['DELETE', '/users/me/recovery-email', undefined],
    ] as const) {
      assert.equal((await ctx.call(method, path, body)).status, 401, `${method} unsigned`);
      const status = (await ctx.call(method, path, body, generateTestKeyPair())).status;
      assert.ok(status === 401 || status === 403, `${method} with an unknown key: ${status}`);
    }
    assert.deepEqual((await ctx.call('GET', '/users/me/recovery-email', undefined, device)).json, { maskedEmail: null, addedAt: null });

    const req = await ctx.call('POST', '/users/me/recovery-email/code', { email: ' Rohit.Backup@Outlook.com ' }, device);
    assert.equal(req.status, 202);
    assert.deepEqual(req.json, GENERIC);
    assert.deepEqual([ctx.codes[0].to, ctx.codes[0].purpose], [RECOVERY, 'recovery_add']);

    const wrong = ctx.codes[0].code === '000000' ? '111111' : '000000';
    const bad = await ctx.call('PUT', '/users/me/recovery-email', { email: RECOVERY, code: wrong }, device);
    assert.equal(bad.status, 400);
    assert.equal(bad.json.attemptsRemaining, 4);
    assert.equal(ctx.person().recoveryEmail, null);
    // A code proves only the address it was sent to.
    const other = await ctx.call('PUT', '/users/me/recovery-email', { email: 'other@outlook.com', code: ctx.codes[0].code }, device);
    assert.equal(other.status, 400);

    const ok = await ctx.call('PUT', '/users/me/recovery-email', { email: RECOVERY, code: ctx.codes[0].code }, device);
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.json.maskedEmail, 'r•••p@outlook.com');
    assert.equal(ctx.person().recoveryEmail, RECOVERY);
    const got = await ctx.call('GET', '/users/me/recovery-email', undefined, device);
    assert.equal(got.json.maskedEmail, 'r•••p@outlook.com');
    for (const r of [ok, got]) assert.equal(r.text.includes(RECOVERY), false);

    await waitFor(5);
    assert.deepEqual(ctx.notices, [
      { to: RECOVERY, notice: { kind: 'recovery_added', to: 'recovery', account: 'p•••n@gmail.com', recovery: 'r•••p@outlook.com' }, emailHashPrefix: (ctx.notices[0] as any).emailHashPrefix },
      { to: MAIN, notice: { kind: 'recovery_added', to: 'main', account: 'p•••n@gmail.com', recovery: 'r•••p@outlook.com' }, emailHashPrefix: (ctx.notices[1] as any).emailHashPrefix },
    ]);
  });

  it('refuses the main inbox in any spelling and the current recovery address, without sending', async (t) => {
    const ctx = await boot(t);
    for (const email of [MAIN, 'PriyaMain@gmail.com', 'priya.main+splitr@gmail.com', 'priyamain@googlemail.com']) {
      const res = await ctx.call('POST', '/users/me/recovery-email/code', { email }, ctx.devices[0]);
      assert.equal(res.status, 400, email);
      assert.equal(res.json.code, 'RECOVERY_EMAIL_SAME');
    }
    ctx.withRecovery();
    const emailProofToken = await proveChange(ctx, 'change_recovery');
    assert.equal((await ctx.call('POST', '/users/me/recovery-email/code', { email: RECOVERY, emailProofToken }, ctx.devices[0])).status, 400);
    assert.deepEqual(ctx.codes.map((c) => c.purpose), ['change_recovery']);
  });

  it('two accounts can use the same recovery address', async (t) => {
    const ctx = await boot(t);
    ctx.db.collections.persons.push({ _id: newObjectId(), name: 'Other', email: 'other@example.com', recoveryEmail: RECOVERY });
    assert.equal((await addRecovery(ctx, RECOVERY)).status, 200);
  });

  it('changing or removing tells the old address and the main one', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    assert.equal((await addRecovery(ctx, 'new.box@example.com', await proveChange(ctx, 'change_recovery'))).status, 200);
    const summary = () => ctx.notices.map((n) => [n.to, n.notice.kind, n.notice.to]);
    assert.deepEqual(summary(), [
      ['new.box@example.com', 'recovery_added', 'recovery'],
      [RECOVERY, 'recovery_changed', 'recovery'],
      [MAIN, 'recovery_changed', 'main'],
    ]);

    ctx.notices.length = 0;
    const emailProofToken = await proveChange(ctx, 'change_recovery');
    const removed = await ctx.call('DELETE', '/users/me/recovery-email', { emailProofToken }, ctx.devices[0]);
    assert.equal(removed.status, 200);
    assert.deepEqual(removed.json, { maskedEmail: null, addedAt: null });
    await waitFor(5);
    assert.deepEqual(summary(), [
      ['new.box@example.com', 'recovery_removed', 'recovery'],
      [MAIN, 'recovery_removed', 'main'],
    ]);
    assert.equal(ctx.person().recoveryEmail, null);

    // Nothing left to remove: no second round of emails.
    ctx.notices.length = 0;
    assert.equal((await ctx.call('DELETE', '/users/me/recovery-email', undefined, ctx.devices[0])).status, 200);
    await waitFor(5);
    assert.equal(ctx.notices.length, 0);
  });

  it('a failed notice email never fails the change', async (t) => {
    const ctx = await boot(t);
    t.mock.method(emailDelivery, 'sendNoticeEmail', async () => {
      throw new Error('smtp down');
    });
    assert.equal((await addRecovery(ctx, RECOVERY)).status, 200);
  });

  it('is exported masked and deleted with the account', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    const data = await exportMyData(ctx.personId);
    assert.equal(data.profile.recoveryEmail, 'r•••p@outlook.com');
    assert.ok(data.profile.recoveryEmailAddedAt);
    assert.equal(JSON.stringify(data).includes(RECOVERY), false);
    await deleteMyAccount(ctx.personId, { confirmEmail: MAIN, emailProofToken: await proveChange(ctx, 'delete_account') });
    assert.equal(ctx.person().recoveryEmail, null);
    assert.equal(ctx.person().recoveryEmailAddedAt, null);
  });
});

describe('changing the recovery email or deleting the account needs a code from an inbox of the account', () => {
  const NEW_BOX = 'new.box@example.com';
  const deleteWith = (ctx: Ctx, extra: object = {}) =>
    ctx.call('DELETE', '/users/me', { confirmEmail: MAIN, ...extra }, ctx.devices[0]);

  it('refuses without a proof, in words an older app can show, and changes nothing', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    const [device] = ctx.devices;
    for (const [method, path, body] of [
      ['POST', '/users/me/recovery-email/code', { email: NEW_BOX }],
      ['PUT', '/users/me/recovery-email', { email: NEW_BOX, code: '123456' }],
      ['DELETE', '/users/me/recovery-email', undefined],
      ['DELETE', '/users/me', { confirmEmail: MAIN }],
    ] as const) {
      const res = await ctx.call(method, path, body, device);
      // Not a 409: older apps read any 409 on deletion as "unsettled balances".
      assert.equal(res.status, 403, `${method} ${path}`);
      assert.equal(res.json.code, 'ACCOUNT_CHANGE_NEEDS_CODE');
      assert.match(res.json.message, /code sent to your email\. Reload Splitr/);
      const bad = await ctx.call(method, path, { ...body, emailProofToken: 'x'.repeat(43) }, device);
      assert.deepEqual([bad.status, bad.json.code], [400, EMAIL_CODE_ERRORS.PROOF_INVALID], `${method} ${path}`);
    }
    assert.equal(ctx.person().recoveryEmail, RECOVERY);
    assert.equal(ctx.person().email, MAIN);
    assert.equal(ctx.codes.length, 0);
  });

  for (const inbox of ['main', 'recovery'] as const) {
    it(`a code from the ${inbox} inbox is enough, once and only for what it was sent for`, async (t) => {
      const ctx = await boot(t);
      ctx.withRecovery();
      const [device] = ctx.devices;
      const change = await proveChange(ctx, 'change_recovery', inbox);
      assert.deepEqual([ctx.codes[0].to, ctx.codes[0].purpose], [inbox === 'main' ? MAIN : RECOVERY, 'change_recovery']);
      assert.equal((await deleteWith(ctx, { emailProofToken: change })).status, 400);

      // A wrong code for the new address does not use up the proof.
      await resetCoordinationAdapter();
      await ctx.call('POST', '/users/me/recovery-email/code', { email: NEW_BOX, emailProofToken: change }, device);
      const { code } = ctx.codes.at(-1)!;
      const put = (typed: string) =>
        ctx.call('PUT', '/users/me/recovery-email', { email: NEW_BOX, code: typed, emailProofToken: change }, device);
      assert.equal((await put(code === '000000' ? '111111' : '000000')).status, 400);
      assert.equal((await put(code)).status, 200);
      assert.equal(ctx.person().recoveryEmail, NEW_BOX);
      const again = await ctx.call('DELETE', '/users/me/recovery-email', { emailProofToken: change }, device);
      assert.equal(again.status, 400);

      ctx.withRecovery();
      const emailProofToken = await proveChange(ctx, 'delete_account', inbox);
      assert.equal((await ctx.call('DELETE', '/users/me/recovery-email', { emailProofToken }, device)).status, 400);
      assert.equal((await deleteWith(ctx, { emailProofToken })).status, 200);
      assert.notEqual(ctx.person().email, MAIN);
    });
  }

  it('a recovery email added in the last week cannot confirm anything yet; the main inbox can', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery(RECOVERY, 6);
    for (const action of ['change_recovery', 'delete_account'] as const) {
      const res = await askChangeCode(ctx, action, 'recovery');
      assert.deepEqual([res.status, res.json.code], [403, 'RECOVERY_EMAIL_TOO_NEW']);
    }
    assert.equal(ctx.codes.length, 0);
    // A proof from before the address was replaced is no use either.
    ctx.withRecovery();
    const old = await proveChange(ctx, 'delete_account', 'recovery');
    ctx.withRecovery(NEW_BOX, 0);
    assert.equal((await deleteWith(ctx, { emailProofToken: old })).status, 400);
    assert.equal((await deleteWith(ctx, { emailProofToken: await proveChange(ctx, 'delete_account') })).status, 200);
  });

  it('works without a recovery email, and asks about unsettled balances before the code', async (t) => {
    const ctx = await boot(t);
    assert.equal((await askChangeCode(ctx, 'delete_account', 'recovery')).status, 400);
    const groupId = newObjectId();
    ctx.db.collections.groups.push({ _id: groupId, name: 'Trip', members: [ctx.personId], groupSecret: 's' });
    ctx.db.collections.balances.push({ _id: newObjectId(), person: ctx.personId, group: groupId, amount: 5, amountPaise: 500, publicKeys: [] });
    assert.equal((await deleteWith(ctx)).json.code, 'UNSETTLED_BALANCES');
    assert.equal((await deleteWith(ctx, { confirmUnsettled: true })).status, 403);
    const emailProofToken = await proveChange(ctx, 'delete_account');
    assert.equal((await deleteWith(ctx, { emailProofToken })).status, 409);
    assert.equal((await deleteWith(ctx, { emailProofToken, confirmUnsettled: true })).status, 200);
  });

  it('nobody is stuck: an account that never confirmed any inbox can still be deleted', async (t) => {
    const ctx = await boot(t);
    ctx.person().emailVerifiedAt = null;
    assert.equal((await deleteWith(ctx)).status, 200);
  });

  it('these codes cannot be asked for or used without a signed-in trusted device', async (t) => {
    const ctx = await boot(t);
    for (const path of ['/users/me/change-code', '/users/me/change-code/verify']) {
      assert.equal((await ctx.call('POST', path, { action: 'delete_account', inbox: 'main', code: '123456' })).status, 401);
    }
    for (const purpose of ['change_recovery', 'delete_account']) {
      assert.equal((await ctx.call('POST', '/users/email-code/request', { email: MAIN, purpose })).status, 400);
    }
  });
});

describe('signing in with the recovery email', () => {
  it('the code sent to the recovery email is enough, works once, and everyone is told', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    // Any spelling of the mailbox works; the mail always goes to the stored address.
    const { kp, body } = await ctx.proveRecovery('Rohit.Backup+x@outlook.com');
    assert.deepEqual(ctx.codes.map((c) => [c.to, c.purpose]), [[RECOVERY, 'recovery_sign_in']]);

    // Clients from before this needed only one code still send a proof of the main inbox: ignored.
    const res = await ctx.call('POST', '/users/recovery-email/sign-in', { ...body, emailProofToken: 'x'.repeat(43) });
    assert.equal(res.status, 200, res.text);
    assert.deepEqual([res.json.personId, res.json.name, res.json.email], [ctx.personId, 'Priya', MAIN]);
    assert.equal(res.text.toLowerCase().includes('rohit'), false);
    assert.ok(ctx.person().publicKeys.some((k: any) => k.kid === kp.kid));

    await waitFor(5);
    assert.deepEqual(ctx.notices.map((n) => [n.to, n.notice.kind, n.notice.to]), [
      [RECOVERY, 'recovery_sign_in', 'recovery'],
      [MAIN, 'recovery_sign_in', 'main'],
    ]);
    assert.deepEqual(ctx.pushes, [{ personId: ctx.personId, label: 'New phone' }]);
    assert.deepEqual(ctx.alerts, [{ personId: ctx.personId, kid: kp.kid, deviceLabel: 'New phone' }]);

    // The proof does not work twice, for this or another device.
    const replay = await ctx.call('POST', '/users/recovery-email/sign-in', { ...body, publicKeyJwk: generateTestKeyPair().publicKeyJwk });
    assert.equal(replay.status, 400);
    assert.equal(replay.json.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
    assert.equal(ctx.person().publicKeys.length, 2);
  });

  it('answers the same whether or not the address matches, before any mail is sent', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    ctx.db.collections.persons.push({ _id: newObjectId(), name: 'None', email: 'none@example.com', emailVerifiedAt: new Date(), publicKeys: [{ kid: 'x' }], recoveryEmail: null });
    // A delivery that never finishes: the response must not wait for it.
    const sentTo: string[] = [];
    t.mock.method(emailDelivery, 'sendCodeEmail', (input: any) => {
      sentTo.push(input.to);
      return new Promise(() => undefined);
    });

    const cases = [
      { email: MAIN, recoveryEmail: RECOVERY },
      { email: MAIN, recoveryEmail: 'wrong@example.com' },
      { email: MAIN, recoveryEmail: MAIN },
      { email: 'none@example.com', recoveryEmail: RECOVERY },
      { email: 'nobody@example.com', recoveryEmail: RECOVERY },
    ];
    const seen: unknown[] = [];
    for (const c of cases) {
      await resetCoordinationAdapter();
      const req = await ctx.call('POST', '/users/recovery-email/request', c);
      const tries: unknown[] = [];
      // 000000 could be the real code once in a million runs.
      for (let i = 0; i < 6; i++) {
        const r = await ctx.call('POST', '/users/recovery-email/verify', { ...c, code: '000000' });
        tries.push([r.status, r.json]);
      }
      seen.push([req.status, req.json, tries]);
    }
    for (const s of seen) assert.deepEqual(s, seen[0]);
    assert.deepEqual((seen[0] as any)[1], GENERIC);
    assert.equal((seen[0] as any)[2][4][1].code, EMAIL_CODE_ERRORS.ATTEMPTS_EXCEEDED);
    assert.deepEqual(sentTo, [RECOVERY]);
  });

  it('refuses a missing, expired or foreign recovery proof, and an address that was changed meanwhile', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    const { body } = await ctx.proveRecovery();
    const signIn = (b: object) => ctx.call('POST', '/users/recovery-email/sign-in', b);
    const invalid = async (b: object) => {
      const res = await signIn(b);
      assert.equal(res.status, 400, res.text);
      assert.equal(ctx.person().publicKeys.length, 1);
      return res.json;
    };
    const expected = await invalid({ ...body, recoveryProofToken: 'y'.repeat(43) });
    assert.equal(expected.code, EMAIL_CODE_ERRORS.PROOF_INVALID);
    // An ordinary code to either inbox (public endpoint) cannot stand in for the recovery one.
    for (const inbox of [MAIN, RECOVERY]) {
      assert.deepEqual(await invalid({ ...body, recoveryProofToken: await seedEmailProof(inbox) }), expected);
    }
    // Nor can a proof for another account that has the same recovery email.
    ctx.db.collections.persons.push({ _id: newObjectId(), name: 'Other', email: 'other@example.com', publicKeys: [], recoveryEmail: RECOVERY });
    assert.deepEqual(await invalid({ ...body, email: 'other@example.com' }), expected);
    assert.deepEqual(await invalid({ ...body, recoveryEmail: 'elsewhere@example.com' }), expected);
    ctx.person().recoveryEmail = 'changed@example.com';
    assert.deepEqual(await invalid(body), expected);
    ctx.person().recoveryEmail = null;
    assert.deepEqual(await invalid(body), expected);
    ctx.withRecovery();
    const docs = ctx.db.collections.emailVerifications.filter((d) => d.purpose === 'recovery_sign_in');
    for (const d of docs) d.proofExpiresAt = new Date(Date.now() - 1000);
    assert.deepEqual(await invalid(body), expected);
  });

  it('caps requests per account and recovery inbox per day, so a stranger who knows only the main email cannot lock its owner out', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const request = async (recoveryEmail: string) => {
      const res = await ctx.call('POST', '/users/recovery-email/request', { email: MAIN, recoveryEmail });
      // Past the cooldown and the hourly limits, so only the daily one is left.
      t.mock.timers.tick(61 * 60 * 1000);
      return res;
    };
    for (let i = 0; i < 10; i++) assert.equal((await request('stranger@example.com')).status, 202);
    const capped = await request('Stranger+again@example.com');
    assert.equal(capped.status, 429);
    assert.equal(capped.json.code, EMAIL_CODE_ERRORS.RATE_LIMITED);
    assert.equal((await request(RECOVERY)).status, 202);
  });

  it('the public code endpoints cannot issue or check recovery codes', async (t) => {
    const ctx = await boot(t);
    for (const purpose of ['recovery_add', 'recovery_sign_in']) {
      assert.equal((await ctx.call('POST', '/users/email-code/request', { email: RECOVERY, purpose })).status, 400);
      assert.equal((await ctx.call('POST', '/users/email-code/verify', { email: RECOVERY, purpose, code: '123456' })).status, 400);
    }
  });

  it('the main email code alone does not sign in while the account has a recovery email', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    const res = await ctx.call('POST', '/users', { name: 'Priya', email: MAIN, publicKeyJwk: generateTestKeyPair().publicKeyJwk, emailProofToken: await seedEmailProof(MAIN) });
    assert.equal(res.json.keyRegistered, false);
    assert.equal(ctx.person().publicKeys.length, 1);
    assert.equal(res.text.includes('@'), false, 'says that there is one, never which');
  });

  it('at 5 devices asks which one goes, keeps the proof until then, and removes only that one', async (t) => {
    const ctx = await boot(t, 5);
    ctx.withRecovery();
    const { kp, body } = await ctx.proveRecovery();
    const before = ctx.person().publicKeys.map((k: any) => k.kid);
    const full = await ctx.call('POST', '/users/recovery-email/sign-in', { ...body, canChooseDevice: true });
    assert.equal(full.status, 409);
    assert.equal(full.json.code, 'DEVICE_LIMIT_REACHED');
    assert.equal(full.json.devices[0].label, 'Device 0');
    assert.deepEqual(ctx.person().publicKeys.map((k: any) => k.kid), before);
    assert.equal(ctx.notices.length, 0);

    // The list is not shown without the proof.
    const nosy = await ctx.call('POST', '/users/recovery-email/sign-in', { ...body, recoveryProofToken: 'z'.repeat(43), canChooseDevice: true });
    assert.equal(nosy.status, 400);
    assert.equal(nosy.json.devices, undefined);

    const ok = await ctx.call('POST', '/users/recovery-email/sign-in', { ...body, canChooseDevice: true, removeKid: ctx.devices[3].kid });
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.json.removedDevice, 'Device 3');
    assert.deepEqual(ctx.person().publicKeys.map((k: any) => k.kid), [0, 1, 2, 4].map((i) => ctx.devices[i].kid).concat(kp.kid));
  });
});

describe('reclaiming an unverified account', () => {
  it('drops a recovery email the previous holder had set', async (t) => {
    const ctx = await boot(t);
    ctx.withRecovery();
    ctx.person().emailVerifiedAt = null;
    const res = await ctx.call('POST', '/users', {
      name: 'Priya',
      email: MAIN,
      publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      emailProofToken: await seedEmailProof(MAIN),
      replaceExistingDevices: true,
    });
    assert.equal(res.json.keyRegistered, true, res.text);
    assert.equal(ctx.person().recoveryEmail, null);
    await waitFor(5);
    assert.deepEqual(ctx.notices.map((n) => [n.to, n.notice.kind]), [[RECOVERY, 'recovery_removed']]);
  });
});

describe('emails share one safe layout', () => {
  const account = 'p•••e@gmail.com';
  const recovery = 'r•••i@gmail.com';
  const evil = '<img src=x onerror=alert(1)> https://evil.example';
  const all = [
    renderCodeEmail('123456', 'sign_in'),
    renderCodeEmail('123456', 'verify_email'),
    renderCodeEmail('123456', 'group_recovery'),
    renderCodeEmail('123456', 'recovery_add', account),
    renderCodeEmail('123456', 'recovery_sign_in', account),
    renderCodeEmail('123456', 'change_recovery', account),
    renderCodeEmail('123456', 'delete_account', account),
    ...(['main', 'recovery'] as const).flatMap((to) => [
      renderNoticeEmail({ kind: 'recovery_added', to, account, recovery }),
      renderNoticeEmail({ kind: 'recovery_changed', to, account, recovery, newRecovery: 'n•••w@example.com' }),
      renderNoticeEmail({ kind: 'recovery_removed', to, account, recovery }),
      renderNoticeEmail({ kind: 'recovery_sign_in', to, account, recovery, deviceLabel: evil, removedDevice: evil, at: new Date('2026-12-23T08:30:00Z') }),
    ]),
  ];

  it('has a subject, text and HTML, no links, nothing remote, and escapes what people typed', () => {
    for (const mail of all) {
      assert.ok(mail.subject.length > 5 && mail.subject.length < 80, mail.subject);
      assert.doesNotMatch(mail.subject, /[\r\n]/);
      assert.match(mail.text, /Please don't reply to this email\./);
      assert.equal((mail.html.match(/<img /g) ?? []).length, 1, 'only the attached logo');
      assert.doesNotMatch(mail.html, /<a |https?:|src="(?!cid:)|url\(/);
      assert.doesNotMatch(mail.text, /https?:/);
      assert.doesNotMatch(mail.html + mail.text, /—/);
      assert.equal(mail.inlineImages.length, 1);
    }
  });

  it('says who set the address, and the time and device of a sign-in', () => {
    const added = renderNoticeEmail({ kind: 'recovery_added', to: 'recovery', account, recovery });
    assert.ok(added.text.includes(`${account} set this address as its Splitr recovery email`));
    assert.match(added.text, /If you don't know this account/);
    const signIn = renderNoticeEmail({ kind: 'recovery_sign_in', to: 'main', account, recovery, deviceLabel: 'Pixel 9', at: new Date('2026-12-23T08:30:00Z') });
    assert.ok(signIn.text.includes('Pixel 9'));
    assert.ok(signIn.text.includes('23 December 2026, 08:30 UTC'));
  });

  it('never claims that the main inbox is needed as well', () => {
    for (const mail of all) {
      assert.doesNotMatch(mail.text, /both inboxes|codes from|code from this inbox and|can't open the account on its own|read the inbox of/);
    }
    const signIn = { kind: 'recovery_sign_in', account, recovery, at: new Date() } as const;
    for (const to of ['main', 'recovery'] as const) {
      assert.ok(renderNoticeEmail({ ...signIn, to }).text.includes('with a code sent to the recovery email'));
    }
    assert.match(renderNoticeEmail({ kind: 'recovery_added', to: 'recovery', account, recovery }).text, /Anyone who can read this inbox can sign in to that account/);
  });

  it('keeps the new fields out of logs', () => {
    const out = JSON.stringify(redactSensitive({ recoveryEmail: RECOVERY, recoveryProofToken: 'abc', newRecovery: 'x' }));
    assert.equal(out.includes(RECOVERY) || out.includes('abc'), false);
  });
});
