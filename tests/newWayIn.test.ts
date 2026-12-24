import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createApp } from '@/app';
import { webauthnAdapter } from '@/services/passkey/config';
import { hashRecoveryCode } from '@/services/recoveryCodes';
import { resetCoordinationAdapter } from '@/utils/coordination';
import { emailDelivery } from '@/utils/email';
import * as webPush from '@/utils/webPush';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId } from './helpers/testUtils';

const MAIN = 'omar@example.com';
const RECOVERY = 'omar.backup@example.org';

async function boot(t: any, account: Record<string, unknown> = {}) {
  const db = new InMemoryMongoStore();
  db.install(t);
  await resetCoordinationAdapter();
  for (const fn of ['notifyQueryInvalidation', 'notifyTrustedQueryInvalidation', 'notifySecurityAlert'] as const) {
    t.mock.method(wsMod, fn, () => true);
  }
  t.mock.method(webPush, 'sendSecurityAlertPush', async () => ({ enabled: true, sent: 1, pruned: 0 }));
  t.mock.method(emailDelivery, 'sendNoticeEmail', async () => 'logged');
  const codes: { to: string; code: string; purpose: string }[] = [];
  t.mock.method(emailDelivery, 'sendCodeEmail', async (input: any) => {
    codes.push(input);
    return 'logged';
  });
  const device = generateTestKeyPair();
  const personId = newObjectId();
  db.collections.persons.push({
    _id: personId, name: 'Omar', email: MAIN, emailVerifiedAt: new Date(), recoveryEmail: null,
    publicKeys: [{ kid: device.kid, jwk: device.publicKeyJwk, label: 'Phone' }], passkeys: [], recoveryCodes: [], ...account,
  });
  const server = http.createServer(createApp());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
    await resetCoordinationAdapter();
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const post = async (path: string, body?: unknown) => {
    const raw = body === undefined ? '' : JSON.stringify(body);
    const nonce = `n-${newObjectId()}`;
    const timestamp = String(Date.now());
    const res = await fetch(`${baseUrl}${path}`, {
      method: 'POST',
      headers: {
        ...(raw ? { 'Content-Type': 'application/json' } : {}),
        'x-person-id': personId, 'x-nonce': nonce, 'x-timestamp': timestamp, 'x-key-id': device.kid,
        'x-signature': device.signHttp('POST', path, nonce, raw, timestamp),
      },
      ...(raw ? { body: raw } : {}),
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null, text };
  };
  const prove = async (action: string, inbox = 'main') => {
    const req = await post('/users/me/change-code', { action, inbox });
    assert.equal(req.status, 202, req.text);
    const ver = await post('/users/me/change-code/verify', { action, inbox, code: codes.at(-1)!.code });
    assert.equal(ver.status, 200, ver.text);
    return ver.json.emailProofToken as string;
  };
  return { db, post, prove, codes, personId, person: () => db.collections.persons[0] };
}

const passkey = (credentialId = 'cred') => ({ credentialId, publicKey: Buffer.from('pk'), counter: 1, transports: [], backedUp: true });
const assertion = (id = 'cred') => ({
  id, rawId: id, type: 'public-key', response: { clientDataJSON: 'c', authenticatorData: 'a', signature: 's' },
});
const OPTIONS = '/users/passkeys/register/options';
const GENERATE = '/users/recovery-codes/generate';
const usedCode = { codeHash: hashRecoveryCode('ABCDEFGHJKMN'), usedAt: new Date() };

describe('another passkey or new backup codes need a passkey or an emailed code', () => {
  it('the first passkey and the first backup codes need nothing more', async (t) => {
    const ctx = await boot(t);
    assert.equal((await ctx.post(OPTIONS)).status, 200);
    assert.equal((await ctx.post(GENERATE)).status, 200);
  });

  for (const [what, path, action, account] of [
    ['another passkey', OPTIONS, 'add_passkey', { passkeys: [passkey()] }],
    ['new backup codes', GENERATE, 'new_backup_codes', { recoveryCodes: [usedCode], passkeys: [passkey()] }],
  ] as const) {
    it(`${what}: refused without a proof, in words an older app can show`, async (t) => {
      const ctx = await boot(t, account);
      const res = await ctx.post(path);
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'ACCOUNT_CHANGE_NEEDS_CODE');
      assert.match(res.json.message, /Reload Splitr/);
      assert.equal(ctx.person().recoveryCodes.length, (account as any).recoveryCodes?.length ?? 0);
      assert.equal(ctx.db.collections.webauthnChallenges.length, 0);
    });

    it(`${what}: an emailed code is enough, once, and only for this`, async (t) => {
      const ctx = await boot(t, account);
      const emailProofToken = await ctx.prove(action);
      const other = path === OPTIONS ? GENERATE : OPTIONS;
      ctx.person().recoveryCodes = [usedCode];
      const wrong = await ctx.post(other, { emailProofToken });
      assert.equal(wrong.status, 400);
      assert.equal(wrong.json.code, 'EMAIL_PROOF_INVALID');
      assert.equal((await ctx.post(path, { emailProofToken })).status, 200);
      assert.equal((await ctx.post(path, { emailProofToken })).json.code, 'EMAIL_PROOF_INVALID');
    });

    it(`${what}: a passkey of this account is enough, once`, async (t) => {
      const ctx = await boot(t, account);
      let verified = true;
      t.mock.method(webauthnAdapter, 'verifyAuthenticationResponse', async () => ({
        verified, authenticationInfo: { newCounter: 2, credentialBackedUp: true },
      }));
      const ask = async () => (await ctx.post('/users/passkeys/confirm/options')).json;
      const { challengeId, options } = await ask();
      assert.deepEqual(options.allowCredentials.map((c: any) => c.id), ['cred']);
      assert.equal((await ctx.post(path, { passkeyProof: { challengeId, assertion: assertion() } })).status, 200);
      assert.equal((await ctx.post(path, { passkeyProof: { challengeId, assertion: assertion() } })).status, 400);

      const foreign = { challengeId: (await ask()).challengeId, assertion: assertion('someone-elses') };
      assert.equal((await ctx.post(path, { passkeyProof: foreign })).status, 401);
      verified = false;
      const bad = { challengeId: (await ask()).challengeId, assertion: assertion() };
      assert.equal((await ctx.post(path, { passkeyProof: bad })).status, 401);
    });
  }

  it('a sign-in challenge cannot confirm anything', async (t) => {
    const ctx = await boot(t, { passkeys: [passkey()] });
    t.mock.method(webauthnAdapter, 'verifyAuthenticationResponse', async () => ({
      verified: true, authenticationInfo: { newCounter: 2, credentialBackedUp: true },
    }));
    const login = await ctx.post('/users/passkeys/login/options', {});
    const res = await ctx.post(OPTIONS, { passkeyProof: { challengeId: login.json.challengeId, assertion: assertion() } });
    assert.equal(res.status, 400);
  });

  it('a recovery email added in the last week cannot approve it', async (t) => {
    const ctx = await boot(t, { passkeys: [passkey()], recoveryEmail: RECOVERY, recoveryEmailAddedAt: new Date() });
    const early = await ctx.post('/users/me/change-code', { action: 'add_passkey', inbox: 'recovery' });
    assert.equal(early.json.code, 'RECOVERY_EMAIL_TOO_NEW');
    ctx.person().recoveryEmailAddedAt = new Date(Date.now() - 8 * 86_400_000);
    const emailProofToken = await ctx.prove('add_passkey', 'recovery');
    assert.equal(ctx.codes.at(-1)!.to, RECOVERY);
    assert.equal((await ctx.post(OPTIONS, { emailProofToken })).status, 200);
  });
});
