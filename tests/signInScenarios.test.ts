import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { createApp } from '@/app';
import { webauthnAdapter } from '@/services/passkey/config';
import { hashRecoveryCode } from '@/services/recoveryCodes';
import { resetCoordinationAdapter } from '@/utils/coordination';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { emailDelivery } from '@/utils/email';
import * as webPush from '@/utils/webPush';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { seedEmailProof } from './helpers/emailProof';
import { generateTestKeyPair, newObjectId, waitFor } from './helpers/testUtils';

/** The numbered scenarios of docs/EMAIL_VERIFICATION.md, as the server decides them. */

const MAIN = 'nia@example.com';
const RECOVERY = 'nia.backup@example.org';
const BACKUP_CODE = 'ABCD-EFGH-JKMN';

const passkey = (backedUp: boolean) => ({
  credentialId: 'cred', publicKey: Buffer.from('pk'), counter: 1, transports: [], backedUp,
  deviceType: backedUp ? 'multiDevice' : 'singleDevice', label: 'Passkey', createdAt: new Date(), lastUsedAt: new Date(),
});
const backupCode = (used = false) => ({
  codeHash: hashRecoveryCode(BACKUP_CODE.replace(/-/g, '')), usedAt: used ? new Date() : null,
});

async function boot(t: any, account: Record<string, unknown> = {}, deviceCount = 1) {
  const db = new InMemoryMongoStore();
  db.install(t);
  await resetCoordinationAdapter();
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
  const banners: any[] = [];
  t.mock.method(wsMod, 'notifySecurityAlert', (_id: string, event: any) => banners.push(event) > 0);
  t.mock.method(webPush, 'sendSecurityAlertPush', async () => ({ enabled: true, sent: 1, pruned: 0 }));
  const codes: { to: string; code: string }[] = [];
  t.mock.method(emailDelivery, 'sendCodeEmail', async (input: any) => {
    codes.push(input);
    return 'logged';
  });
  const notices: any[] = [];
  t.mock.method(emailDelivery, 'sendNoticeEmail', async (input: any) => {
    notices.push(input);
    return 'logged';
  });

  const devices = Array.from({ length: deviceCount }, () => generateTestKeyPair());
  const keys = devices.map((kp, i) => ({
    kid: kp.kid, jwk: parsePublicKeyJwk(kp.publicKeyJwk).safeJwk, label: `Device ${i}`,
    addedAt: new Date(Date.now() - (100 - i) * 86_400_000).toISOString(),
  }));
  const personId = newObjectId();
  const groupId = newObjectId();
  db.collections.persons.push({
    _id: personId, name: 'Nia', email: MAIN, emailVerifiedAt: new Date(), publicKeys: keys,
    passkeys: [], recoveryCodes: [], recoveryEmail: null, ...account,
  });
  db.collections.groups.push({ _id: groupId, name: 'Trip', members: [personId], groupSecret: 's' });
  db.collections.balances.push({
    _id: newObjectId(), person: personId, group: groupId,
    publicKeys: keys.map((k) => ({ ...k, trustedForAccount: true })),
  });

  const server = http.createServer(createApp());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
    await resetCoordinationAdapter();
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const post = async (path: string, body: unknown, headers: Record<string, string> = {}) => {
    const res = await fetch(`${baseUrl}${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null, text };
  };
  const person = () => db.collections.persons.find((p) => String(p._id) === personId);
  const kids = () => person().publicKeys.map((k: any) => k.kid);
  const phone = generateTestKeyPair();
  /** Enters the code from the main inbox on a new phone. */
  const enterMainCode = async (extra: Record<string, unknown> = {}) =>
    post('/users', {
      name: 'Nia', email: MAIN, publicKeyJwk: phone.publicKeyJwk, deviceLabel: 'New phone',
      ...extra, emailProofToken: extra.emailProofToken ?? (await seedEmailProof(MAIN)),
    });
  return { db, post, person, kids, personId, groupId, devices, phone, enterMainCode, codes, notices, banners };
}

const NOTHING = { passkey: false, backupCode: false, recoveryEmail: false };

describe('sign-in scenarios', () => {
  for (const [name, account] of [
    ['4 the browser lost its key / 5 the only phone is lost, nothing set up', {}],
    ['a passkey that exists on one device only does not count', { passkeys: [passkey(false)] }],
    ['used-up backup codes do not count', { recoveryCodes: [backupCode(true)] }],
  ] as const) {
    it(`${name}: the emailed code signs in, the other devices stay and are told`, async (t) => {
      const ctx = await boot(t, account);
      const res = await ctx.enterMainCode();
      assert.equal(res.status, 201, res.text);
      assert.equal(res.json.keyRegistered, true);
      assert.equal(res.json.created, false);
      assert.equal(res.json.replacedDevices, false);
      assert.deepEqual(res.json.groups, [{ groupId: ctx.groupId, groupSecret: 's' }]);
      assert.deepEqual(ctx.kids(), [ctx.devices[0].kid, ctx.phone.kid]);
      assert.equal(ctx.person().passkeys.length, (account as any).passkeys?.length ?? 0);
      await waitFor(20);
      assert.deepEqual(ctx.notices.map((n) => [n.to, n.notice.event, n.notice.deviceLabel]), [
        [MAIN, 'email_code_sign_in', 'New phone'],
      ]);
      assert.deepEqual(ctx.banners, [{ event: 'email_code_sign_in', kid: ctx.phone.kid, deviceLabel: 'New phone' }]);
    });
  }

  for (const [name, account, has] of [
    ['6 backup codes', { recoveryCodes: [backupCode(true), backupCode()] }, { ...NOTHING, backupCode: true }],
    ['7 a recovery email', { recoveryEmail: RECOVERY }, { ...NOTHING, recoveryEmail: true }],
    ['2 a synced passkey', { passkeys: [passkey(true)] }, { ...NOTHING, passkey: true }],
  ] as const) {
    it(`${name}: the emailed code asks for one more step, offers only that, and is not used up`, async (t) => {
      const ctx = await boot(t, account);
      const res = await ctx.enterMainCode();
      assert.equal(res.status, 201);
      // `requiresDeviceApproval` keeps older apps on their approval screen.
      assert.deepEqual(res.json, {
        keyRegistered: false, requiresDeviceApproval: true, oneMoreStep: { ...has, otherDevice: true },
      });
      assert.deepEqual(ctx.kids(), [ctx.devices[0].kid]);
      await waitFor(20);
      assert.equal(ctx.notices.length + ctx.banners.length, 0);
    });
  }

  it('11 someone else reads the inbox of a protected account: consent flags and a claim link do not help either', async (t) => {
    const ctx = await boot(t, { recoveryCodes: [backupCode()] });
    const res = await ctx.enterMainCode({ replaceExistingDevices: true });
    assert.equal(res.json.keyRegistered, false);
    const seat = ctx.db.collections.balances[0];
    Object.assign(seat, { claimToken: 'tok-1234567890123456', claimTokenExpiresAt: new Date(Date.now() + 60_000) });
    const claim = await ctx.post(`/groups/${ctx.groupId}/claim`, {
      claimToken: seat.claimToken, publicKeyJwk: ctx.phone.publicKeyJwk,
      emailProofToken: await seedEmailProof(MAIN), replaceExistingDevices: true,
    }, { 'x-group-secret': 's' });
    assert.equal(claim.status, 409, claim.text);
    assert.equal(claim.json.code, 'CLAIM_REQUIRES_DEVICE_APPROVAL');
    assert.deepEqual(claim.json.oneMoreStep, { ...NOTHING, backupCode: true, otherDevice: true });
    assert.deepEqual(ctx.kids(), [ctx.devices[0].kid]);
  });

  it('12 someone else reads the inbox of an unprotected account: same rule on a claim link, and the owner is told', async (t) => {
    const ctx = await boot(t);
    const seat = ctx.db.collections.balances[0];
    Object.assign(seat, { claimToken: 'tok-1234567890123456', claimTokenExpiresAt: new Date(Date.now() + 60_000) });
    const claimPath = `/groups/${ctx.groupId}/claim`;
    const body = { claimToken: seat.claimToken, publicKeyJwk: ctx.phone.publicKeyJwk };
    // Before the code nothing says whether the email has an account.
    const bare = await ctx.post(claimPath, body, { 'x-group-secret': 's' });
    assert.equal(bare.json.code, 'CLAIM_REQUIRES_EMAIL_VERIFICATION');
    const claim = await ctx.post(claimPath, { ...body, emailProofToken: await seedEmailProof(MAIN) }, { 'x-group-secret': 's' });
    assert.equal(claim.status, 200, claim.text);
    assert.deepEqual(ctx.kids(), [ctx.devices[0].kid, ctx.phone.kid]);
    await waitFor(20);
    assert.deepEqual(ctx.notices.map((n) => n.notice.event), ['email_code_sign_in']);
    assert.equal(ctx.banners.length, 1);
  });

  it('6 then finishes with the backup code (7 finishes as 8 does)', async (t) => {
    const withCodes = await boot(t, { recoveryCodes: [backupCode()] });
    const byCode = await withCodes.post('/users/recovery-codes/recover', { email: MAIN, code: BACKUP_CODE, publicKeyJwk: withCodes.phone.publicKeyJwk });
    assert.equal(byCode.status, 200, byCode.text);
    assert.deepEqual(withCodes.kids(), [withCodes.devices[0].kid, withCodes.phone.kid]);
  });

  it('8 lost phone and main inbox: the main address and a code sent to the recovery email', async (t) => {
    const ctx = await boot(t, { recoveryEmail: RECOVERY });
    const base = { email: MAIN, recoveryEmail: RECOVERY };
    await ctx.post('/users/recovery-email/request', base);
    await waitFor(10);
    assert.deepEqual(ctx.codes.map((c) => c.to), [RECOVERY], 'nothing goes to the lost inbox');
    const ver = await ctx.post('/users/recovery-email/verify', { ...base, code: ctx.codes[0].code });
    const res = await ctx.post('/users/recovery-email/sign-in', {
      ...base, recoveryProofToken: ver.json.recoveryProofToken, publicKeyJwk: ctx.phone.publicKeyJwk,
    });
    assert.equal(res.status, 200, res.text);
    assert.ok(ctx.kids().includes(ctx.phone.kid));
  });

  it('9 protection that cannot be used and 10 everything lost: no way in without a proof', async (t) => {
    const ctx = await boot(t, { recoveryCodes: [backupCode()] });
    const jwk = ctx.phone.publicKeyJwk;
    assert.equal((await ctx.enterMainCode()).json.keyRegistered, false);
    assert.equal((await ctx.post('/users/recovery-codes/recover', { email: MAIN, code: 'NNNN-NNNN-NNNN', publicKeyJwk: jwk })).status, 401);
    assert.deepEqual((await ctx.post('/users', { name: 'Nia', email: MAIN, publicKeyJwk: jwk })).json, { keyRegistered: false });
    assert.deepEqual(ctx.kids(), [ctx.devices[0].kid]);
  });

  it('2 a new phone with the synced passkey is in at once', async (t) => {
    const ctx = await boot(t, { passkeys: [passkey(true)] });
    t.mock.method(webauthnAdapter, 'verifyAuthenticationResponse', async () => ({
      verified: true, authenticationInfo: { newCounter: 2, credentialBackedUp: true },
    }));
    const opts = await ctx.post('/users/passkeys/login/options', {});
    const res = await ctx.post('/users/passkeys/login/verify', {
      challengeId: opts.json.challengeId, publicKeyJwk: ctx.phone.publicKeyJwk,
      assertion: { id: 'cred', rawId: 'cred', type: 'public-key', response: { clientDataJSON: 'c', authenticatorData: 'a', signature: 's' } },
    });
    assert.equal(res.status, 200, res.text);
    assert.ok(ctx.kids().includes(ctx.phone.kid));
  });

  it('a full account asks which device goes, keeps the code usable until then, and removes only that one', async (t) => {
    const ctx = await boot(t, {}, 5);
    const emailProofToken = await seedEmailProof(MAIN);
    const full = await ctx.enterMainCode({ emailProofToken, canChooseDevice: true });
    assert.equal(full.status, 409, full.text);
    assert.equal(full.json.code, 'DEVICE_LIMIT_REACHED');
    assert.equal(ctx.kids().length, 5);
    const res = await ctx.enterMainCode({ emailProofToken, canChooseDevice: true, removeKid: ctx.devices[3].kid });
    assert.equal(res.status, 201, res.text);
    assert.equal(res.json.removedDevice, 'Device 3');
    assert.deepEqual(ctx.kids(), [0, 1, 2, 4].map((i) => ctx.devices[i].kid).concat(ctx.phone.kid));
    const again = await ctx.enterMainCode({ emailProofToken, publicKeyJwk: generateTestKeyPair().publicKeyJwk });
    assert.equal(again.json.code, 'EMAIL_PROOF_INVALID', 'the code works once');
  });
});
