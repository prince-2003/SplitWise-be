import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { completeAccountLink, createAccountLink } from '@/services/deviceAuth/accountLinks';
import { completeDeviceLink, createDeviceLinkToken } from '@/services/group/devices';
import { verifyPasskeyLogin, verifyPasskeyRegistration } from '@/services/passkey';
import { webauthnAdapter } from '@/services/passkey/config';
import { generateRecoveryCodesForPerson, hashRecoveryCode, recoverWithCode } from '@/services/recoveryCodes';
import { emailDelivery } from '@/utils/email';
import { renderNoticeEmail } from '@/utils/email/template';
import type { NoticeEmail } from '@/utils/email/template';
import * as webPush from '@/utils/webPush';
import * as wsMod from '@/ws/deviceAuthWs';
import { SECURITY_ALERT_EVENTS } from '@contract/index';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, waitFor } from './helpers/testUtils';

const MAIN = 'alice@alerts.test';

function setup(t: any) {
  const db = new InMemoryMongoStore();
  db.install(t);
  t.mock.method(wsMod, 'notifyQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
  const emails: { to: string; notice: NoticeEmail }[] = [];
  t.mock.method(emailDelivery, 'sendNoticeEmail', async (input: any) => {
    emails.push(input);
    return 'logged';
  });
  const pushes: any[] = [];
  t.mock.method(webPush, 'sendSecurityAlertPush', async (personId: string, event: any) => {
    pushes.push({ personId, ...event });
    return { enabled: true, sent: 1, pruned: 0 };
  });
  const banners: any[] = [];
  t.mock.method(wsMod, 'notifySecurityAlert', (personId: string, event: any) => banners.push({ personId, ...event }) > 0);

  const phone = generateTestKeyPair();
  const personId = newObjectId();
  const groupId = newObjectId();
  const key = { kid: phone.kid, jwk: phone.publicKeyJwk, label: 'Phone' };
  db.collections.persons.push({
    _id: personId, name: 'Alice', email: MAIN, emailVerifiedAt: new Date(), recoveryEmail: 'backup@alerts.test',
    publicKeys: [key], passkeys: [], recoveryCodes: [],
  });
  db.collections.groups.push({ _id: groupId, name: 'Trip', members: [personId], groupSecret: 's' });
  db.collections.balances.push({ _id: newObjectId(), person: personId, group: groupId, publicKeys: [{ ...key, trustedForAccount: true }] });
  const person = db.collections.persons[0];
  const challenge = (purpose: string) =>
    db.collections.webauthnChallenges.push({
      _id: newObjectId(), challengeId: 'chal', challenge: 'c', purpose, person: purpose === 'register' ? personId : null,
      expiresAt: new Date(Date.now() + 60_000),
    });
  return { db, emails, pushes, banners, phone, personId, groupId, person, challenge };
}
type Ctx = ReturnType<typeof setup>;

describe('every new way into an account is announced', () => {
  const laptop = generateTestKeyPair();
  const jwk = laptop.publicKeyJwk as any;
  const cases: { event: (typeof SECURITY_ALERT_EVENTS)[number]; name: string; by: 'laptop' | 'phone'; run: (ctx: Ctx, t: any) => Promise<unknown> }[] = [
    {
      event: 'passkey_sign_in', name: 'passkey sign-in', by: 'laptop',
      run: (ctx, t) => {
        ctx.person.passkeys = [{ credentialId: 'cred', publicKey: Buffer.from('pk'), counter: 1, transports: [] }];
        ctx.challenge('login');
        t.mock.method(webauthnAdapter, 'verifyAuthenticationResponse', async () => ({
          verified: true, authenticationInfo: { newCounter: 2, credentialBackedUp: true },
        }));
        return verifyPasskeyLogin({ challengeId: 'chal', assertion: { id: 'cred' } as any, publicKeyJwk: jwk, deviceLabel: 'Laptop' });
      },
    },
    {
      event: 'backup_code_sign_in', name: 'backup code sign-in', by: 'laptop',
      run: (ctx) => {
        ctx.person.recoveryCodes = [{ codeHash: hashRecoveryCode('ABCDEFGHJKMN'), usedAt: null }];
        return recoverWithCode({ email: MAIN, code: 'ABCD-EFGH-JKMN', publicKeyJwk: jwk, deviceLabel: 'Laptop' });
      },
    },
    {
      event: 'link_sign_in', name: 'account QR or link', by: 'laptop',
      run: async (ctx) => {
        const { accountLinkToken } = await createAccountLink(ctx.personId, ctx.phone.kid);
        return completeAccountLink(accountLinkToken, jwk, 'Laptop');
      },
    },
    {
      event: 'link_sign_in', name: 'account-wide group link', by: 'laptop',
      run: async (ctx) => {
        const { linkToken } = await createDeviceLinkToken(ctx.groupId, ctx.personId, true, ctx.phone.kid);
        return completeDeviceLink(ctx.groupId, linkToken, jwk, 'Laptop');
      },
    },
    {
      event: 'passkey_added', name: 'passkey added', by: 'phone',
      run: (ctx, t) => {
        ctx.challenge('register');
        t.mock.method(webauthnAdapter, 'verifyRegistrationResponse', async () => ({
          verified: true,
          registrationInfo: { credential: { id: 'new', publicKey: new Uint8Array([1]), counter: 0, transports: [] }, credentialDeviceType: 'multiDevice', credentialBackedUp: true },
        }));
        return verifyPasskeyRegistration(
          ctx.personId, { challengeId: 'chal', response: { id: 'new', response: {} } as any }, undefined,
          { personId: ctx.personId, kid: ctx.phone.kid }
        );
      },
    },
    {
      event: 'backup_codes_created', name: 'backup codes made', by: 'phone',
      run: (ctx) => generateRecoveryCodesForPerson(ctx.personId, { personId: ctx.personId, kid: ctx.phone.kid }),
    },
  ];

  for (const { event, name, by, run } of cases) {
    it(`${name}: one email to the main inbox, and an alert to the other devices`, async (t) => {
      const ctx = setup(t);
      await run(ctx, t);
      await waitFor(20);
      const kid = by === 'phone' ? ctx.phone.kid : laptop.kid;
      const deviceLabel = by === 'phone' ? 'Phone' : 'Laptop';
      assert.deepEqual(ctx.emails.map((e) => [e.to, e.notice.kind, (e.notice as any).event, (e.notice as any).deviceLabel]), [
        [MAIN, 'security_alert', event, deviceLabel],
      ]);
      const alert = { personId: ctx.personId, event, kid, deviceLabel };
      assert.deepEqual(ctx.pushes, [alert]);
      assert.deepEqual(ctx.banners, [alert]);
    });
  }

  it('a refused sign-in announces nothing, and a failed email does not undo a real one', async (t) => {
    const ctx = setup(t);
    await assert.rejects(recoverWithCode({ email: MAIN, code: 'NNNN-NNNN-NNNN', publicKeyJwk: jwk }));
    await waitFor(20);
    assert.equal(ctx.emails.length + ctx.pushes.length + ctx.banners.length, 0);

    t.mock.method(emailDelivery, 'sendNoticeEmail', async () => {
      throw new Error('smtp down');
    });
    assert.equal((await generateRecoveryCodesForPerson(ctx.personId)).codes.length, 8);
  });

  it('messages say what happened and what to check, without secrets or links', () => {
    for (const event of SECURITY_ALERT_EVENTS) {
      const mail = renderNoticeEmail({
        kind: 'security_alert', to: 'main', account: 'a•••e@alerts.test', event,
        deviceLabel: 'https://evil.example', at: new Date('2026-12-24T08:30:00Z'),
      });
      assert.match(mail.text, /passkeys/);
      assert.ok(mail.text.includes('24 December 2026, 08:30 UTC'));
      assert.doesNotMatch(mail.text + mail.html, /https?:|evil\.example|—/);
      const push = webPush.buildSecurityAlertPushPayload(event, 'https://evil.example/1');
      assert.equal(push.kind, 'security_alert');
      assert.doesNotMatch(push.body, /[:/\d]/);
    }
  });
});
