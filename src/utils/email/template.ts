/**
 * Every email Splitr sends (subject, plain text and HTML), built on one shared layout.
 *
 * The HTML is table-based with inline styles so it renders in Gmail, Outlook and Apple Mail;
 * it uses no web fonts that must load, no tracking pixels, no remote images and no links. The logo
 * travels inside the message as an inline (CID) attachment, so nothing is fetched from a remote
 * host and the message never points at the shared *.vercel.app domain, which spam filters treat as
 * suspicious. If a client still blocks it (Gmail does in Spam), the dark rounded tile remains.
 * Every value is HTML-escaped by the layout. Colours are the design system's light and dark tokens.
 */

import type { SecurityAlertEvent } from '@contract/index';
import { SPLITR_LOGO_CID, SPLITR_LOGO_FILENAME, SPLITR_LOGO_PNG_BASE64 } from './logo';

export type CodeEmailPurpose =
  | 'sign_in'
  | 'verify_email'
  | 'group_recovery'
  | 'recovery_add'
  | 'recovery_sign_in'
  | 'change_recovery'
  | 'delete_account'
  | 'add_passkey'
  | 'new_backup_codes';

/** An image shipped inside the message and referenced from the HTML as `cid:<cid>`. */
export interface InlineImage {
  cid: string;
  filename: string;
  contentType: 'image/png';
  base64: string;
}

const FONT_STACK =
  "'Plus Jakarta Sans', -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";
const MONO_STACK = "'JetBrains Mono', ui-monospace, Menlo, Consolas, monospace";
const ALABASTER = '#F6F5F0';
const OBSIDIAN = '#121316';
const MUTED = '#5E5F5B';
const STONE = '#E6E4DC';

export interface RenderedEmail {
  subject: string;
  text: string;
  html: string;
  inlineImages: InlineImage[];
}

export function escapeHtml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

interface EmailContent {
  subject: string;
  /** Preview line in the inbox list. */
  preheader: string;
  heading: string;
  intro: string;
  /** One-time code, shown large. */
  code?: string;
  /** Facts, as label and value. */
  details?: [label: string, value: string][];
  /** The one line that must not be missed. */
  important: string;
  advice?: string;
}

/** Plain text and HTML come from the same content, so they cannot drift apart. */
function renderEmail(content: EmailContent): RenderedEmail {
  const { subject, heading, intro, code, details = [], important, advice } = content;
  const text = [
    'Splitr',
    '',
    heading,
    '',
    intro,
    '',
    ...(code ? [`    ${code}`, ''] : []),
    ...(details.length ? [...details.map(([label, value]) => `${label}: ${value}`), ''] : []),
    important,
    '',
    ...(advice ? [advice, ''] : []),
    '--',
    "Splitr · Please don't reply to this email.",
    '',
  ].join('\r\n');

  const e = escapeHtml;
  const paragraph = (value: string, muted: boolean) =>
    `<p class="${muted ? 'sp-muted' : 'sp-ink'}" style="margin:16px 0 0 0;font-family:${FONT_STACK};font-size:15px;line-height:22px;${muted ? '' : 'font-weight:600;'}color:${muted ? MUTED : OBSIDIAN};">${e(value)}</p>`;
  const codeBlock = code
    ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:24px;">
              <tr>
                <td align="center" class="sp-inset" style="background-color:${ALABASTER};border:1px solid ${STONE};border-radius:14px;padding:18px 12px;font-family:${MONO_STACK};font-size:34px;line-height:1.2;font-weight:700;letter-spacing:10px;color:${OBSIDIAN};">${e(code)}</td>
              </tr>
            </table>`
    : '';
  const detailBlock = details.length
    ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="sp-inset" style="margin-top:24px;background-color:${ALABASTER};border:1px solid ${STONE};border-radius:14px;">
              <tr>
                <td style="padding:4px 16px 16px 16px;">${details
                  .map(
                    ([label, value]) =>
                      `<p class="sp-muted" style="margin:12px 0 0 0;font-family:${FONT_STACK};font-size:13px;line-height:18px;color:${MUTED};">${e(label)}</p><p class="sp-ink" style="margin:0;font-family:${FONT_STACK};font-size:15px;line-height:22px;font-weight:600;color:${OBSIDIAN};word-break:break-word;">${e(value)}</p>`
                  )
                  .join('')}</td>
              </tr>
            </table>`
    : '';

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>${e(subject)}</title>
<style>
  @media (prefers-color-scheme: dark) {
    .sp-body { background-color: #11100D !important; }
    .sp-card { background-color: #1A1916 !important; border-color: #312F2B !important; }
    .sp-ink { color: #EEEDE8 !important; }
    .sp-muted { color: #AFAEAA !important; }
    .sp-inset { background-color: #23211E !important; color: #EEEDE8 !important; border-color: #312F2B !important; }
  }
</style>
</head>
<body class="sp-body" style="margin:0;padding:0;background-color:${ALABASTER};">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:${ALABASTER};opacity:0;">${e(content.preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="sp-body" style="background-color:${ALABASTER};">
  <tr>
    <td align="center" style="padding:32px 16px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:480px;">
        <tr>
          <td style="padding:0 4px 20px 4px;">
            <table role="presentation" cellpadding="0" cellspacing="0" border="0">
              <tr>
                <td width="44" height="44" style="width:44px;height:44px;background-color:${OBSIDIAN};border-radius:12px;"><img src="cid:${SPLITR_LOGO_CID}" width="44" height="44" alt="" style="display:block;width:44px;height:44px;border:0;border-radius:12px;"></td>
                <td class="sp-ink" style="vertical-align:middle;padding-left:12px;font-family:${FONT_STACK};font-size:20px;font-weight:700;letter-spacing:-0.25px;color:${OBSIDIAN};">Splitr</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td class="sp-card" style="background-color:#FFFFFF;border:1px solid ${STONE};border-radius:20px;padding:28px 24px;">
            <h1 class="sp-ink" style="margin:0 0 8px 0;font-family:${FONT_STACK};font-size:24px;line-height:30px;font-weight:700;letter-spacing:-0.4px;color:${OBSIDIAN};">${e(heading)}</h1>
            <p class="sp-muted" style="margin:0;font-family:${FONT_STACK};font-size:15px;line-height:22px;color:${MUTED};">${e(intro)}</p>
            ${codeBlock}${detailBlock}
            ${paragraph(important, false)}
            ${advice ? paragraph(advice, true) : ''}
          </td>
        </tr>
        <tr>
          <td class="sp-muted" style="padding:20px 4px 0 4px;font-family:${FONT_STACK};font-size:13px;line-height:18px;color:${MUTED};">
            Splitr &middot; Please don't reply to this email.
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>
`;

  return {
    subject,
    text,
    html,
    inlineImages: [
      {
        cid: SPLITR_LOGO_CID,
        filename: SPLITR_LOGO_FILENAME,
        contentType: 'image/png',
        base64: SPLITR_LOGO_PNG_BASE64,
      },
    ],
  };
}

export const CODE_TTL_MINUTES = 10;

const IGNORE_LINE =
  "If you didn't request this, you can ignore this email. Someone may have typed your address by mistake.";

const NOT_YOU_SIGNED_IN =
  "If this wasn't you, don't share the code: someone is using a device that is signed in to your account. Open Splitr on a device you trust, go to Devices and sign out every device you don't recognise.";

/** `account` is the masked main address of the account the code belongs to. */
const CODE_COPY: Record<
  CodeEmailPurpose,
  (account: string) => { heading: string; intro: string; advice: string }
> = {
  sign_in: () => ({
    heading: 'Your sign-in code',
    intro: 'Enter this code in Splitr to continue signing in.',
    advice: IGNORE_LINE,
  }),
  verify_email: () => ({
    heading: 'Confirm your email',
    intro: 'Enter this code in Splitr to confirm this is your email address.',
    advice: IGNORE_LINE,
  }),
  group_recovery: () => ({
    heading: 'Restore your group access',
    intro: 'Enter this code in Splitr to open your group again on a new device.',
    advice:
      "Don't share this code with anyone, not even the group owner. If you didn't ask for it, ignore this email.",
  }),
  recovery_add: (account) => ({
    heading: 'Confirm your recovery email',
    intro: `${account} wants to use this address as its Splitr recovery email. Enter this code in Splitr to confirm.`,
    advice: "If you don't know this account, ignore this email and don't share the code. Nothing changes without it.",
  }),
  recovery_sign_in: (account) => ({
    heading: 'Your recovery code',
    intro: `Enter this code in Splitr to sign in to ${account} on a new device.`,
    advice: "If this wasn't you, don't share the code. It is all that's needed to sign in to that account.",
  }),
  change_recovery: (account) => ({
    heading: 'Change your recovery email?',
    intro: `Enter this code in Splitr to change or remove the recovery email of ${account}.`,
    advice: NOT_YOU_SIGNED_IN,
  }),
  delete_account: (account) => ({
    heading: 'Delete your Splitr account?',
    intro: `Enter this code in Splitr to delete ${account} for good.`,
    advice: NOT_YOU_SIGNED_IN,
  }),
  add_passkey: (account) => ({
    heading: 'Add another passkey?',
    intro: `Enter this code in Splitr to add a passkey that can sign in to ${account}.`,
    advice: NOT_YOU_SIGNED_IN,
  }),
  new_backup_codes: (account) => ({
    heading: 'Create new backup codes?',
    intro: `Enter this code in Splitr to replace the backup codes of ${account}.`,
    advice: NOT_YOU_SIGNED_IN,
  }),
};

export function renderCodeEmail(
  code: string,
  purpose: CodeEmailPurpose = 'sign_in',
  account = 'A Splitr account'
): RenderedEmail {
  if (!/^\d{6}$/.test(code)) {
    throw new Error('renderCodeEmail expects a 6-digit numeric code.');
  }
  const { heading, intro, advice } = (CODE_COPY[purpose] ?? CODE_COPY.sign_in)(account);
  const important = `Expires in ${CODE_TTL_MINUTES} minutes.`;
  return renderEmail({
    subject: `Your Splitr code: ${code}`,
    preheader: `${code} is your Splitr code. ${important}`,
    heading,
    intro,
    code,
    important,
    advice,
  });
}

/** `account` and `recovery` are the masked main and recovery address; `to` is which of them reads it. */
export type NoticeEmail = { to: 'main' | 'recovery'; account: string } & (
  | { kind: 'recovery_added'; recovery: string }
  | { kind: 'recovery_changed'; recovery: string; newRecovery: string }
  | { kind: 'recovery_removed'; recovery: string }
  | { kind: 'recovery_sign_in'; recovery: string; deviceLabel?: string; removedDevice?: string; at: Date }
  | { kind: 'security_alert'; event: SecurityAlertEvent; deviceLabel?: string; at: Date }
);

/** Typed by whoever signs in: without dots, slashes or colons a mail app cannot turn it into a link. */
const deviceName = (label: string | undefined): string =>
  String(label ?? '')
    .normalize('NFKC')
    .replace(/[^\p{L}\p{N} ()-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 40)
    .trim() || 'Unknown device';

const formatUtc = (at: Date): string =>
  `${at.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' })}, ${at.toISOString().slice(11, 16)} UTC`;

const CHECK_DEVICES =
  "If this wasn't you, open Splitr on a device you trust, go to Devices, remove the recovery email and sign out every device you don't recognise.";
const NOT_YOURS =
  "If you don't know this account, you don't need to do anything.";

const SECURITY_ALERT_COPY: Record<
  SecurityAlertEvent,
  (account: string) => Pick<EmailContent, 'subject' | 'heading' | 'intro' | 'advice'>
> = {
  passkey_sign_in: (account) => ({
    subject: 'New sign-in to your Splitr account',
    heading: 'A device signed in',
    intro: `A device signed in to ${account} with a passkey.`,
  }),
  backup_code_sign_in: (account) => ({
    subject: 'New sign-in to your Splitr account',
    heading: 'A device signed in',
    intro: `A device signed in to ${account} with one of its backup codes. That code no longer works.`,
  }),
  link_sign_in: (account) => ({
    subject: 'New sign-in to your Splitr account',
    heading: 'A device signed in',
    intro: `A device signed in to ${account} with a link or QR code made on one of its devices.`,
  }),
  email_code_sign_in: (account) => ({
    subject: 'New sign-in to your Splitr account',
    heading: 'A device signed in',
    intro: `A device signed in to ${account} with a code sent to this inbox. Your other devices are still signed in.`,
    advice: 'Then change the password of this inbox.',
  }),
  passkey_added: (account) => ({
    subject: 'A passkey was added to your Splitr account',
    heading: 'Passkey added',
    intro: `A new passkey can now sign in to ${account}.`,
  }),
  backup_codes_created: (account) => ({
    subject: 'New backup codes for your Splitr account',
    heading: 'New backup codes',
    intro: `New backup codes were created for ${account}. Older ones no longer work.`,
  }),
};

function noticeContent(n: NoticeEmail): EmailContent {
  const forMain = n.to === 'main';
  const accountRow: [string, string] = ['Account', n.account];
  switch (n.kind) {
    case 'security_alert': {
      const copy = SECURITY_ALERT_COPY[n.event](n.account);
      return {
        ...copy,
        preheader: copy.intro,
        details: [
          ['Device', deviceName(n.deviceLabel)],
          ['Time', formatUtc(n.at)],
        ],
        important:
          "If this wasn't you, open Splitr on a device you trust and go to Devices. Sign out every device and remove any passkeys you don't recognise, then create new backup codes.",
      };
    }
    case 'recovery_added':
      return forMain
        ? {
            subject: 'A recovery email was added to your Splitr account',
            preheader: `${n.recovery} can now help you sign in.`,
            heading: 'Recovery email added',
            intro: 'Your Splitr account has a recovery email. If you lose your devices, a code sent to the recovery email signs you in again, without a code from this inbox.',
            details: [['Recovery email', n.recovery]],
            important: CHECK_DEVICES,
            advice: 'Then change the password of this inbox.',
          }
        : {
            subject: 'This address is now a Splitr recovery email',
            preheader: `${n.account} added this address.`,
            heading: "You're a recovery email",
            intro: `${n.account} set this address as its Splitr recovery email. If its devices are lost, a code we send here signs in to it again.`,
            details: [accountRow],
            important:
              "If you don't know this account, someone who can read this inbox confirmed it. Change the password of this inbox.",
            advice: "Anyone who can read this inbox can sign in to that account. The account can't read your mail.",
          };
    case 'recovery_changed':
      return forMain
        ? {
            subject: 'Your Splitr recovery email was changed',
            preheader: `The new recovery email is ${n.newRecovery}.`,
            heading: 'Recovery email changed',
            intro: 'Your Splitr account has a new recovery email. The previous one can no longer be used to sign in.',
            details: [
              ['New recovery email', n.newRecovery],
              ['Previous recovery email', n.recovery],
            ],
            important: CHECK_DEVICES,
            advice: 'Then change the password of this inbox.',
          }
        : noLongerRecovery(n.account, accountRow, 'The account now uses a different address.');
    case 'recovery_removed':
      return forMain
        ? {
            subject: 'Your Splitr recovery email was removed',
            preheader: `${n.recovery} can no longer help you sign in.`,
            heading: 'Recovery email removed',
            intro: 'Your Splitr account has no recovery email now. Keep a passkey or backup codes so you can still get in if you lose your devices.',
            details: [['Removed recovery email', n.recovery]],
            important:
              "If this wasn't you, open Splitr on a device you trust, go to Devices and sign out every device you don't recognise.",
            advice: 'Then change the password of this inbox.',
          }
        : noLongerRecovery(n.account, accountRow, 'It was removed from the account.');
    case 'recovery_sign_in':
      return {
        subject: 'New sign-in with your Splitr recovery email',
        preheader: `A new device signed in to ${n.account}.`,
        heading: 'A new device signed in',
        intro: `A device signed in to ${n.account} with a code sent to the recovery email.`,
        details: [
          ['Device', deviceName(n.deviceLabel)],
          ['Time', formatUtc(n.at)],
          forMain ? ['Recovery email', n.recovery] : accountRow,
          ...(n.removedDevice
            ? [['Signed out to make room', deviceName(n.removedDevice)] as [string, string]]
            : []),
        ],
        important: forMain
          ? CHECK_DEVICES
          : "If this wasn't you, tell the owner of the account to open Splitr, go to Devices and sign out this device.",
        advice: `Then change the password of ${forMain ? 'the recovery' : 'this'} inbox. Someone else can read it.`,
      };
  }
}

const noLongerRecovery = (account: string, row: [string, string], why: string): EmailContent => ({
  subject: 'This address is no longer a Splitr recovery email',
  preheader: `${account} no longer uses this address.`,
  heading: 'No longer a recovery email',
  intro: `${account} stopped using this address as its Splitr recovery email. ${why}`,
  details: [row],
  important: `If this is your account and you didn't do this, open Splitr on a device you trust, go to Devices and sign out every device you don't recognise.`,
  advice: NOT_YOURS,
});

export const renderNoticeEmail = (notice: NoticeEmail): RenderedEmail => renderEmail(noticeContent(notice));
