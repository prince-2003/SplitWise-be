/**
 * Branded one-time-code email (subject, plain text and HTML).
 *
 * The HTML is table-based with inline styles so it renders in Gmail, Outlook and Apple Mail;
 * it uses no web fonts that must load, no tracking pixels, no remote images and no links. The logo
 * travels inside the message as an inline (CID) attachment, so nothing is fetched from a remote
 * host and the message never points at the shared *.vercel.app domain, which spam filters treat as
 * suspicious. If a client still blocks it (Gmail does in Spam), the dark rounded tile remains.
 * Every interpolated value is HTML-escaped.
 */

import { SPLITR_LOGO_CID, SPLITR_LOGO_FILENAME, SPLITR_LOGO_PNG_BASE64 } from './logo';

export type CodeEmailPurpose = 'sign_in' | 'verify_email';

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
const INK = '#09090B';
const MUTED = '#52525B';
const ACCENT = '#10B981';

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

const COPY: Record<CodeEmailPurpose, { heading: string; intro: string }> = {
  sign_in: {
    heading: 'Your sign-in code',
    intro: 'Enter this code in Splitr to continue signing in.',
  },
  verify_email: {
    heading: 'Confirm your email',
    intro: 'Enter this code in Splitr to confirm this is your email address.',
  },
};

export const CODE_TTL_MINUTES = 10;

const IGNORE_LINE =
  "If you didn't request this, you can ignore this email — someone may have typed your address by mistake.";

export function renderCodeEmail(code: string, purpose: CodeEmailPurpose = 'sign_in'): RenderedEmail {
  if (!/^\d{6}$/.test(code)) {
    throw new Error('renderCodeEmail expects a 6-digit numeric code.');
  }
  const copy = COPY[purpose] ?? COPY.sign_in;
  const expiresLine = `Expires in ${CODE_TTL_MINUTES} minutes.`;
  const subject = `Your Splitr code: ${code}`;
  const preheader = `${code} is your Splitr code. ${expiresLine}`;

  const text = [
    'Splitr',
    '',
    copy.heading,
    '',
    copy.intro,
    '',
    `    ${code}`,
    '',
    expiresLine,
    '',
    IGNORE_LINE,
    '',
    '--',
    "Splitr · Please don't reply to this email.",
    '',
  ].join('\r\n');

  const e = escapeHtml;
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
    .sp-body { background-color: #09090B !important; }
    .sp-card { background-color: #18181B !important; border-color: #27272A !important; }
    .sp-ink { color: #FAFAFA !important; }
    .sp-muted { color: #A1A1AA !important; }
    .sp-code { background-color: #09090B !important; color: #FAFAFA !important; border-color: #3F3F46 !important; }
  }
</style>
</head>
<body class="sp-body" style="margin:0;padding:0;background-color:#F4F4F5;">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:#F4F4F5;opacity:0;">${e(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="sp-body" style="background-color:#F4F4F5;">
  <tr>
    <td align="center" style="padding:32px 16px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:480px;">
        <tr>
          <td style="padding:0 4px 20px 4px;">
            <table role="presentation" cellpadding="0" cellspacing="0" border="0">
              <tr>
                <td width="44" height="44" style="width:44px;height:44px;background-color:${INK};border:1px solid #3F3F46;border-radius:13px;"><img src="cid:${SPLITR_LOGO_CID}" width="44" height="44" alt="" style="display:block;width:44px;height:44px;border:0;border-radius:12px;"></td>
                <td class="sp-ink" style="vertical-align:middle;padding-left:12px;font-family:${FONT_STACK};font-size:22px;font-weight:800;letter-spacing:-0.02em;color:${INK};">Splitr</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td class="sp-card" style="background-color:#FFFFFF;border:1px solid #E4E4E7;border-radius:16px;padding:32px 28px;">
            <div style="height:4px;width:48px;background-color:${ACCENT};border-radius:2px;margin-bottom:20px;line-height:4px;font-size:4px;">&nbsp;</div>
            <h1 class="sp-ink" style="margin:0 0 8px 0;font-family:${FONT_STACK};font-size:22px;line-height:1.3;font-weight:700;color:${INK};">${e(copy.heading)}</h1>
            <p class="sp-muted" style="margin:0 0 24px 0;font-family:${FONT_STACK};font-size:15px;line-height:1.5;color:${MUTED};">${e(copy.intro)}</p>
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
              <tr>
                <td align="center" class="sp-code" style="background-color:#F4F4F5;border:1px solid #E4E4E7;border-radius:12px;padding:18px 12px;font-family:${MONO_STACK};font-size:34px;line-height:1.2;font-weight:700;letter-spacing:10px;color:${INK};">${e(code)}</td>
              </tr>
            </table>
            <p class="sp-ink" style="margin:20px 0 0 0;font-family:${FONT_STACK};font-size:14px;line-height:1.5;font-weight:600;color:${INK};">${e(expiresLine)}</p>
            <p class="sp-muted" style="margin:12px 0 0 0;font-family:${FONT_STACK};font-size:13px;line-height:1.5;color:${MUTED};">${e(IGNORE_LINE)}</p>
          </td>
        </tr>
        <tr>
          <td class="sp-muted" style="padding:20px 4px 0 4px;font-family:${FONT_STACK};font-size:12px;line-height:1.6;color:#71717A;">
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
