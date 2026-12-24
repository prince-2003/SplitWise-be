/**
 * Renders every email Splitr sends, with fake data, into one HTML page for visual review.
 * Never sends anything.
 *
 *   npm run email:preview -- <output.html>
 */
import fs from 'fs';
import path from 'path';
import {
  escapeHtml,
  renderCodeEmail,
  renderNoticeEmail,
  type CodeEmailPurpose,
  type NoticeEmail,
  type RenderedEmail,
} from '@/utils/email/template';
import { SECURITY_ALERT_EVENTS } from '@contract/index';

const [outArg] = process.argv.slice(2);
if (!outArg) {
  process.stderr.write('Usage: npm run email:preview -- <output.html>\n');
  process.exit(1);
}

const account = 'a•••a@example.com';
const recovery = 'r•••i@example.com';
const emails: [title: string, email: RenderedEmail][] = (
  ['sign_in', 'verify_email', 'group_recovery', 'recovery_add', 'recovery_sign_in', 'change_recovery', 'delete_account', 'add_passkey', 'new_backup_codes'] as CodeEmailPurpose[]
).map((purpose) => [`Code: ${purpose}`, renderCodeEmail('123456', purpose, account)]);
for (const to of ['main', 'recovery'] as const) {
  const base = { to, account, recovery };
  const notices: NoticeEmail[] = [
    { ...base, kind: 'recovery_added' },
    { ...base, kind: 'recovery_changed', newRecovery: 'n•••w@example.com' },
    { ...base, kind: 'recovery_removed' },
    {
      ...base,
      kind: 'recovery_sign_in',
      deviceLabel: 'Chrome on Android',
      removedDevice: 'Old laptop',
      at: new Date('2026-12-23T09:30:00Z'),
    },
  ];
  for (const notice of notices) {
    emails.push([`Notice: ${notice.kind}, to the ${to} address`, renderNoticeEmail(notice)]);
  }
}

for (const event of SECURITY_ALERT_EVENTS) {
  const at = new Date('2026-12-23T09:30:00Z');
  const notice: NoticeEmail = { kind: 'security_alert', to: 'main', account, event, deviceLabel: 'Chrome on Android', at };
  emails.push([`Notice: ${event}`, renderNoticeEmail(notice)]);
}

// Browsers can't resolve cid: references, so the attached logo becomes a data: URI.
const inlined = ({ html, inlineImages }: RenderedEmail): string =>
  inlineImages.reduce(
    (out, img) => out.split(`cid:${img.cid}`).join(`data:${img.contentType};base64,${img.base64}`),
    html
  );

const page = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Splitr emails</title>
<style>
body{margin:0;padding:24px 16px;font-family:system-ui,sans-serif;background:#fff;color:#121316}
main{display:grid;gap:40px 24px;grid-template-columns:repeat(auto-fit,minmax(min(100%,400px),1fr));max-width:1400px;margin:0 auto}
section{min-width:0}h1{max-width:1400px;margin:0 auto 24px;font-size:24px}h2{font-size:16px;margin:0 0 4px}p{margin:0 0 12px;font-size:14px}
iframe{width:100%;height:680px;border:1px solid #E6E4DC;border-radius:12px;color-scheme:light}
body:has(#dark:checked) iframe{color-scheme:dark}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;padding:12px;border:1px solid #E6E4DC;border-radius:12px}
</style></head><body><h1>Splitr emails</h1><p><label><input type="checkbox" id="dark"> Show dark mode</label></p><main>
${emails
  .map(
    ([title, email]) =>
      `<section><h2>${escapeHtml(title)}</h2><p>Subject: ${escapeHtml(email.subject)}</p><iframe title="${escapeHtml(title)}" srcdoc="${escapeHtml(inlined(email))}"></iframe><details><summary>Plain text</summary><pre>${escapeHtml(email.text)}</pre></details></section>`
  )
  .join('\n')}
</main></body></html>
`;

const htmlPath = path.resolve(outArg);
fs.mkdirSync(path.dirname(htmlPath), { recursive: true });
fs.writeFileSync(htmlPath, page, 'utf8');
process.stdout.write(`Wrote ${emails.length} emails to ${htmlPath}\n`);
