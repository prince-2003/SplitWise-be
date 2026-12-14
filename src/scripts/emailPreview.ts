/**
 * Renders the one-time-code email with a fake code for visual review. Never sends anything.
 *
 *   npm run email:preview -- <output.html> [sign_in|verify_email]
 *
 * Writes the HTML to <output.html> and the plain-text alternative next to it (<output>.txt).
 */
import fs from 'fs';
import path from 'path';
import { renderCodeEmail } from '@/utils/email/template';

const [outArg, purposeArg] = process.argv.slice(2);
if (!outArg) {
  process.stderr.write('Usage: npm run email:preview -- <output.html> [sign_in|verify_email]\n');
  process.exit(1);
}
const purpose = purposeArg === 'verify_email' ? 'verify_email' : 'sign_in';
const rendered = renderCodeEmail('123456', purpose);

const htmlPath = path.resolve(outArg);
const textPath = htmlPath.replace(/\.html?$/i, '') + '.txt';
fs.mkdirSync(path.dirname(htmlPath), { recursive: true });
fs.writeFileSync(htmlPath, rendered.html, 'utf8');
fs.writeFileSync(textPath, rendered.text, 'utf8');
process.stdout.write(`Subject: ${rendered.subject}\nWrote ${htmlPath}\nWrote ${textPath}\n`);
