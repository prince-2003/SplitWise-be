import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CONTRACT_HASH,
  buildCanonicalRequest,
  normalizeSignedPath,
  paiseToRupees,
  rupeesToPaise,
  splitEvenBasisPoints,
  splitEvenPaise,
} from '../contract/index';
import { computeKid } from '@/utils/crypto';

const dir = join(__dirname, '..', 'contract');
const v = JSON.parse(readFileSync(join(dir, 'vectors.json'), 'utf8'));
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

test('canonical request vectors', () => {
  for (const c of v.canonical) {
    assert.equal(sha(c.body), c.bodyHash);
    assert.equal(buildCanonicalRequest({ ...c, bodyHash: sha(c.body) }), c.canonical);
  }
});
test('kid vectors (shared with the web client: first 16 hex of sha256(`${x}:${y}`))', () => {
  assert.ok(v.kid.length > 0);
  for (const c of v.kid) assert.equal(computeKid({ x: c.x, y: c.y }), c.kid);
});
test('normalizeSignedPath vectors', () => {
  for (const c of v.normalizePath) assert.equal(normalizeSignedPath(c.input), c.output);
});
test('money vectors', () => {
  for (const c of v.rupeesToPaise) assert.equal(rupeesToPaise(c.rupees), c.paise);
  for (const c of v.paiseToRupees) assert.equal(paiseToRupees(c.paise), c.rupees);
  for (const c of v.splitEven) {
    const out = splitEvenPaise(c.total, c.count);
    assert.deepEqual(out, c.shares);
    if (out.length) assert.equal(out.reduce((a, b) => a + b, 0), c.total);
  }
  for (const c of v.splitEvenBasisPoints) assert.deepEqual(splitEvenBasisPoints(c.count), c.shares);
});
test('CONTRACT_HASH matches contract files', () => {
  const h = createHash('sha256');
  const files = readdirSync(dir)
    .filter((f) => (f.endsWith('.ts') || f === 'vectors.json') && f !== 'hash.ts')
    .sort();
  for (const f of files) h.update(`${f}\n${readFileSync(join(dir, f), 'utf8').replace(/\r\n?/g, '\n')}\n`);
  assert.equal(CONTRACT_HASH, h.digest('hex'));
});
