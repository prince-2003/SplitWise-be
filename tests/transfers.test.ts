import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { planTransfers, Transfer } from '../contract/index';

const v = JSON.parse(readFileSync(join(__dirname, '..', 'contract', 'vectors.json'), 'utf8'));

let seed = 1;
const random = (below: number) => (seed = (seed * 48271) % 2147483647) % below;
const group = (size: number, max: number): [string, number][] => {
  const paise = Array.from({ length: size - 1 }, () => random(2 * max + 1) - max);
  paise.push(-paise.reduce((a, b) => a + b, 0));
  return paise.map((p, i) => [`p${String(i).padStart(2, '0')}`, p]);
};
const after = (balances: [string, number][], paid: Transfer[]): [string, number][] =>
  balances.map(([id, p]) => [
    id,
    p + paid.reduce((n, t) => n + (t.from === id ? t.paise : t.to === id ? -t.paise : 0), 0),
  ]);
/** Independent check: the fewest transfers is people minus the most zero-sum groups. */
const fewest = (amounts: number[]): number => {
  const open = amounts.filter(Boolean);
  const most = (rest: number[]): number => {
    if (!rest.length) return 0;
    const [first, ...others] = rest;
    let best = -Infinity;
    for (let mask = 0; mask < 1 << others.length; mask++) {
      const inside = others.filter((_, i) => mask & (1 << i));
      if (inside.reduce((a, b) => a + b, first) !== 0) continue;
      best = Math.max(best, 1 + most(others.filter((_, i) => !(mask & (1 << i)))));
    }
    return best;
  };
  return open.length - most(open);
};

test('transfer vectors (shared with the web client)', () => {
  assert.ok(v.transfers.length > 0);
  for (const c of v.transfers) {
    assert.deepEqual(
      planTransfers(Object.entries<number>(c.balances)).map((t) => [t.from, t.to, t.paise]),
      c.transfers,
      c.name
    );
  }
});

test('settles everyone with the fewest transfers', () => {
  for (let i = 0; i < 600; i++) {
    const balances = group(2 + random(7), 1 + random(20));
    const plan = planTransfers(balances);
    assert.ok(after(balances, plan).every(([, p]) => p === 0), JSON.stringify(balances));
    assert.equal(plan.length, fewest(balances.map(([, p]) => p)), JSON.stringify(balances));
  }
});

test('paying any one row leaves the other rows as they were', () => {
  for (let i = 0; i < 600; i++) {
    const balances = group(3 + random(8), 1 + random(20));
    const plan = planTransfers(balances);
    plan.forEach((row, k) => {
      assert.deepEqual(
        planTransfers(after(balances, [row])),
        plan.filter((_, j) => j !== k),
        `${JSON.stringify(balances)} paid row ${k}`
      );
    });
  }
});

test('large groups still settle fully, and stay stable while they are large', () => {
  for (let i = 0; i < 50; i++) {
    const balances = group(50, 100000);
    const plan = planTransfers(balances);
    assert.ok(after(balances, plan).every(([, p]) => p === 0));
    assert.ok(plan.length < 50);
    const next = planTransfers(after(balances, [plan[0]]));
    assert.deepEqual(next, plan.slice(1));
  }
});
