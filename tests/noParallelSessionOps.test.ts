import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';

// Atlas rejects concurrent operations on one transaction session ("Only servers in a sharded
// cluster can start a new transaction..."). The in-memory test DB can't reproduce it, so guard
// the source: no Promise.all whose arguments mention a session.
const walk = (dir: string): string[] =>
  fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(path.join(dir, e.name)) : e.name.endsWith('.ts') ? [path.join(dir, e.name)] : []
  );

describe('transaction sessions', () => {
  it('are never used inside Promise.all', () => {
    const offenders: string[] = [];
    for (const file of walk(path.join(__dirname, '..', 'src'))) {
      const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
      lines.forEach((line, i) => {
        if (!/Promise\.all\(/.test(line) || /^\s*\/\//.test(line)) return;
        if (/session/i.test(lines.slice(i, i + 6).join('\n'))) offenders.push(`${file}:${i + 1}`);
      });
    }
    assert.deepEqual(offenders, []);
  });
});
