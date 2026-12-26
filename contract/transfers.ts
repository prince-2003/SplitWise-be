/**
 * Who pays whom to bring everyone to zero, in the fewest payments. The server and the app must list
 * the same rows, so this is the only implementation. Paying a row in full leaves the others as they were.
 *
 * n people who can be split into k groups that each sum to zero need n - k payments, so the job is
 * finding the most such groups. That is NP-hard: exact (bitmask DP) up to EXACT_LIMIT people.
 */
export type Transfer = { from: string; to: string; paise: number };

const EXACT_LIMIT = 16;

type Open = { id: string; paise: number };

const byId = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** The first debtor and creditor (by id) who sit in one group of some shortest plan. */
function firstPair(open: Open[]): [Open, Open] | null {
  const size = 1 << open.length;
  const sum = new Float64Array(size);
  const groups = new Uint8Array(size); // most zero-sum groups that can be closed within this set
  for (let set = 1; set < size; set++) {
    const lowest = 31 - Math.clz32(set & -set);
    sum[set] = sum[set & (set - 1)] + open[lowest].paise;
    let best = 0;
    for (let rest = set; rest; rest &= rest - 1) {
      const without = groups[set ^ (rest & -rest)];
      if (without > best) best = without;
    }
    groups[set] = best + (sum[set] === 0 ? 1 : 0);
  }
  const all = size - 1;
  // One group left: every pair qualifies, so the id-order matching below gives the same rows.
  if (sum[all] === 0 && groups[all] === 1) return null;
  const usable: number[] = [];
  for (let set = 1; set < size; set++) {
    if (sum[set] === 0 && groups[all ^ set] + 1 === groups[all]) usable.push(set);
  }
  for (let d = 0; d < open.length; d++) {
    if (open[d].paise > 0) continue;
    for (let c = 0; c < open.length; c++) {
      const both = (1 << d) | (1 << c);
      if (open[c].paise > 0 && usable.some((set) => (set & both) === both)) return [open[d], open[c]];
    }
  }
  return null;
}

export function planTransfers(balances: Iterable<readonly [string, number]>): Transfer[] {
  const people: Open[] = [...balances]
    .map(([id, paise]) => ({ id, paise }))
    .filter((p) => p.paise !== 0)
    .sort((a, b) => byId(a.id, b.id));
  const plan: Transfer[] = [];
  const pay = (debtor: Open, creditor: Open) => {
    const paise = Math.min(-debtor.paise, creditor.paise);
    plan.push({ from: debtor.id, to: creditor.id, paise });
    debtor.paise += paise;
    creditor.paise -= paise;
  };

  let open = people;
  while (open.length > 1 && open.length <= EXACT_LIMIT) {
    const pair = firstPair(open);
    if (!pair) break;
    pay(...pair);
    open = open.filter((p) => p.paise !== 0);
  }

  // Match in id order: the whole answer for a single group.
  // shortcut: above EXACT_LIMIT people (or if balances do not sum to zero) this needs at most n - 1
  // payments but may not be the fewest. Use a heuristic search if big groups care.
  const debtors = open.filter((p) => p.paise < 0);
  const creditors = open.filter((p) => p.paise > 0);
  for (let d = 0, c = 0; d < debtors.length && c < creditors.length; ) {
    pay(debtors[d], creditors[c]);
    if (debtors[d].paise === 0) d++;
    if (creditors[c].paise === 0) c++;
  }

  return plan.sort((a, b) => b.paise - a.paise || byId(a.from, b.from) || byId(a.to, b.to));
}
