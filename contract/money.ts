/**
 * Money rules shared by the API and the web client. Amounts travel as rupee numbers with at most
 * two decimals; all arithmetic is done in integer paise.
 */

/** Rupees -> integer paise (rounds half away from zero via Math.round; never returns -0). */
export function rupeesToPaise(rupees: number): number {
  const paise = Math.round(rupees * 100);
  return paise === 0 ? 0 : paise;
}

/** Integer paise -> rupees. Non-integers are truncated first (server behavior). */
export function paiseToRupees(paise: number): number {
  const rupees = Math.trunc(paise) / 100;
  return rupees === 0 ? 0 : rupees;
}

/**
 * THE equal-split rule: divide `totalPaise` across `count` members; every member gets the floor
 * share and the remainder paise are handed out one each to the EARLIEST members.
 */
export function splitEvenPaise(totalPaise: number, count: number): number[] {
  if (!Number.isInteger(count) || count <= 0 || !Number.isFinite(totalPaise) || totalPaise <= 0) {
    return [];
  }
  const base = Math.floor(totalPaise / count);
  let remainder = totalPaise - base * count;
  const out: number[] = [];
  for (let i = 0; i < count; i++) {
    out.push(base + (remainder > 0 ? 1 : 0));
    if (remainder > 0) remainder -= 1;
  }
  return out;
}

/** Percentages are expressed in basis points (10000 = 100.00%); same remainder rule. */
export const TOTAL_BASIS_POINTS = 10000;
export function splitEvenBasisPoints(count: number): number[] {
  return splitEvenPaise(TOTAL_BASIS_POINTS, count);
}
