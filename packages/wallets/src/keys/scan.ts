/**
 * Scan-ahead limits for every index family a seed derives keys from. A seed-only restore cannot know which indexes
 * a wallet used, so it scans each family from 0 and stops after `gap` unused indexes in a row. The issuing side refuses
 * any index the scan could not reach: both read `restoreWindowEnd`, so every index a wallet ever uses is one a restore
 * finds.
 *
 * - `address`: issued address index `d` (BIP 44's gap of 20).
 * - `depositLane`: a device's deposit lane; a lane counts as used once any deposit on it lands.
 * - `depositCounter`: a deposit's counter within its lane; a counter reserved for a deposit that never lands is
 *   skipped for good, so the gap also bounds how many failed deposits may sit between two landed ones.
 * - `postingLane`, `postingCounter`: the same for a payee's postings for public payers, on lanes and counters of their
 *   own. A posting lands only when a payer pays it, so the counter gap bounds how many unpaid requests in a row a lane
 *   takes; they never hold back a deposit.
 * - `keystoreRegistration`: the registration number `n` of a keystore account; a registration that loses its slot to
 *   another registrant is answered by `n + 1`.
 * - `account`: account `k` of the seed; account `k + 1` is opened only once account `k` has activity (BIP 44).
 * - `groupCopy`: group copy key `i`; a key counts as used once a posted group copy opens under it, so the gap also
 *   bounds how many group creations a member may join that never post.
 */
export const SCAN_GAP = {
  address: 20n,
  depositLane: 4n,
  depositCounter: 20n,
  postingLane: 4n,
  postingCounter: 20n,
  keystoreRegistration: 4n,
  account: 1n,
  groupCopy: 4n,
} as const;

export type IndexFamily = keyof typeof SCAN_GAP;

export class ScanGapError extends Error {
  constructor(
    readonly family: IndexFamily,
    readonly index: bigint,
    readonly windowEnd: bigint,
  ) {
    super(
      `${family} index ${index} is past what a seed-only restore scans (indexes below ${windowEnd} until one more is used); use a lower index or wait until an earlier one is used on chain`,
    );
    this.name = "ScanGapError";
  }
}

/** The first index a restore does not reach, given the highest index the chain shows used (null: none used). */
export function restoreWindowEnd(
  family: IndexFamily,
  highestUsed: bigint | null,
): bigint {
  if (highestUsed !== null && highestUsed < 0n)
    throw new ScanGapError(family, highestUsed, 0n);
  return (highestUsed ?? -1n) + 1n + SCAN_GAP[family];
}

/** Refuses an index a seed-only restore would never find. */
export function assertRestorable(
  family: IndexFamily,
  index: bigint,
  highestUsed: bigint | null,
): void {
  const end = restoreWindowEnd(family, highestUsed);
  if (index < 0n || index >= end) throw new ScanGapError(family, index, end);
}

export interface GapScan {
  readonly used: readonly bigint[];
  readonly highest: bigint | null;
  /** The first index the scan did not test. */
  readonly end: bigint;
}

/** Tests indexes 0, 1, ... until `SCAN_GAP[family]` in a row are unused. */
export async function scanToGap(
  family: IndexFamily,
  isUsed: (index: bigint) => Promise<boolean>,
): Promise<GapScan> {
  const used: bigint[] = [];
  let highest: bigint | null = null;
  let index = 0n;
  while (index < restoreWindowEnd(family, highest)) {
    if (await isUsed(index)) {
      used.push(index);
      highest = index;
    }
    index++;
  }
  return { used, highest, end: index };
}
