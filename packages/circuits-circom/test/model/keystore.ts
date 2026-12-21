// SPDX-License-Identifier: Apache-2.0

export const TWO_64 = 1n << 64n;

/** Keystore leaf words in circuit order. */
export type KsLeaf = readonly [
  accountId: bigint,
  version: bigint,
  spendCommit: bigint,
  recoveryCommit: bigint,
  pendingCommit: bigint,
  pendingEta: bigint,
];

/** The commitment of the key that may spend at `now`; throws where the circuit has no witness. */
export function liveSpendCommit(leaf: KsLeaf, now: bigint): bigint {
  const pendingEta = leaf[5];
  if (now < 0n || now >= TWO_64)
    throw new RangeError(`now ${now} is outside [0, 2^64)`);
  if (pendingEta < 0n || pendingEta >= TWO_64)
    throw new RangeError(`pending_eta ${pendingEta} is outside [0, 2^64)`);
  return leaf[4] !== 0n && now >= pendingEta ? leaf[4] : leaf[2];
}
