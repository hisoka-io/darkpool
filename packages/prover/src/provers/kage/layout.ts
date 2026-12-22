/** The settle statement's id in both parties' bound hashes (CircuitIds.sol CIRCUIT_SWAP_SETTLE). */
export const SWAP_SETTLE_CIRCUIT_ID = 32n;

/** The public words of one swap side. */
export const SWAP_SIDE_WORDS = 34;

const output = (at: number) => ({ leaf: at, ephX: at + 1, ciphertext: at + 2 });

/** Where each word of one swap side sits; the pool compares the two sides' legs, nullifiers, partners and keys. */
export const SWAP_SIDE_LAYOUT = {
  bound: 0,
  timeWord: 1,
  ksRoot: 2,
  hookRoot: 3,
  complianceX: 4,
  complianceY: 5,
  nullifier: 6,
  root: 7,
  giveLeg: 8,
  wantLeg: 9,
  partner: 10,
  /** the fee note's discovery words: the payee's view key x and the wrapped CEK */
  feeTag: 11,
  feeCekWrap: 12,
  /** each output is (leaf, eph.x, ciphertext[5]) */
  change: output(13),
  received: output(20),
  fee: output(27),
} as const;
