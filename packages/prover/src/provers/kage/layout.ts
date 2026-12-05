/** The settle statement's id in both parties' bound hashes (CircuitIds.sol CIRCUIT_SWAP_SETTLE). */
export const SWAP_SETTLE_CIRCUIT_ID = 32n;

/** Where the settlement module reads each word of a swap_settle public-input vector (kage_lib settle). */
const output = (at: number) => ({ leaf: at, ephX: at + 1, ciphertext: at + 2 });

export const SETTLE_LAYOUT = {
  makerBound: 0,
  makerTimeWord: 1,
  makerKsRoot: 2,
  makerHookRoot: 3,
  complianceX: 4,
  complianceY: 5,
  takerBound: 6,
  takerTimeWord: 7,
  takerKsRoot: 8,
  takerHookRoot: 9,
  takerTerms: 10,
  makerTerms: 11,
  takerNullifier: 12,
  makerNullifier: 13,
  root: 14,
  /** taker change, taker received, maker received, maker change: (leaf, eph.x, ciphertext[5]) each */
  outputs: [output(15), output(22), output(29), output(36)],
} as const;
