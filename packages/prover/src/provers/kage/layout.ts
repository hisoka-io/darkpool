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
  /** each fee note's discovery words: the payee's view key x and the wrapped CEK */
  takerFeeTag: 12,
  takerFeeCekWrap: 13,
  makerFeeTag: 14,
  makerFeeCekWrap: 15,
  takerNullifier: 16,
  makerNullifier: 17,
  root: 18,
  /** taker change, taker received, maker received, maker change, taker fee, maker fee: (leaf, eph.x, ciphertext[5]) */
  outputs: [
    output(19),
    output(26),
    output(33),
    output(40),
    output(47),
    output(54),
  ],
} as const;
