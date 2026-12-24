/**
 * Where each pool statement keeps the words a caller reads back out of it. MUST match evm-contracts DarkPool.sol
 * (the layout beside each entrypoint) and CircuitIds.sol (lengths, pairing key words, the pair side); statement.ts
 * builds the same statements word by word.
 */
export interface StatementLayout {
  readonly length: number;
  /** The words the pool spends as nullifiers, in the order it spends them. */
  readonly nullifiers: readonly number[];
  /** The word a relayer fee pairs with beside the bound hash: the first input nullifier, or a deposit's leaf. */
  readonly pairingKey: number;
}

/** bound_params_hash opens every statement. */
export const BOUND_PARAMS_HASH_WORD = 0;

export const DEPOSIT_WORDS = {
  length: 12,
  nullifiers: [],
  pairingKey: 3,
  leaf: 3,
  value: 5,
  assetId: 6,
} as const satisfies StatementLayout & Record<string, unknown>;

export const WITHDRAW_WORDS = {
  length: 18,
  nullifiers: [8],
  pairingKey: 8,
  recipient: 6,
  value: 7,
  nullifier: 8,
  root: 9,
  assetId: 10,
  changeLeaf: 11,
} as const satisfies StatementLayout & Record<string, unknown>;

export const TRANSFER_WORDS = {
  length: 26,
  nullifiers: [6],
  pairingKey: 6,
} as const satisfies StatementLayout;

export const JOIN_WORDS = {
  length: 16,
  nullifiers: [6, 7],
  pairingKey: 6,
} as const satisfies StatementLayout;

export const SPLIT_WORDS = {
  length: 22,
  nullifiers: [6],
  pairingKey: 6,
} as const satisfies StatementLayout;

/** One side of a pair settlement; a fee pairs with the first side's bound hash and nullifier. */
export const SWAP_SIDE_WORDS = {
  length: 34,
  nullifiers: [6],
  pairingKey: 6,
} as const satisfies StatementLayout;
