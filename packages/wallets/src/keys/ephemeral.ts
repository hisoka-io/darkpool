import { GRUMPKIN_ORDER } from "../note/grumpkin.js";
import type { FullViewingKey } from "./account.js";
import { kdf, KEY_LABELS, poolWord } from "./labels.js";

export class EphemeralError extends Error {
  constructor(message: string) {
    super(`ephemeral: ${message}`);
    this.name = "EphemeralError";
  }
}

function nonZero(value: bigint, role: string): bigint {
  if (value === 0n) throw new EphemeralError(`${role} derived to zero`);
  return value;
}

function nonZeroScalar(value: bigint, role: string): bigint {
  if (value % GRUMPKIN_ORDER === 0n)
    throw new EphemeralError(`${role} derived to zero modulo the group order`);
  return value;
}

/**
 * One secret per side of a transaction, keyed by its first input's nullifier, which is unique among landed
 * transactions: `tau_out = H_TX_OUT([ovk, nf_0])` for payment outputs, `tau_int = H_TX_INT([int, nf_0])` for the
 * spender's own outputs. A restored wallet recomputes both from the seed and the chain.
 */
export interface TransactionSecrets {
  readonly out: bigint;
  readonly int: bigint;
}

export async function transactionSecrets(
  fvk: FullViewingKey,
  firstNullifier: bigint,
): Promise<TransactionSecrets> {
  return {
    out: await kdf(KEY_LABELS.TX_OUT, [fvk.ovk, firstNullifier]),
    int: await kdf(KEY_LABELS.TX_INT, [fvk.int, firstNullifier]),
  };
}

// `output` is the output's position in its circuit's public statement (transfer: payment 0, change 1; split: 0 and 1;
// withdraw and join: 0; a swap side: change 0, received 1, fee 2, under the side's own nullifier), so every output of
// one transaction has its own index on its side.

/** A payment output's ephemeral also absorbs the payee's `V_d.x`: a rebuilt transaction that spends the same first
 *  input to another payee gets another CEK, so the payee of a failed attempt cannot open the landed payment. */
export async function paymentEphemeral(
  tx: TransactionSecrets,
  output: bigint,
  payeeViewX: bigint,
): Promise<bigint> {
  return nonZeroScalar(
    await kdf(KEY_LABELS.OUT_EPH, [tx.out, output, payeeViewX]),
    "payment ephemeral",
  );
}

/** Change and every other self output: under the internal key, which only the full viewing key carries. */
export async function changeEphemeral(
  tx: TransactionSecrets,
  output: bigint,
): Promise<bigint> {
  return nonZeroScalar(
    await kdf(KEY_LABELS.INT_EPH, [tx.int, output]),
    "change ephemeral",
  );
}

/** The handle blind of an account-owned self output. The owner hash hides it, so a change minted under a blind the
 *  seed cannot rebuild would be unspendable after a restore; this one comes back from the seed and the chain. */
export async function changeBlind(
  tx: TransactionSecrets,
  output: bigint,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.INT_BLIND, [tx.int, output]),
    "change blind",
  );
}

/**
 * A deposit spends nothing, so its ephemeral comes from a counter on a per-device lane: each device enrols a lane
 * once and deposits on it offline, and a restore scans lanes and counters to a gap limit. Two devices that shared a
 * lane and reused a counter would publish one self tag (`eph_pub.x`) on two deposits and link them. Lanes and
 * counters start at 0 on every pool, so the chain id and the pool are absorbed too: one lane and counter on two
 * chains, or on two pools of one chain, give unrelated ephemerals.
 */
export async function depositEphemeral(
  fvk: FullViewingKey,
  chainId: bigint,
  pool: string,
  lane: bigint,
  counter: bigint,
): Promise<bigint> {
  return nonZeroScalar(
    await kdf(KEY_LABELS.DEPOSIT_EPH, [
      fvk.int,
      chainId,
      poolWord(pool),
      lane,
      counter,
    ]),
    "deposit ephemeral",
  );
}

/**
 * The posting a spend through an adaptor names as its core `coreIndex` (its place in the completion's core list):
 * keyed by the spend's own `tau_int`, so a restore that found the spent input rebuilds the ephemeral of every core the
 * spend could have completed and opens the completed note. The posting is proved before the spend, which the wallet
 * already holds the inputs of, so the first input nullifier is known then.
 */
export async function adaptorPostingEphemeral(
  tx: TransactionSecrets,
  coreIndex: bigint,
): Promise<bigint> {
  if (coreIndex < 0n)
    throw new EphemeralError(`core index ${coreIndex} is negative`);
  return nonZeroScalar(
    await kdf(KEY_LABELS.ADAPTOR_POSTING_EPH, [tx.int, coreIndex]),
    "adaptor posting ephemeral",
  );
}

/**
 * A payee's posting for a public payer spends nothing, so, like a deposit, its ephemeral comes from a counter on a
 * lane of the device: a posting lane, with lanes, counters and a restore scan of its own, so a request never paid
 * holds back no deposit. It absorbs the chain id and the pool as a deposit's does.
 */
export async function payeePostingEphemeral(
  fvk: FullViewingKey,
  chainId: bigint,
  pool: string,
  lane: bigint,
  counter: bigint,
): Promise<bigint> {
  return nonZeroScalar(
    await kdf(KEY_LABELS.PAYEE_POSTING_EPH, [
      fvk.int,
      chainId,
      poolWord(pool),
      lane,
      counter,
    ]),
    "payee posting ephemeral",
  );
}

/** Two ephemerals equal or opposite modulo the group order give one CEK (it reads only x), and the circuits refuse
 *  two outputs of one action with one psi, so the wallet checks before it proves. */
export function assertDistinctCeks(ephemerals: readonly bigint[]): void {
  for (let i = 0; i < ephemerals.length; i++)
    for (let j = i + 1; j < ephemerals.length; j++) {
      const a = ephemerals[i];
      const b = ephemerals[j];
      if ((a - b) % GRUMPKIN_ORDER === 0n || (a + b) % GRUMPKIN_ORDER === 0n)
        throw new EphemeralError(
          `outputs ${i} and ${j} share one CEK; derive them from distinct indexes`,
        );
    }
}

/** One built payment output, as the wallet records it before the transaction leaves the wallet. */
export interface PaymentAttempt {
  readonly firstNullifier: bigint;
  /** Leaf index of the first input. */
  readonly firstInputLeaf: bigint;
  readonly output: bigint;
  readonly payeeViewX: bigint;
  readonly memo: readonly [bigint, bigint];
}

export class MemoChangeError extends Error {
  constructor(attempt: PaymentAttempt) {
    super(
      `a payment from first input 0x${attempt.firstNullifier.toString(16)} to payee 0x${attempt.payeeViewX.toString(16)} was built with another memo; a retry with a different memo must spend a different first input`,
    );
    this.name = "MemoChangeError";
  }
}

export class AttemptsLostError extends Error {
  constructor(attempt: PaymentAttempt, lostThroughLeaf: bigint) {
    super(
      `the payment attempts built before the seed-only restore are lost, and the first input (leaf ${attempt.firstInputLeaf}) existed then (restored through leaf ${lostThroughLeaf}); spend it with a split or a join first, so no retry of an earlier attempt repeats its stream`,
    );
    this.name = "AttemptsLostError";
  }
}

/**
 * Durable storage behind the memo rule, injected so the package stays free of storage dependencies (PSS or a device
 * store supplies it, so every device of the wallet sees one log). `recordOnce` stores `memo` under `key` unless a
 * memo is stored there already, and resolves to the stored memo (the new one or the earlier one) only once it is
 * durable.
 */
export interface PaymentAttemptStore {
  recordOnce(
    key: string,
    memo: readonly [bigint, bigint],
  ): Promise<readonly [bigint, bigint]>;
}

/** A reference store for tests and single-process wallets; it forgets everything on restart. */
export class InMemoryPaymentAttempts implements PaymentAttemptStore {
  readonly #memos = new Map<string, readonly [bigint, bigint]>();

  recordOnce(
    key: string,
    memo: readonly [bigint, bigint],
  ): Promise<readonly [bigint, bigint]> {
    const earlier = this.#memos.get(key);
    if (earlier !== undefined) return Promise.resolve(earlier);
    const stored: readonly [bigint, bigint] = [memo[0], memo[1]];
    this.#memos.set(key, stored);
    return Promise.resolve(stored);
  }
}

const attemptKey = (a: PaymentAttempt): string =>
  `${a.firstNullifier}:${a.output}:${a.payeeViewX}`;

/**
 * The memo words sit outside the leaf, so a retry that repeats a payment's ephemeral and leaf with another memo
 * repeats the keystream, and the two ciphertexts give away the memo difference. A retry repeats the ephemeral
 * exactly when it repeats first input, output index and payee, so the wallet rule is: a different memo means a
 * different first input. `record` refuses an attempt that breaks it, against every attempt in the store. After a
 * seed-only restore the attempts built before it are gone, so a log opened with `lostThroughLeaf` (the last leaf the
 * restore read) refuses any payment whose first input existed by then: such a note moves through a split or a join,
 * which carries no memo, before it pays anyone.
 */
export class PaymentAttemptLog {
  readonly #store: PaymentAttemptStore;
  readonly #lostThroughLeaf: bigint | null;

  constructor(
    store: PaymentAttemptStore,
    options: { readonly lostThroughLeaf?: bigint } = {},
  ) {
    this.#store = store;
    this.#lostThroughLeaf = options.lostThroughLeaf ?? null;
  }

  async record(attempt: PaymentAttempt): Promise<void> {
    if (
      this.#lostThroughLeaf !== null &&
      attempt.firstInputLeaf <= this.#lostThroughLeaf
    )
      throw new AttemptsLostError(attempt, this.#lostThroughLeaf);
    const stored = await this.#store.recordOnce(attemptKey(attempt), [
      attempt.memo[0],
      attempt.memo[1],
    ]);
    if (stored[0] !== attempt.memo[0] || stored[1] !== attempt.memo[1])
      throw new MemoChangeError(attempt);
  }
}
