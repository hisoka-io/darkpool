import { GRUMPKIN_ORDER } from "../note/grumpkin.js";
import type { FullViewingKey } from "./account.js";
import { kdf, KEY_LABELS } from "./labels.js";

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
// withdraw and join: 0), so every output of one transaction has its own index on its side.

/** A payment output's ephemeral also absorbs the payee's `V_d.x`: a rebuilt transaction that spends the same first
 *  input to another payee gets another CEK, so the payee of a failed attempt cannot open the landed payment. */
export async function paymentEphemeral(
  tx: TransactionSecrets,
  output: bigint,
  payeeViewX: bigint,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.OUT_EPH, [tx.out, output, payeeViewX]),
    "payment ephemeral",
  );
}

/** Change and every other self output: under the internal key, which only the full viewing key carries. */
export async function changeEphemeral(
  tx: TransactionSecrets,
  output: bigint,
): Promise<bigint> {
  return nonZero(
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
 * lane and reused a counter would publish one self tag (`eph_pub.x`) on two deposits and link them.
 */
export async function depositEphemeral(
  fvk: FullViewingKey,
  lane: bigint,
  counter: bigint,
): Promise<bigint> {
  return nonZero(
    await kdf(KEY_LABELS.DEPOSIT_EPH, [fvk.int, lane, counter]),
    "deposit ephemeral",
  );
}

/** On Grumpkin `eph` and `q - eph` give one CEK, and the circuits refuse two outputs of one action with one psi, so
 *  the wallet checks before it proves. */
export function assertDistinctCeks(ephemerals: readonly bigint[]): void {
  for (let i = 0; i < ephemerals.length; i++)
    for (let j = i + 1; j < ephemerals.length; j++) {
      const a = ephemerals[i];
      const b = ephemerals[j];
      if (a === b || (a + b) % GRUMPKIN_ORDER === 0n)
        throw new EphemeralError(
          `outputs ${i} and ${j} share one CEK; derive them from distinct indexes`,
        );
    }
}

/** One built payment output, as the wallet persists it before handing the transaction to anyone. */
export interface PaymentAttempt {
  readonly firstNullifier: bigint;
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

const attemptKey = (a: PaymentAttempt): string =>
  `${a.firstNullifier}:${a.output}:${a.payeeViewX}`;

/**
 * The memo words sit outside the leaf, so a retry that repeats a payment's ephemeral and leaf with another memo
 * repeats the keystream, and the two ciphertexts give away the memo difference. A retry repeats the ephemeral
 * exactly when it repeats first input, output index and payee, so the wallet rule is: a different memo means a
 * different first input. `record` refuses an attempt that breaks it.
 */
export class PaymentAttemptLog {
  readonly #memos = new Map<string, readonly [bigint, bigint]>();

  record(attempt: PaymentAttempt): void {
    const key = attemptKey(attempt);
    const earlier = this.#memos.get(key);
    if (
      earlier !== undefined &&
      (earlier[0] !== attempt.memo[0] || earlier[1] !== attempt.memo[1])
    )
      throw new MemoChangeError(attempt);
    this.#memos.set(key, [attempt.memo[0], attempt.memo[1]]);
  }
}
