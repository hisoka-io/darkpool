// TS twin of packages/circuits-experimental/htlc_spend/src/rule.nr. Not exported from any barrel.

import { poseidon2 } from "../tss/hashToScalar.js";

const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const TWO_POW_64 = 1n << 64n;
const FIELD_BITS_MASK = (1n << 254n) - 1n;

/** keccak256("hisoka.cond.v1") % BN254_Fr. Must match Noir `COND_DOMAIN`. */
export const COND_DOMAIN =
  0x1a594d5d1c613d7dcbd598e964f3d05542da94c5dd7c504b846672f4951f067fn;
/** keccak256("hisoka.htlc.lock.v1") % BN254_Fr. Must match Noir `HTLC_LOCK_DOMAIN`. */
export const HTLC_LOCK_DOMAIN =
  0x15b65ad823cad0064186de94134a7ac41e31b932e30a9c84dae038650ea7fa6an;
/** keccak256("hisoka.htlc.reveal.v1") % BN254_Fr. Must match Noir `HTLC_REVEAL_DOMAIN`. */
export const HTLC_REVEAL_DOMAIN =
  0x2c39a6f97839f80d3321a73b868f1c6945c574702c7038ae08d6334b41de61c2n;

export const RULE_WORDS = 6;
export const KIND_HTLC = 2n;
export const NOTE_TYPE_CONDITIONAL = 2n;

export interface Rule {
  kind: bigint;
  words: readonly bigint[];
}

export interface HtlcTerms {
  hashlock: bigint;
  refundOwner: bigint;
  timeout: bigint;
}

export class ConditionsError extends Error {
  constructor(
    readonly reason:
      | "RULE_SHAPE"
      | "FIELD_RANGE"
      | "KIND_MISMATCH"
      | "TIMEOUT_RANGE"
      | "ZERO_REFUND_OWNER"
      | "REVEAL_MISMATCH",
    message: string,
  ) {
    super(message);
    this.name = "ConditionsError";
  }
}

function assertField(name: string, value: bigint): void {
  if (value < 0n || value >= BN254_FR) {
    throw new ConditionsError(
      "FIELD_RANGE",
      `${name} is not a BN254 field element (0 <= x < r): ${value}`,
    );
  }
}

function assertRuleShape(rule: Rule): void {
  if (rule.words.length !== RULE_WORDS) {
    throw new ConditionsError(
      "RULE_SHAPE",
      `rule must carry exactly ${RULE_WORDS} words, got ${rule.words.length}`,
    );
  }
  assertField("rule kind", rule.kind);
  rule.words.forEach((w, i) => assertField(`rule word ${i}`, w));
}

/** Poseidon2([COND_DOMAIN, kind, w0..w5]): the value a CONDITIONAL note commits as `conditions_hash`. */
export async function conditionsHash(rule: Rule): Promise<bigint> {
  assertRuleShape(rule);
  return poseidon2([COND_DOMAIN, rule.kind, ...rule.words]);
}

/** Word layout [hashlock, refund_owner, timeout, 0, 0, 0]; the claim branch is the note's own `owner`. */
export function htlcRule(terms: HtlcTerms): Rule {
  assertField("hashlock", terms.hashlock);
  assertField("refund owner", terms.refundOwner);
  if (terms.refundOwner === 0n) {
    throw new ConditionsError(
      "ZERO_REFUND_OWNER",
      "HTLC refund owner is zero: no key opens it, so the refund branch would be dead",
    );
  }
  if (terms.timeout < 0n || terms.timeout >= TWO_POW_64) {
    throw new ConditionsError(
      "TIMEOUT_RANGE",
      `HTLC timeout must be a u64 unix time, got ${terms.timeout}`,
    );
  }
  return {
    kind: KIND_HTLC,
    words: [terms.hashlock, terms.refundOwner, terms.timeout, 0n, 0n, 0n],
  };
}

/** Inverse of `htlcRule`, with the circuit's checks (kind, zero-padded words, u64 timeout). */
export function openHtlc(rule: Rule): HtlcTerms {
  assertRuleShape(rule);
  if (rule.kind !== KIND_HTLC) {
    throw new ConditionsError(
      "KIND_MISMATCH",
      `rule kind ${rule.kind} is not HTLC (${KIND_HTLC})`,
    );
  }
  for (let i = 3; i < RULE_WORDS; i++) {
    if (rule.words[i] !== 0n) {
      throw new ConditionsError(
        "RULE_SHAPE",
        `HTLC rule word ${i} must be zero, got ${rule.words[i]}`,
      );
    }
  }
  const terms: HtlcTerms = {
    hashlock: rule.words[0],
    refundOwner: rule.words[1],
    timeout: rule.words[2],
  };
  htlcRule(terms);
  return terms;
}

export async function htlcLockHash(preimage: bigint): Promise<bigint> {
  assertField("preimage", preimage);
  return poseidon2([HTLC_LOCK_DOMAIN, preimage]);
}

async function revealMask(psi: bigint): Promise<bigint> {
  assertField("psi", psi);
  return poseidon2([HTLC_REVEAL_DOMAIN, psi]);
}

/** The public word a claim posts: preimage + Poseidon2(HTLC_REVEAL_DOMAIN, psi) mod r. */
export async function htlcReveal(
  preimage: bigint,
  psi: bigint,
): Promise<bigint> {
  assertField("preimage", preimage);
  return (preimage + (await revealMask(psi))) % BN254_FR;
}

/**
 * The `reveal` a refund posts. It must be a fresh uniform field element: a constant or a biased filler marks the
 * spend as a refund on chain and fingerprints the wallet. Rejection sampling over 254 CSPRNG bits.
 */
export function htlcRefundFiller(): bigint {
  const bytes = new Uint8Array(32);
  for (;;) {
    globalThis.crypto.getRandomValues(bytes);
    let v = 0n;
    for (const b of bytes) v = (v << 8n) | BigInt(b);
    v &= FIELD_BITS_MASK;
    if (v < BN254_FR) return v;
  }
}

/** Counterparty side: unmask a claim's reveal with the note's psi and check it opens the agreed hashlock. */
export async function recoverHtlcPreimage(
  reveal: bigint,
  psi: bigint,
  hashlock: bigint,
): Promise<bigint> {
  assertField("reveal", reveal);
  const preimage = (reveal - (await revealMask(psi)) + BN254_FR) % BN254_FR;
  if ((await htlcLockHash(preimage)) !== hashlock) {
    throw new ConditionsError(
      "REVEAL_MISMATCH",
      "reveal does not unmask to a preimage of this hashlock: wrong note psi, or the reveal is a refund's filler",
    );
  }
  return preimage;
}
