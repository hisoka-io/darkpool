/**
 * The wallet's rule for adopting a compliance-key rotation. A wallet pins the key it trusts (from a verified
 * ceremony transcript) and moves its pin only to a key that arrives with a ceremony transcript for this chain that
 * verifies and whose key is the pool's new key. Until then it keeps minting against its pinned key, which the pool
 * still accepts for the overlap window after a rotation, and tells its user when that window ends. After the window
 * (or a revocation) it can still exit: `pin-expired` carries the pool's current key for the change note of a
 * full-value exit.
 *
 * Scope of the check: a verifying transcript proves the key is the sum of the dealers' committed constant terms,
 * bound to this chain, with every dealer proving possession of its term and each member's verification key
 * recorded. It does not prove the dealers were distinct people or members of the pinned committee: one operator
 * can produce a verifying transcript alone. The pin therefore refuses a key that arrives without a DKG transcript;
 * binding a rotation to the pinned committee needs member identity keys and is outside this rule.
 */

import { pointEq, type Point } from "../tss/bjj.js";
import { CeremonyTranscript, verifyTranscript } from "./ceremony.js";

export interface PinnedComplianceKey {
  readonly version: number;
  readonly pk: Point;
}

/** What `complianceKey()` and `previousComplianceKey()` read off the pool. */
export interface PoolComplianceKeys {
  readonly current: PinnedComplianceKey;
  /** The key the pool still accepts until `expiresAt` (unix seconds); absent before the first rotation. */
  readonly previous?: PinnedComplianceKey & { readonly expiresAt: bigint };
}

export type RotationDecision =
  | { readonly status: "current"; readonly mintKey: PinnedComplianceKey }
  | {
      readonly status: "rotation-verified";
      readonly mintKey: PinnedComplianceKey;
      readonly newPin: PinnedComplianceKey;
    }
  | {
      readonly status: "rotation-unverified";
      readonly mintKey: PinnedComplianceKey;
      readonly expiresAt: bigint;
      readonly reason: string;
    }
  | {
      /**
       * The pool no longer accepts the pinned key and the new key is unproven. Mint no value against `exitKey`;
       * it is the pool's current key, offered only for the zero-value change note of a full-value exit, so the
       * wallet's funds never wait on a transcript.
       */
      readonly status: "pin-expired";
      readonly expiredAt: bigint;
      readonly exitKey: PinnedComplianceKey;
      readonly reason: string;
    };

export class RotationPinError extends Error {
  constructor(
    readonly reason: "PIN_UNKNOWN_TO_POOL" | "PIN_BEHIND_HISTORY",
    message: string,
  ) {
    super(message);
    this.name = "RotationPinError";
  }
}

function same(a: PinnedComplianceKey, b: PinnedComplianceKey): boolean {
  return a.version === b.version && pointEq(a.pk, b.pk);
}

/**
 * Decide which key the wallet mints against. `transcript`, when given, is the ceremony transcript published for
 * the pool's new key; `now` is unix seconds from a source the wallet trusts.
 */
export async function evaluateComplianceRotation(input: {
  readonly chainId: bigint;
  readonly pinned: PinnedComplianceKey;
  readonly pool: PoolComplianceKeys;
  readonly now: bigint;
  readonly transcript?: CeremonyTranscript;
}): Promise<RotationDecision> {
  const { pinned, pool } = input;
  if (same(pool.current, pinned)) return { status: "current", mintKey: pinned };
  const previous = pool.previous;
  if (pool.current.version <= pinned.version)
    throw new RotationPinError(
      "PIN_UNKNOWN_TO_POOL",
      `pinned compliance key version ${pinned.version} is not the pool's current key (version ${pool.current.version}); the pin or the pool address is wrong`,
    );
  if (previous === undefined || !same(previous, pinned))
    throw new RotationPinError(
      "PIN_BEHIND_HISTORY",
      `the pool rotated past pinned version ${pinned.version} to ${pool.current.version}; verify every intermediate key's ceremony before trusting the current one`,
    );
  let reason = "no ceremony transcript was supplied for the new key";
  if (input.transcript !== undefined) {
    try {
      const verified = await verifyTranscript(input.transcript, {
        chainId: input.chainId,
      });
      if (pointEq(verified.complianceKey, pool.current.pk))
        return {
          status: "rotation-verified",
          mintKey: pool.current,
          newPin: pool.current,
        };
      reason = "the supplied ceremony transcript is for a different key";
    } catch (e) {
      reason = `the supplied ceremony transcript does not verify: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  if (input.now < previous.expiresAt)
    return {
      status: "rotation-unverified",
      mintKey: pinned,
      expiresAt: previous.expiresAt,
      reason,
    };
  return {
    status: "pin-expired",
    expiredAt: previous.expiresAt,
    exitKey: pool.current,
    reason,
  };
}
