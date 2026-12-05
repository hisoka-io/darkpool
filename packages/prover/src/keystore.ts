import {
  KS_DEPTH,
  assertSlot,
  assertU64,
  type KeystoreLeaf,
  type KeystoreOp,
} from "@hisoka/wallets/keystore";
import { generateProof } from "./prover-base.js";
import { circuit as registerCircuit } from "./generated/keystore_register_circuit.js";
import { circuit as rotateCircuit } from "./generated/keystore_rotate_circuit.js";
import { ProofInputError } from "./errors.js";
import type { ProofData } from "./types.js";

/** An affine Grumpkin point, as Noir's EmbeddedCurvePoint takes it. */
export interface GrumpkinPoint {
  readonly x: bigint;
  readonly y: bigint;
}

// Any point stands in when no recovery key is set; the circuit then writes recovery_commit = 0.
const UNUSED_RECOVERY_KEY: GrumpkinPoint = { x: 0n, y: 0n };

function point(p: GrumpkinPoint): { x: string; y: string } {
  return { x: p.x.toString(), y: p.y.toString() };
}

function guarded<T>(circuit: string, body: () => T): T {
  try {
    return body();
  } catch (err) {
    throw new ProofInputError(
      circuit,
      err instanceof Error ? err.message : String(err),
    );
  }
}

function keystorePath(
  circuit: string,
  slot: bigint,
  path: readonly bigint[],
): string[] {
  if (path.length !== KS_DEPTH)
    throw new ProofInputError(
      circuit,
      `path has ${path.length} siblings, want ${KS_DEPTH}`,
    );
  guarded(circuit, () => assertSlot(slot));
  return path.map((s) => s.toString());
}

function u64(circuit: string, field: string, v: bigint): string {
  guarded(circuit, () => assertU64(field, v));
  return v.toString();
}

export interface KeystoreRegisterInputs {
  readonly slot: bigint;
  /** Siblings of `slot` in the current tree; the slot itself must be empty. */
  readonly path: readonly bigint[];
  readonly accSecret: bigint;
  readonly spendKey: GrumpkinPoint;
  readonly recoveryKey?: GrumpkinPoint;
}

/** Public inputs: [slot, old_root, new_root, leaf, spend_commit, recovery_commit]. */
export async function proveKeystoreRegister(
  inputs: KeystoreRegisterInputs,
): Promise<ProofData> {
  const name = "keystore_register";
  return generateProof(name, registerCircuit, {
    slot: inputs.slot.toString(),
    path: keystorePath(name, inputs.slot, inputs.path),
    acc_secret: inputs.accSecret.toString(),
    spend_key: point(inputs.spendKey),
    has_recovery: inputs.recoveryKey !== undefined,
    recovery_key: point(inputs.recoveryKey ?? UNUSED_RECOVERY_KEY),
  });
}

export interface KeystoreRotateInputs {
  readonly chainId: bigint;
  readonly slot: bigint;
  /** Within NOW_TOLERANCE of the block that includes the proof. */
  readonly now: bigint;
  readonly op: KeystoreOp;
  readonly path: readonly bigint[];
  /** The account's current leaf, opened from its last LeafWritten event plus its account id. */
  readonly leaf: KeystoreLeaf;
  readonly signer: GrumpkinPoint;
  /** Over actionMessage(chainId, op, slot, leafHash(leaf), leafHash(nextLeaf(op, leaf, now, newCommit))). */
  readonly signature: { readonly r: GrumpkinPoint; readonly z: bigint };
  readonly newCommit: bigint;
}

/** Public inputs: [chain_id, slot, now, op, old_root, new_root, leaf, version, spend_commit, recovery_commit,
 *  pending_commit, pending_eta]. */
export async function proveKeystoreRotate(
  inputs: KeystoreRotateInputs,
): Promise<ProofData> {
  const name = "keystore_rotate";
  const l = inputs.leaf;
  return generateProof(name, rotateCircuit, {
    chain_id: inputs.chainId.toString(),
    slot: inputs.slot.toString(),
    now: u64(name, "now", inputs.now),
    op: inputs.op.toString(),
    path: keystorePath(name, inputs.slot, inputs.path),
    leaf: {
      account_id: l.accountId.toString(),
      version: l.version.toString(),
      spend_commit: l.spendCommit.toString(),
      recovery_commit: l.recoveryCommit.toString(),
      pending_commit: l.pendingCommit.toString(),
      pending_eta: u64(name, "pending_eta", l.pendingEta),
    },
    signer: point(inputs.signer),
    sig_r: point(inputs.signature.r),
    sig_z: inputs.signature.z.toString(),
    new_commit: inputs.newCommit.toString(),
  });
}
