import type { Point } from "@zk-kit/baby-jubjub";
import type {
  KeystoreLeaf,
  KeystoreOp,
  KeystoreSignature,
} from "@hisoka/wallets/keystore";
import { generateProof } from "../../prover-base.js";
import { circuit } from "../../generated/keystore_rotate_circuit.js";
import { pointHex } from "../../marshal.js";
import type { ProofData } from "../../types.js";
import { keystorePath, keystoreU64 } from "./marshal.js";

export interface KeystoreRotateInputs {
  readonly chainId: bigint;
  readonly slot: bigint;
  /** Within NOW_TOLERANCE of the block that includes the proof. */
  readonly now: bigint;
  readonly op: KeystoreOp;
  readonly path: readonly bigint[];
  /** The account's current leaf, opened from its last LeafWritten event plus the account statics. */
  readonly leaf: KeystoreLeaf;
  readonly signer: Point<bigint>;
  /** Over actionMessage(chainId, op, slot, leafHash(leaf), leafHash(nextLeaf(op, leaf, now, newCommit))). */
  readonly signature: KeystoreSignature;
  readonly newCommit: bigint;
}

/** Public inputs: [chain_id, slot, now, op, old_root, new_root, leaf, version, spend_commit, recovery_commit,
 *  pending_commit, pending_eta]. */
export async function proveKeystoreRotate(
  inputs: KeystoreRotateInputs,
): Promise<ProofData> {
  const name = "keystore_rotate";
  const l = inputs.leaf;
  return generateProof(name, circuit, {
    chain_id: inputs.chainId.toString(),
    slot: inputs.slot.toString(),
    now: keystoreU64(name, "now", inputs.now),
    op: inputs.op.toString(),
    path: keystorePath(name, inputs.slot, inputs.path),
    leaf: {
      account_id: l.accountId.toString(),
      nk_hash: l.nkHash.toString(),
      version: l.version.toString(),
      spend_commit: l.spendCommit.toString(),
      recovery_commit: l.recoveryCommit.toString(),
      pending_commit: l.pendingCommit.toString(),
      pending_eta: keystoreU64(name, "pending_eta", l.pendingEta),
    },
    signer: pointHex(inputs.signer),
    sig_r: pointHex(inputs.signature.r),
    sig_z: inputs.signature.z.toString(),
    new_commit: inputs.newCommit.toString(),
  });
}
