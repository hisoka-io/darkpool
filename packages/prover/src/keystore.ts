import type { AffinePoint } from "@hisoka/wallets/note";
import {
  type KeystoreRegisterInputs,
  type KeystoreRotateInputs,
  keystoreRegisterInputs,
  keystoreRotateInputs,
} from "./circom/inputs.js";
import { generateProof } from "./prover-base.js";
import type { ProofData } from "./types.js";

/** An affine key-curve point in the wallet's coordinates. */
export type GrumpkinPoint = AffinePoint;
export type { KeystoreRegisterInputs, KeystoreRotateInputs };

/** Public inputs: [slot, old_root, new_root, leaf, spend_commit, recovery_commit]. */
export async function proveKeystoreRegister(
  inputs: KeystoreRegisterInputs,
): Promise<ProofData> {
  return generateProof("keystore_register", keystoreRegisterInputs(inputs));
}

/** Public inputs: [chain_id, slot, now, op, old_root, new_root, leaf, version, spend_commit, recovery_commit,
 *  pending_commit, pending_eta]. */
export async function proveKeystoreRotate(
  inputs: KeystoreRotateInputs,
): Promise<ProofData> {
  return generateProof("keystore_rotate", keystoreRotateInputs(inputs));
}
