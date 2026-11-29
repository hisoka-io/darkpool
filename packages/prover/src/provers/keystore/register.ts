import type { Point } from "@zk-kit/baby-jubjub";
import { generateProof } from "../../prover-base.js";
import { circuit } from "../../generated/keystore_register_circuit.js";
import { pointHex } from "../../marshal.js";
import type { ProofData } from "../../types.js";
import { keystorePath } from "./marshal.js";

// Any point stands in when no recovery key is set; the circuit then writes recovery_commit = 0.
const UNUSED_RECOVERY_KEY: Point<bigint> = [0n, 1n];

export interface KeystoreRegisterInputs {
  readonly slot: bigint;
  /** Siblings of `slot` in the current tree; the slot itself must be empty. */
  readonly path: readonly bigint[];
  readonly accSecret: bigint;
  readonly nkHash: bigint;
  readonly spendKey: Point<bigint>;
  readonly recoveryKey?: Point<bigint>;
}

/** Public inputs: [slot, old_root, new_root, leaf, spend_commit, recovery_commit]. */
export async function proveKeystoreRegister(
  inputs: KeystoreRegisterInputs,
): Promise<ProofData> {
  return generateProof("keystore_register", circuit, {
    slot: inputs.slot.toString(),
    path: keystorePath("keystore_register", inputs.slot, inputs.path),
    acc_secret: inputs.accSecret.toString(),
    nk_hash: inputs.nkHash.toString(),
    spend_key: pointHex(inputs.spendKey),
    has_recovery: inputs.recoveryKey !== undefined,
    recovery_key: pointHex(inputs.recoveryKey ?? UNUSED_RECOVERY_KEY),
  });
}
