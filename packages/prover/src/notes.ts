import { KEY_OWNER_KEYSTORE } from "@hisoka/wallets/tx";
import { generateProof } from "./prover-base.js";
import { circuit as depositCircuit } from "./generated/deposit_circuit.js";
import { circuit as withdrawCircuit } from "./generated/withdraw_circuit.js";
import { circuit as transferCircuit } from "./generated/transfer_circuit.js";
import { circuit as splitCircuit } from "./generated/split_circuit.js";
import { circuit as joinCircuit } from "./generated/join_circuit.js";
import { circuit as postingCircuit } from "./generated/posting_circuit.js";
import {
  type DepositInputs,
  depositInputs,
  type JoinInputs,
  joinInputs,
  type PostingInputs,
  type SplitInputs,
  splitInputs,
  type TransferInputs,
  transferInputs,
  type WithdrawInputs,
  withdrawInputs,
} from "./inputs.js";
import type { ProofData } from "./types.js";

export * from "./inputs.js";
export { KEY_OWNER_KEYSTORE };

/** Public inputs: [bound, C.x, C.y, leaf, eph_x, value, asset_id, ciphertext x5]. */
export async function proveDeposit(i: DepositInputs): Promise<ProofData> {
  return generateProof("deposit", depositCircuit, depositInputs(i));
}

/** Public inputs: [bound, C.x, C.y, core, eph_x, ciphertext x5]. The posting circuit takes a deposit's witness
 *  words over a partial note (asset and value zero). */
export async function provePosting(i: PostingInputs): Promise<ProofData> {
  return generateProof("posting", postingCircuit, depositInputs(i, "posting"));
}

/** Public inputs: spend prefix [0..5], recipient, value, nullifier, root, asset_id, change leaf, eph_x, ciphertext x5. */
export async function proveWithdraw(i: WithdrawInputs): Promise<ProofData> {
  return generateProof("withdraw", withdrawCircuit, withdrawInputs(i));
}

/** Public inputs: spend prefix [0..5], nullifier, root, payment leaf, eph_x, tag, cek_wrap, ciphertext x7, change
 *  leaf, eph_x, ciphertext x5. */
export async function proveTransfer(i: TransferInputs): Promise<ProofData> {
  return generateProof("transfer", transferCircuit, transferInputs(i));
}

/** Public inputs: spend prefix [0..5], nullifier, root, out1 leaf, eph_x, ciphertext x5, out2 leaf, eph_x,
 *  ciphertext x5. */
export async function proveSplit(i: SplitInputs): Promise<ProofData> {
  return generateProof("split", splitCircuit, splitInputs(i));
}

/** Public inputs: spend prefix [0..5], nullifier a, nullifier b, root, out leaf, eph_x, ciphertext x5. */
export async function proveJoin(i: JoinInputs): Promise<ProofData> {
  return generateProof("join", joinCircuit, joinInputs(i));
}
