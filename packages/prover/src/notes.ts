import {
  type DepositWitness,
  type InputWitness,
  type JoinWitness,
  KEY_OWNER_KEYSTORE,
  type PaymentOutputWitness,
  type PostingWitness,
  type SelfOutputWitness,
  type SpendContextWitness,
  type SpenderWitness,
  type SpendKeystoreWitness,
  type SplitWitness,
  type TransferWitness,
  type WithdrawWitness,
} from "@hisoka/wallets/tx";
import {
  depositInputs,
  joinInputs,
  postingInputs,
  splitInputs,
  transferInputs,
  withdrawInputs,
} from "./circom/inputs.js";
import { generateProof, type ResidentTransferSession } from "./prover-base.js";
import type { ProofData } from "./types.js";

/** The witness shapes are declared once, by the wallet's spend assembly that builds them (`@hisoka/wallets/tx`). */
export type SpendKeystore = SpendKeystoreWitness;
export type SpendContext = SpendContextWitness;
export type Spender = SpenderWitness;
export type SpendInput = InputWitness;
export type SelfOutput = SelfOutputWitness;
export type PaymentOutput = PaymentOutputWitness;
export type DepositInputs = DepositWitness;
export type PostingInputs = PostingWitness;
export type WithdrawInputs = WithdrawWitness;
export type TransferInputs = TransferWitness;
export type SplitInputs = SplitWitness;
export type JoinInputs = JoinWitness;
export { KEY_OWNER_KEYSTORE };

/** Public inputs: [bound, C.x, C.y, leaf, eph_x, value, asset_id, ciphertext x5]. */
export async function proveDeposit(i: DepositInputs): Promise<ProofData> {
  return generateProof("deposit", depositInputs(i));
}

/** Public inputs: [bound, C.x, C.y, core, eph_x, ciphertext x5]. The posting circuit takes a deposit's witness
 *  words over a partial note (asset and value zero). */
export async function provePosting(i: PostingInputs): Promise<ProofData> {
  return generateProof("posting", postingInputs(i));
}

/** Public inputs: spend prefix [0..5], recipient, value, nullifier, root, asset_id, change leaf, eph_x, ciphertext x5. */
export async function proveWithdraw(i: WithdrawInputs): Promise<ProofData> {
  return generateProof("withdraw", withdrawInputs(i));
}

/** Public inputs: spend prefix [0..5], nullifier, root, payment leaf, eph_x, tag, cek_wrap, ciphertext x7, change
 *  leaf, eph_x, ciphertext x5. */
export async function proveTransfer(
  i: TransferInputs,
  session?: ResidentTransferSession,
): Promise<ProofData> {
  const input = transferInputs(i);
  return session ? session.prove(input) : generateProof("transfer", input);
}

/** Public inputs: spend prefix [0..5], nullifier, root, out1 leaf, eph_x, ciphertext x5, out2 leaf, eph_x,
 *  ciphertext x5. */
export async function proveSplit(i: SplitInputs): Promise<ProofData> {
  return generateProof("split", splitInputs(i));
}

/** Public inputs: spend prefix [0..5], nullifier a, nullifier b, root, out leaf, eph_x, ciphertext x5. */
export async function proveJoin(i: JoinInputs): Promise<ProofData> {
  return generateProof("join", joinInputs(i));
}
