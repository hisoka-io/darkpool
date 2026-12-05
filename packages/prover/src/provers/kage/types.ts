import type { AffinePoint, Note, SchnorrSignature } from "@hisoka/wallets/note";
import type { KeystoreLeaf } from "@hisoka/wallets/keystore";

/** The keystore half of a spend witness. A key owner passes `isAccount: false` with every other word zero. */
export interface KeystoreWitness {
  isAccount: boolean;
  slot: bigint;
  accSecret: bigint;
  /** blind of the input's handle */
  blind: bigint;
  leaf: KeystoreLeaf;
  path: bigint[];
}

/** One party's input and its spend authority, signed over that party's side of the swap. */
export interface SwapSpend {
  noteIn: Note;
  ak: AffinePoint;
  nk: bigint;
  keystore: KeystoreWitness;
  cMint: AffinePoint;
  index: bigint;
  path: bigint[];
  signature: SchnorrSignature;
}

/** A self output: the note, its ephemeral scalar and, for an account owner, the blind of its owner. */
export interface SwapOutput {
  note: Note;
  eph: bigint;
  blind: bigint;
}

/** The spend statement prefix every spend carries. */
export interface SpendContext {
  boundParamsHash: bigint;
  timeWord: bigint;
  ksRoot: bigint;
  hookRoot: bigint;
  compliancePk: AffinePoint;
}

export interface SwapIntentInputs {
  context: SpendContext;
  spend: SwapSpend;
  giveValue: bigint;
  change: SwapOutput;
  received: SwapOutput;
}

export interface SwapIntentProof {
  proof: Uint8Array;
  proofAsFields: string[];
  publicInputs: string[];
  vkAsFields: string[];
  vkHash: string;
  /** Always true: an intent proof that fails local verification is never returned (`UnverifiedIntentProofError`). */
  verified: true;
}

export interface SwapSettleInputs {
  context: SpendContext;
  intent: SwapIntentProof;
  takerMinReturn: bigint;
  takerSalt: bigint;
  spend: SwapSpend;
  makerMinReturn: bigint;
  makerSalt: bigint;
  received: SwapOutput;
  change: SwapOutput;
}
