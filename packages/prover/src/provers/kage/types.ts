import type { AffinePoint, Note, SchnorrSignature } from "@hisoka/wallets/note";
import type { SpendContext, SpendKeystore } from "../../notes.js";

/** One party's input and its spend authority, signed over that party's side of the swap. */
export interface SwapSpend {
  noteIn: Note;
  ak: AffinePoint;
  nk: bigint;
  keystore: SpendKeystore;
  cMint: AffinePoint;
  index: bigint;
  path: readonly bigint[];
  signature: SchnorrSignature;
}

/** A self output: the note, its ephemeral scalar and, for an account owner, the blind of its owner. */
export interface SwapOutput {
  note: Note;
  eph: bigint;
  blind: bigint;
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
