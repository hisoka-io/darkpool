import type { AffinePoint, Note, SchnorrSignature } from "@hisoka/wallets/note";
import type {
  PaymentOutput,
  SpendContext,
  SpendKeystore,
} from "../../notes.js";

/** One party's input and its spend authority, signed over that party's side of the swap. */
export interface SwapSpend {
  noteIn: Note;
  ak: AffinePoint;
  nk: bigint;
  /** The input owner's third word: `R_d` for a key owner, `W_d` for an account owner. */
  ownerTag: bigint;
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

/**
 * One side's solver fee: a payment the settle mints, without a memo, in the asset that side gives, to the payee its
 * signed terms name. Its value and payee enter that side's terms commitment.
 */
export type SwapFee = Omit<PaymentOutput, "memo">;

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
  takerFee: SwapFee;
  spend: SwapSpend;
  makerMinReturn: bigint;
  makerSalt: bigint;
  makerFee: SwapFee;
  received: SwapOutput;
  change: SwapOutput;
}
