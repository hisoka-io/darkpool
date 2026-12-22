import type {
  SelfOutputWitness,
  SwapFeeWitness,
  SwapSideWitness,
  SwapSpendWitness,
} from "@hisoka/wallets/tx";

/** One party's input and its spend authority, signed over that party's side of the swap. */
export type SwapSpend = SwapSpendWitness;

/** A self output: the note, its ephemeral scalar and, for an account owner, the blind of its owner. */
export type SwapOutput = SelfOutputWitness;

/** One side's solver fee: a payment without a memo, in the asset that side gives, minted by that side's own proof. */
export type SwapFee = SwapFeeWitness;

/** One side of a swap, as the wallet's `assembleSwapSide` builds it. Both traders prove this one statement, each
 *  about their own note. */
export type SwapSideInputs = SwapSideWitness;
