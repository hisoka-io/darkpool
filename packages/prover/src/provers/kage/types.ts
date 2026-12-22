import type {
  SelfOutputWitness,
  SwapFeeWitness,
  SwapSpendWitness,
} from "@hisoka/wallets/tx";
import type { SpendContext } from "../../notes.js";

/** One party's input and its spend authority, signed over that party's side of the swap. */
export type SwapSpend = SwapSpendWitness;

/** A self output: the note, its ephemeral scalar and, for an account owner, the blind of its owner. */
export type SwapOutput = SelfOutputWitness;

/** One side's solver fee: a payment without a memo, in the asset that side gives, minted by that side's own proof. */
export type SwapFee = SwapFeeWitness;

/** One side of a swap. Both traders prove this one statement, each about their own note. */
export interface SwapSideInputs {
  readonly context: SpendContext;
  readonly spend: SwapSpend;
  /** What the other side receives; the fee and the change come on top of it out of the input note. */
  readonly giveValue: bigint;
  /** Shared by both sides of one order, fresh and non-zero per order: it hides the assets and amounts of the legs. */
  readonly salt: bigint;
  /** Zero for an open order, or the nullifier of the only side this one may settle with. */
  readonly partner: bigint;
  readonly change: SwapOutput;
  readonly received: SwapOutput;
  readonly fee: SwapFee;
}
