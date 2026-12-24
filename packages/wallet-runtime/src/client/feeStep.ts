import {
  type PlannableNote,
  PlanError,
  spendableBalance,
} from "@hisoka/wallets/tx";
import { nextStep, type NextStep, type SpendIntent } from "./nextStep.js";

/** The one transaction to send now on the way to a spend whose fee another note pays. */
export type FeeStep =
  /** `leaf` covers the amount and `fee`, another note, the fee. */
  | { readonly do: "spend"; readonly leaf: bigint; readonly fee: bigint }
  /** One note covers both: it becomes a note of the amount and one of the rest first. */
  | {
      readonly do: "split";
      readonly why: "fee";
      readonly leaf: bigint;
      readonly first: bigint;
    }
  | Exclude<NextStep, { do: "spend" }>
  /** Nothing the wallet holds leads there. */
  | {
      readonly do: "nothing";
      readonly why: "one-note" | "no-fee-note" | "too-little";
    };

export interface FeeIntent extends SpendIntent {
  readonly feeAssetId: string;
  /** The most the fee may come to: the fee note covers it. */
  readonly maxFee: bigint;
}

const without = (
  notes: readonly PlannableNote[],
  leaf: bigint,
): PlannableNote[] => notes.filter((n) => BigInt(n.leafIndex) !== leaf);

const smallestFirst = (a: PlannableNote, b: PlannableNote): number =>
  a.value === b.value ? a.leafIndex - b.leafIndex : a.value < b.value ? -1 : 1;

/** `step`, or null when the planner sees no way. */
function planned(step: () => NextStep): NextStep | null {
  try {
    return step();
  } catch (cause) {
    if (cause instanceof PlanError) return null;
    throw cause;
  }
}

/**
 * What to send next so that one note covers `target` and another one the fee, over `nextStep`: asked again on the state
 * each step leaves. The pool takes the fee from another note than the payment's. Throws `PlanError` when the wallet
 * cannot cover `target` itself.
 */
export function feeStep(
  notes: readonly PlannableNote[],
  intent: FeeIntent,
): FeeStep {
  const { target, maxFee, assetId, feeAssetId } = intent;
  const fees = notes
    .filter((n) => n.assetId === feeAssetId && n.value >= maxFee)
    .sort(smallestFirst);
  for (let left = notes; ; ) {
    const step = planned(() => nextStep(left, intent));
    if (step?.do !== "spend") break;
    const fee = fees.find((n) => BigInt(n.leafIndex) !== step.leaf);
    if (fee !== undefined)
      return { do: "spend", leaf: step.leaf, fee: BigInt(fee.leafIndex) };
    left = without(left, step.leaf);
  }
  const [both] = notes
    .filter(
      (n) =>
        assetId === feeAssetId &&
        n.assetId === assetId &&
        n.value >= target + maxFee,
    )
    .sort(smallestFirst);
  if (both !== undefined)
    return {
      do: "split",
      why: "fee",
      leaf: BigInt(both.leafIndex),
      first: target,
    };
  const payment = nextStep(notes, intent);
  if (payment.do !== "spend") return payment;
  const fee = planned(() =>
    nextStep(without(notes, payment.leaf), {
      ...intent,
      op: "WITHDRAW",
      assetId: feeAssetId,
      target: maxFee,
      prefer: [],
    }),
  );
  if (fee !== null && fee.do !== "spend") return fee;
  const { total } = spendableBalance(notes, assetId, intent.currentCMintX);
  if (assetId === feeAssetId && total < target + maxFee)
    return { do: "nothing", why: "too-little" };
  return {
    do: "nothing",
    why: notes.length === 1 ? "one-note" : "no-fee-note",
  };
}
