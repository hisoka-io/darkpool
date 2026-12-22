import {
  DEFAULT_PLAN_POLICY,
  type PlannableNote,
  PlanError,
  type PlanPolicy,
  planSpend,
} from "@hisoka/wallets/tx";

/** The one transaction to send now on the way to a spend of `target`. */
export type NextStep =
  /** One note covers it: spend it. */
  | { readonly do: "spend"; readonly leaf: bigint }
  /** The wallet was opened from its phrase and this note is older than that: it is re-minted before it pays anyone. */
  | {
      readonly do: "split";
      readonly why: "restored";
      readonly leaf: bigint;
      readonly first: bigint;
    }
  | {
      readonly do: "join";
      readonly why: "merging";
      readonly leaves: readonly [bigint, bigint];
    }
  /** Notes at several addresses cannot be joined: this one goes to the wallet's own address first. */
  | {
      readonly do: "move";
      readonly why: "gathering";
      readonly leaf: bigint;
      readonly value: bigint;
    };

export interface SpendIntent {
  readonly op: "WITHDRAW" | "TRANSFER";
  readonly assetId: string;
  readonly target: bigint;
  /** x of the compliance key new notes are minted under. */
  readonly currentCMintX: bigint;
  /** The planner's key of the address notes gather at, or null when the next move picks one. */
  readonly home: string | null;
  /** A note at or below this leaf has to be re-minted before a transfer spends it. */
  readonly lostThroughLeaf: bigint;
  /** Notes to take before any other that covers the target: a call spending them may still land. */
  readonly prefer?: readonly bigint[];
}

/** Joins and moves are asked for one at a time, so a plan may have any length. */
const ANY_LENGTH: PlanPolicy = {
  ...DEFAULT_PLAN_POLICY,
  maxSteps: Number.MAX_SAFE_INTEGER,
};

/**
 * What to send next so that one note covers `target`, over `planSpend`: it is asked again on the state each step
 * leaves, so a wallet that stopped halfway goes on from there. Throws `PlanError` when no step leads to the spend.
 */
export function nextStep(
  notes: readonly PlannableNote[],
  intent: SpendIntent,
): NextStep {
  const lost = (leaf: number) => BigInt(leaf) <= intent.lostThroughLeaf;
  const covers = (some: readonly PlannableNote[]): number | null => {
    const fit = some.filter(
      (n) => n.assetId === intent.assetId && n.value >= intent.target,
    );
    if (fit.length === 0 || intent.target <= 0n) return null;
    return planSpend(fit, intent).steps[0].inputs[0];
  };
  const ready =
    intent.op === "TRANSFER"
      ? notes.filter((n) => !lost(n.leafIndex))
      : [...notes];
  const preferred = new Set(intent.prefer?.map(Number));
  for (const some of [
    ready.filter((n) => preferred.has(n.leafIndex)),
    ...(intent.op === "TRANSFER" ? [ready] : []),
  ]) {
    const one = covers(some);
    if (one !== null) return { do: "spend", leaf: BigInt(one) };
  }
  try {
    const [step] = planSpend(notes, intent, ANY_LENGTH).steps;
    const leaf = BigInt(step.inputs[0]);
    if (step.op === "JOIN")
      return {
        do: "join",
        why: "merging",
        leaves: [leaf, BigInt(step.inputs[1])],
      };
    return intent.op === "TRANSFER" && lost(step.inputs[0])
      ? { do: "split", why: "restored", leaf, first: intent.target }
      : { do: "spend", leaf };
  } catch (cause) {
    if (
      !(cause instanceof PlanError) ||
      cause.reason !== "SCATTERED_ACROSS_ADDRESSES"
    )
      throw cause;
    const [away] = notes
      .filter(
        (n) =>
          n.assetId === intent.assetId &&
          n.cMintX === intent.currentCMintX &&
          n.address !== intent.home &&
          n.value > 0n,
      )
      .sort((a, b) => (a.value > b.value ? -1 : a.value < b.value ? 1 : 0));
    const leaf = BigInt(away.leafIndex);
    return lost(away.leafIndex)
      ? { do: "split", why: "restored", leaf, first: away.value }
      : { do: "move", why: "gathering", leaf, value: away.value };
  }
}
