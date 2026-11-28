import {
  PlanError,
  planSpend,
  type ActionPlan,
  type PlannableNote,
  type PlanPolicy,
} from "@hisoka/wallets/tx";

/**
 * Dust-poisoning guard: a note the wallet did not ask for never enters automatic selection.
 *
 * The payer of a note knows its nullifier (it chose the CEK and sees the leaf index), so spending an unsolicited
 * note tells its sender exactly when, and in which transaction, the wallet acted. A merge carries that link into
 * the merged note's transaction; an exit that spends it names the exit's recipient. Planting a note just above a
 * likely withdraw amount is enough: best-fit selection picks the smallest covering note first.
 */

export type NoteProvenance =
  | { readonly kind: "self" }
  | {
      readonly kind: "incoming";
      /** `issued`: an address handed to one counterparty. `public`: an address posted for anyone. */
      readonly address: "issued" | "public";
      /** The user reviewed this note and chose to treat it as their own. */
      readonly accepted: boolean;
    };

export interface ScreenedNote extends PlannableNote {
  readonly provenance: NoteProvenance;
  /** A local screening hint marks the note's sender or value as flagged. */
  readonly flagged: boolean;
}

export interface DustGuardPolicy {
  /** Per asset: an incoming note below this value is dust. An asset with no entry quarantines every incoming note. */
  readonly dustFloor: ReadonlyMap<string, bigint>;
}

export type QuarantineReason =
  | "FLAGGED"
  | "UNSOLICITED"
  | "BELOW_DUST_FLOOR"
  | "NO_FLOOR_FOR_ASSET";

export interface Quarantined {
  readonly note: ScreenedNote;
  readonly reasons: readonly QuarantineReason[];
}

export interface Screening {
  readonly eligible: readonly PlannableNote[];
  readonly quarantined: readonly Quarantined[];
}

export class DustGuardError extends Error {
  constructor(
    readonly code: "NEEDS_QUARANTINED_NOTES",
    message: string,
    readonly detail: Readonly<Record<string, string>>,
  ) {
    super(`${code}: ${message}`);
    this.name = "DustGuardError";
  }
}

function reasonsFor(
  n: ScreenedNote,
  policy: DustGuardPolicy,
): QuarantineReason[] {
  const reasons: QuarantineReason[] = [];
  if (n.flagged) reasons.push("FLAGGED");
  if (n.provenance.kind === "self" || n.provenance.accepted) return reasons;
  if (n.provenance.address === "public") reasons.push("UNSOLICITED");
  const floor = policy.dustFloor.get(n.assetId);
  if (floor === undefined) reasons.push("NO_FLOOR_FOR_ASSET");
  else if (n.value < floor) reasons.push("BELOW_DUST_FLOOR");
  return reasons;
}

/** Splits the wallet's notes into those automatic selection may use and those it must never touch. */
export function screenNotes(
  notes: readonly ScreenedNote[],
  policy: DustGuardPolicy,
): Screening {
  const eligible: PlannableNote[] = [];
  const quarantined: Quarantined[] = [];
  for (const n of notes) {
    const reasons = reasonsFor(n, policy);
    if (reasons.length === 0) {
      eligible.push({
        leafIndex: n.leafIndex,
        assetId: n.assetId,
        value: n.value,
      });
    } else {
      quarantined.push({ note: n, reasons });
    }
  }
  return { eligible, quarantined };
}

/**
 * `planSpend` over eligible notes only. When eligible notes cannot cover the target but quarantined ones of the
 * asset would, it refuses with `NEEDS_QUARANTINED_NOTES` so the user decides, instead of merging them silently.
 */
export function guardedPlanSpend(
  notes: readonly ScreenedNote[],
  intent: Parameters<typeof planSpend>[1],
  guard: DustGuardPolicy,
  plan?: PlanPolicy,
): { readonly plan: ActionPlan; readonly quarantined: readonly Quarantined[] } {
  const screening = screenNotes(notes, guard);
  try {
    return {
      plan: planSpend(screening.eligible, intent, plan),
      quarantined: screening.quarantined,
    };
  } catch (e) {
    const held = screening.quarantined
      .filter((q) => q.note.assetId === intent.assetId)
      .reduce((sum, q) => sum + q.note.value, 0n);
    if (
      e instanceof PlanError &&
      (e.reason === "INSUFFICIENT_TOTAL" ||
        e.reason === "NO_NOTES_FOR_ASSET") &&
      held > 0n
    ) {
      const eligibleTotal = screening.eligible
        .filter((n) => n.assetId === intent.assetId)
        .reduce((sum, n) => sum + n.value, 0n);
      throw new DustGuardError(
        "NEEDS_QUARANTINED_NOTES",
        `eligible notes hold ${eligibleTotal} of asset ${intent.assetId}, the spend needs ${intent.target}; ${held} more sits in quarantined notes the user must review`,
        {
          assetId: intent.assetId,
          eligible: eligibleTotal.toString(),
          quarantined: held.toString(),
          target: intent.target.toString(),
        },
      );
    }
    throw e;
  }
}
