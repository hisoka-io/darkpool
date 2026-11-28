import {
  PlanError,
  planSpend,
  type ActionPlan,
  type PlannableNote,
  type PlanPolicy,
} from "@hisoka/wallets/tx";

/**
 * Dust-poisoning guard for automatic note selection.
 *
 * The payer of a note knows its nullifier (it chose the CEK and sees the leaf index), so spending any incoming
 * note tells its payer when, and in which transaction, the wallet acted; an exit that spends it also names the
 * exit's recipient. Planting a note just above a likely withdraw amount is enough: best-fit selection picks the
 * smallest covering note first. Two rules follow. An exit spends self notes only (deposits, change, joins), so an
 * incoming note reaches an exit only after the user re-mints it at an unrelated time. Every automatic selection
 * skips flagged notes and unreviewed notes that arrived on a public address, below the asset's floor, or in an
 * asset with no floor. An unreviewed note above the floor on an issued address stays eligible for private
 * transfers: its payer then learns when it was spent, never where the value went.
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

/** `exit`: value leaves the pool to a public recipient. `private`: a transfer that stays in the pool. */
export type SelectionPurpose = "exit" | "private";

export type QuarantineReason =
  | "FLAGGED"
  | "INCOMING_IN_EXIT"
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
    readonly code: "NEEDS_SELF_REMINT" | "NEEDS_QUARANTINED_NOTES",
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
  purpose: SelectionPurpose,
): QuarantineReason[] {
  const reasons: QuarantineReason[] = [];
  if (n.flagged) reasons.push("FLAGGED");
  if (n.provenance.kind === "self") return reasons;
  if (purpose === "exit") reasons.push("INCOMING_IN_EXIT");
  if (n.provenance.accepted) return reasons;
  if (n.provenance.address === "public") reasons.push("UNSOLICITED");
  const floor = policy.dustFloor.get(n.assetId);
  if (floor === undefined) reasons.push("NO_FLOOR_FOR_ASSET");
  else if (n.value < floor) reasons.push("BELOW_DUST_FLOOR");
  return reasons;
}

/** Splits the wallet's notes into those automatic selection for `purpose` may use and those it must not touch. */
export function screenNotes(
  notes: readonly ScreenedNote[],
  policy: DustGuardPolicy,
  purpose: SelectionPurpose,
): Screening {
  const eligible: PlannableNote[] = [];
  const quarantined: Quarantined[] = [];
  for (const n of notes) {
    const reasons = reasonsFor(n, policy, purpose);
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

function totalOf(notes: readonly PlannableNote[], assetId: string): bigint {
  return notes
    .filter((n) => n.assetId === assetId)
    .reduce((sum, n) => sum + n.value, 0n);
}

/**
 * `planSpend` over eligible notes only. A WITHDRAW is an exit. When eligible notes fall short, it refuses with
 * `NEEDS_SELF_REMINT` if re-minting the held incoming notes into self notes would cover the target, or with
 * `NEEDS_QUARANTINED_NOTES` if only a review of quarantined notes would, instead of spending them silently.
 * Otherwise the planner's own refusal passes through.
 */
export function guardedPlanSpend(
  notes: readonly ScreenedNote[],
  intent: Parameters<typeof planSpend>[1],
  guard: DustGuardPolicy,
  plan?: PlanPolicy,
): { readonly plan: ActionPlan; readonly quarantined: readonly Quarantined[] } {
  const purpose: SelectionPurpose =
    intent.op === "WITHDRAW" ? "exit" : "private";
  const screening = screenNotes(notes, guard, purpose);
  try {
    return {
      plan: planSpend(screening.eligible, intent, plan),
      quarantined: screening.quarantined,
    };
  } catch (e) {
    if (
      !(e instanceof PlanError) ||
      (e.reason !== "INSUFFICIENT_TOTAL" && e.reason !== "NO_NOTES_FOR_ASSET")
    ) {
      throw e;
    }
    const held = screening.quarantined.map((q) => q.note);
    const remintable = screening.quarantined
      .filter(
        (q) => q.reasons.length === 1 && q.reasons[0] === "INCOMING_IN_EXIT",
      )
      .map((q) => q.note);
    const eligibleTotal = totalOf(screening.eligible, intent.assetId);
    const remintTotal = totalOf(remintable, intent.assetId);
    const heldTotal = totalOf(held, intent.assetId);
    const detail = {
      assetId: intent.assetId,
      eligible: eligibleTotal.toString(),
      remintable: remintTotal.toString(),
      quarantined: heldTotal.toString(),
      target: intent.target.toString(),
    };
    if (remintTotal > 0n && eligibleTotal + remintTotal >= intent.target) {
      throw new DustGuardError(
        "NEEDS_SELF_REMINT",
        `self notes hold ${eligibleTotal} of asset ${intent.assetId}, the exit needs ${intent.target}; re-mint ${remintTotal} of incoming notes into self notes at an unrelated time first, since their payers know their nullifiers`,
        detail,
      );
    }
    if (heldTotal > 0n && eligibleTotal + heldTotal >= intent.target) {
      throw new DustGuardError(
        "NEEDS_QUARANTINED_NOTES",
        `eligible notes hold ${eligibleTotal} of asset ${intent.assetId}, the spend needs ${intent.target}; ${heldTotal} more sits in quarantined notes the user must review`,
        detail,
      );
    }
    throw e;
  }
}
