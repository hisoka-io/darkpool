import { describe, expect, it } from "vitest";
import { PlanError, planSpend } from "@hisoka/wallets/tx";
import {
  DustGuardError,
  guardedPlanSpend,
  screenNotes,
  type DustGuardPolicy,
  type NoteProvenance,
  type ScreenedNote,
} from "../../experimental/dustGuard.js";

const USDC = "0x00000000000000000000000000000000000000a1";
const WETH = "0x00000000000000000000000000000000000000b2";
const GUARD: DustGuardPolicy = { dustFloor: new Map([[USDC, 50n]]) };

const SELF: NoteProvenance = { kind: "self" };
const PUBLIC_UNREVIEWED: NoteProvenance = {
  kind: "incoming",
  address: "public",
  accepted: false,
};
const ISSUED_UNREVIEWED: NoteProvenance = {
  kind: "incoming",
  address: "issued",
  accepted: false,
};
const ACCEPTED: NoteProvenance = {
  kind: "incoming",
  address: "public",
  accepted: true,
};

function n(
  leafIndex: number,
  value: bigint,
  provenance: NoteProvenance,
  flagged = false,
  assetId = USDC,
): ScreenedNote {
  return { leafIndex, assetId, value, provenance, flagged };
}

describe("dust guard", () => {
  it("stops a planted note just above the withdraw amount from being picked", () => {
    const notes = [n(10, 500n, SELF), n(11, 101n, PUBLIC_UNREVIEWED)];
    const intent = { op: "WITHDRAW", assetId: USDC, target: 100n } as const;
    expect(planSpend(notes, intent).steps[0]?.inputs).toEqual([11]);
    const guarded = guardedPlanSpend(notes, intent, GUARD);
    expect(guarded.plan.steps[0]?.inputs).toEqual([10]);
    expect(guarded.quarantined.map((q) => q.note.leafIndex)).toEqual([11]);
  });

  it("stops tiny notes from being merged into a spend that needs every note", () => {
    const notes = [
      n(3, 1n, ISSUED_UNREVIEWED),
      n(4, 600n, SELF),
      n(5, 600n, SELF),
    ];
    const intent = { op: "WITHDRAW", assetId: USDC, target: 1_201n } as const;
    expect(planSpend(notes, intent).steps[0]?.inputs).toEqual([3, 4]);
    expect(() => guardedPlanSpend(notes, intent, GUARD)).toThrow(
      DustGuardError,
    );
    try {
      guardedPlanSpend(notes, intent, GUARD);
    } catch (e) {
      expect(e instanceof DustGuardError && e.detail).toEqual({
        assetId: USDC,
        eligible: "1200",
        quarantined: "1",
        target: "1201",
      });
    }
  });

  it("gives every quarantined note its reasons", () => {
    const s = screenNotes(
      [
        n(1, 7n, SELF),
        n(2, 1_000n, PUBLIC_UNREVIEWED),
        n(3, 10n, ISSUED_UNREVIEWED),
        n(4, 1_000n, ISSUED_UNREVIEWED),
        n(5, 1n, ACCEPTED),
        n(6, 1_000n, ACCEPTED, true),
        n(7, 1_000n, ISSUED_UNREVIEWED, false, WETH),
        n(8, 5n, PUBLIC_UNREVIEWED, true),
      ],
      GUARD,
    );
    expect(s.eligible.map((e) => e.leafIndex)).toEqual([1, 4, 5]);
    expect(s.quarantined.map((q) => [q.note.leafIndex, q.reasons])).toEqual([
      [2, ["UNSOLICITED"]],
      [3, ["BELOW_DUST_FLOOR"]],
      [6, ["FLAGGED"]],
      [7, ["NO_FLOOR_FOR_ASSET"]],
      [8, ["FLAGGED", "UNSOLICITED", "BELOW_DUST_FLOOR"]],
    ]);
  });

  it("passes the planner's own refusal through when nothing is quarantined", () => {
    const intent = { op: "TRANSFER", assetId: USDC, target: 5_000n } as const;
    expect(() => guardedPlanSpend([n(1, 100n, SELF)], intent, GUARD)).toThrow(
      PlanError,
    );
  });
});
