import { describe, expect, it } from "vitest";
import { type PlannableNote, PlanError } from "@hisoka/wallets/tx";
import { nextStep, type SpendIntent } from "../client/index.js";

const HOME = "0:key";
const ASSET = "7";
const KEY = 11n;

/** A repeatable stream of numbers below `n`. */
function numbers(seed: number): (n: number) => number {
  let s = seed;
  return (n) => {
    s = (s * 48_271) % 2_147_483_647;
    return Math.floor((s / 2_147_483_647) * n);
  };
}

/** Plays every step on a copy of the notes until the spend, the way the pool would carry it out. */
function play(start: readonly PlannableNote[], intent: SpendIntent) {
  let notes = [...start];
  let leaf = 1_000;
  const steps: string[] = [];
  const take = (index: bigint): PlannableNote => {
    const note = notes.find((n) => BigInt(n.leafIndex) === index);
    if (note === undefined) throw new Error(`no note ${index}`);
    notes = notes.filter((n) => n !== note);
    return note;
  };
  const mint = (value: bigint, address: string): void => {
    notes.push({
      leafIndex: leaf++,
      assetId: ASSET,
      value,
      cMintX: KEY,
      address,
    });
  };
  for (;;) {
    const step = nextStep(notes, intent);
    steps.push(step.do);
    if (steps.length > 40) throw new Error("it never gets there");
    switch (step.do) {
      case "spend":
        return { steps, note: take(step.leaf) };
      case "split": {
        const n = take(step.leaf);
        mint(step.first, n.address);
        mint(n.value - step.first, n.address);
        break;
      }
      case "join": {
        const [a, b] = step.leaves.map(take);
        expect(a.address).toBe(b.address);
        mint(a.value + b.value, a.address);
        break;
      }
      case "move": {
        expect(step.leaf > intent.lostThroughLeaf).toBe(true);
        const n = take(step.leaf);
        mint(step.value, HOME);
        mint(n.value - step.value, n.address);
      }
    }
  }
}

describe("nextStep", () => {
  it("leads from any set of notes to one that covers the amount, and never pays from a note older than the store", () => {
    const next = numbers(1);
    let reached = 0;
    for (let round = 0; round < 2_000; round++) {
      const notes: PlannableNote[] = Array.from(
        { length: 1 + next(6) },
        (_, i) => ({
          leafIndex: i + 1,
          assetId: next(8) === 0 ? "8" : ASSET,
          value: BigInt(next(50)),
          cMintX: KEY,
          address: next(2) === 0 ? HOME : `${1 + next(3)}:key`,
        }),
      );
      const held = notes
        .filter((n) => n.assetId === ASSET)
        .reduce((sum, n) => sum + n.value, 0n);
      const intent: SpendIntent = {
        op: next(2) === 0 ? "TRANSFER" : "WITHDRAW",
        assetId: ASSET,
        target: BigInt(1 + next(120)),
        currentCMintX: KEY,
        home: HOME,
        lostThroughLeaf: BigInt(next(8)),
      };
      if (held < intent.target) {
        expect(() => play(notes, intent)).toThrow(PlanError);
        continue;
      }
      reached++;
      const { note } = play(notes, intent);
      expect(note.assetId).toBe(ASSET);
      expect(note.value >= intent.target).toBe(true);
      if (intent.op === "TRANSFER")
        expect(BigInt(note.leafIndex) > intent.lostThroughLeaf).toBe(true);
    }
    expect(reached).toBeGreaterThan(500);
  });

  it("takes the shortest way: a note that covers it is spent at once", () => {
    const note = (leafIndex: number, value: bigint): PlannableNote => ({
      leafIndex,
      assetId: ASSET,
      value,
      cMintX: KEY,
      address: HOME,
    });
    const intent: SpendIntent = {
      op: "TRANSFER",
      assetId: ASSET,
      target: 30n,
      currentCMintX: KEY,
      home: HOME,
      lostThroughLeaf: 5n,
    };
    expect(play([note(2, 30n), note(9, 90n)], intent)).toMatchObject({
      steps: ["spend"],
      note: { leafIndex: 9 },
    });
    expect(play([note(2, 30n)], intent).steps).toEqual(["split", "spend"]);
    expect(play([note(2, 30n)], { ...intent, op: "WITHDRAW" }).steps).toEqual([
      "spend",
    ]);
  });
});
