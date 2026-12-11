import { describe, expect, it } from "vitest";
import {
  assertRestorable,
  restoreWindowEnd,
  SCAN_GAP,
  ScanGapError,
  scanToGap,
} from "../keys";

// A small deterministic generator, so the property runs are reproducible without a dependency.
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("restore window", () => {
  it("every index the issuer accepts is found by the restore scan, over random issuing histories", async () => {
    for (let run = 0; run < 200; run++) {
      const next = rng(run);
      const used = new Set<bigint>();
      let highest: bigint | null = null;
      for (let step = 0; step < 40; step++) {
        const end = restoreWindowEnd("address", highest);
        const index = BigInt(Math.floor(next() * Number(end + 5n)));
        if (index >= end) {
          expect(() => assertRestorable("address", index, highest)).toThrow(
            ScanGapError,
          );
          continue;
        }
        assertRestorable("address", index, highest);
        used.add(index);
        if (highest === null || index > highest) highest = index;
      }
      const scan = await scanToGap("address", async (i) => used.has(i));
      expect(new Set(scan.used)).toEqual(used);
      expect(scan.highest).toBe(highest);
    }
  });

  it("stops after exactly the family's gap of unused indexes and refuses the first index past it", async () => {
    const probed: bigint[] = [];
    const scan = await scanToGap("depositCounter", async (i) => {
      probed.push(i);
      return i === 0n || i === 19n;
    });
    expect(scan.end).toBe(19n + 1n + SCAN_GAP.depositCounter);
    expect(probed.length).toBe(Number(scan.end));
    expect(() => assertRestorable("depositCounter", 39n, 19n)).not.toThrow();
    expect(() => assertRestorable("depositCounter", 40n, 19n)).toThrow(
      ScanGapError,
    );
    expect(() => assertRestorable("address", 20n, null)).toThrow(
      /past what a seed-only restore scans/,
    );
    expect(() => assertRestorable("address", -1n, null)).toThrow(ScanGapError);
    expect((await scanToGap("account", async (i) => i < 2n)).used).toEqual([
      0n,
      1n,
    ]);
  });
});
