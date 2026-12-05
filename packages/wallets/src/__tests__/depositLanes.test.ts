import { describe, expect, it } from "vitest";
import { SCAN_GAP, ScanGapError } from "../keys";
import {
  assertLaneEnrollable,
  DepositLane,
  DepositLaneError,
  type DepositCounterPersistence,
  type DepositLaneState,
  InMemoryDepositCounters,
} from "../state";

describe("deposit lanes", () => {
  it("enrols lanes only within the lane gap past the highest used lane", () => {
    expect(() => assertLaneEnrollable(4n, null)).toThrow(ScanGapError);
    expect(() => assertLaneEnrollable(3n, null)).not.toThrow();
    expect(() => assertLaneEnrollable(10n, 5n)).toThrow(ScanGapError);
  });

  it("hands out each counter once, durably, and never reissues a burned one", async () => {
    const store = new InMemoryDepositCounters();
    const lane = new DepositLane(store, 1n);
    expect(await lane.reserve()).toBe(0n);
    expect(await lane.reserve()).toBe(1n);
    await lane.landed(1n);
    const restarted = new DepositLane(store, 1n);
    expect(await restarted.reserve()).toBe(2n);
    expect(await restarted.state()).toEqual({ next: 3n, landedHigh: 1n });
    await expect(restarted.landed(3n)).rejects.toBeInstanceOf(DepositLaneError);
    expect(await new DepositLane(store, 0n).reserve()).toBe(0n);
  });

  it("two devices on one durable store never get one counter, however their writes interleave", async () => {
    const store = new InMemoryDepositCounters();
    const a = new DepositLane(store, 0n);
    const b = new DepositLane(store, 0n);
    const got = await Promise.all(
      Array.from({ length: 10 }, (_, i) => (i % 2 === 0 ? a : b).reserve()),
    );
    expect(new Set(got).size).toBe(10);
  });

  it("refuses a counter more than the gap past the last landed deposit, until one lands", async () => {
    const lane = new DepositLane(new InMemoryDepositCounters(), 0n);
    for (let i = 0n; i < SCAN_GAP.depositCounter; i++)
      expect(await lane.reserve()).toBe(i);
    await expect(lane.reserve()).rejects.toBeInstanceOf(ScanGapError);
    await lane.landed(5n);
    expect(await lane.reserve()).toBe(SCAN_GAP.depositCounter);
  });

  it("resumes past every counter a restore found and never moves backwards", async () => {
    const store = new InMemoryDepositCounters();
    const lane = new DepositLane(store, 2n);
    await lane.resume({ lane: 2n, highestCounter: 6n });
    expect(await lane.state()).toEqual({ next: 7n, landedHigh: 6n });
    await lane.resume({ lane: 2n, highestCounter: 3n });
    expect(await lane.state()).toEqual({ next: 7n, landedHigh: 6n });
    await lane.resume(undefined);
    await expect(lane.resume({ lane: 1n, highestCounter: 0n })).rejects.toThrow(
      /not lane 2/,
    );
    expect(await lane.reserve()).toBe(7n);
  });

  it("gives up with a typed error when every write loses to another writer", async () => {
    let n = 0n;
    const racing: DepositCounterPersistence = {
      read: async (): Promise<DepositLaneState> => ({
        next: n++,
        landedHigh: null,
      }),
      compareAndSet: async () => false,
    };
    await expect(new DepositLane(racing, 0n).reserve()).rejects.toThrow(
      /lost to another writer/,
    );
  });
});
