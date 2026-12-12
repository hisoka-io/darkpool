import { describe, expect, it } from "vitest";
import { MAX_REQUEST_LIFETIME, SCAN_GAP, ScanGapError } from "../keys";
import {
  assertLaneEnrollable,
  DepositLane,
  DepositLaneError,
  DepositReservation,
  type DepositCounterPersistence,
  type DepositLaneState,
  InMemoryDepositCounters,
  laneAfterSeedRestore,
} from "../state";

describe("deposit lanes", () => {
  it("enrols lanes only within the lane gap past the highest used lane", () => {
    expect(() => assertLaneEnrollable(4n, null)).toThrow(ScanGapError);
    expect(() => assertLaneEnrollable(3n, null)).not.toThrow();
    expect(() => assertLaneEnrollable(10n, 5n)).toThrow(ScanGapError);
    const store = new InMemoryDepositCounters();
    expect(() => DepositLane.open(store, 4n, null)).toThrow(ScanGapError);
    expect(() => DepositLane.open(store, 9n, 5n)).not.toThrow();
    expect(() => DepositLane.open(store, -1n, null)).toThrow(DepositLaneError);
  });

  it("hands out each counter once, durably, and never reissues a burned one", async () => {
    const store = new InMemoryDepositCounters();
    const lane = DepositLane.open(store, 1n, null);
    expect((await lane.reserve()).counter).toBe(0n);
    const second = await lane.reserve();
    expect(second).toMatchObject({ lane: 1n, counter: 1n });
    await lane.landed(second);
    const restarted = DepositLane.open(store, 1n, 1n);
    expect((await restarted.reserve()).counter).toBe(2n);
    expect(await restarted.state()).toEqual({
      kind: "deposit",
      next: 3n,
      landedHigh: 1n,
    });
    const other = DepositLane.open(store, 0n, 1n);
    const elsewhere = await other.reserve();
    expect(elsewhere.counter).toBe(0n);
    await expect(restarted.landed(elsewhere)).rejects.toBeInstanceOf(
      DepositLaneError,
    );
  });

  it("a reservation comes only from a lane", () => {
    expect(() =>
      Reflect.construct(DepositReservation, [Symbol("forged"), 0n, 0n]),
    ).toThrow(DepositLaneError);
  });

  it("two devices on one durable store never get one counter, however their writes interleave", async () => {
    const store = new InMemoryDepositCounters();
    const a = DepositLane.open(store, 0n, null);
    const b = DepositLane.open(store, 0n, null);
    const got = await Promise.all(
      Array.from({ length: 10 }, (_, i) => (i % 2 === 0 ? a : b).reserve()),
    );
    expect(new Set(got.map((r) => r.counter)).size).toBe(10);
  });

  it("refuses a counter more than the gap past the last landed deposit, until one lands", async () => {
    const lane = DepositLane.open(new InMemoryDepositCounters(), 0n, null);
    const reserved = [];
    for (let i = 0n; i < SCAN_GAP.depositCounter; i++) {
      const r = await lane.reserve();
      expect(r.counter).toBe(i);
      reserved.push(r);
    }
    await expect(lane.reserve()).rejects.toBeInstanceOf(ScanGapError);
    await lane.landed(reserved[5]);
    expect((await lane.reserve()).counter).toBe(SCAN_GAP.depositCounter);
  });

  it("resumes past every counter a restore found and never moves backwards", async () => {
    const store = new InMemoryDepositCounters();
    const lane = DepositLane.open(store, 2n, null);
    await lane.resume({ lane: 2n, highestCounter: 6n });
    expect(await lane.state()).toEqual({
      kind: "deposit",
      next: 7n,
      landedHigh: 6n,
    });
    await lane.resume({ lane: 2n, highestCounter: 3n });
    expect(await lane.state()).toEqual({
      kind: "deposit",
      next: 7n,
      landedHigh: 6n,
    });
    await lane.resume(undefined);
    await expect(lane.resume({ lane: 1n, highestCounter: 0n })).rejects.toThrow(
      /not lane 2/,
    );
    expect((await lane.reserve()).counter).toBe(7n);
  });

  it("after a seed-only restore a device enrols one past every restored lane, never a restored one", () => {
    expect(laneAfterSeedRestore([])).toBe(0n);
    const restored = [
      { lane: 0n, highestCounter: 3n },
      { lane: 2n, highestCounter: 0n },
    ];
    const lane = laneAfterSeedRestore(restored);
    expect(lane).toBe(3n);
    expect(restored.map((r) => r.lane)).not.toContain(lane);
    expect(() =>
      DepositLane.open(new InMemoryDepositCounters(), lane, 2n),
    ).not.toThrow();
  });

  it("refuses a store shared by a deposit lane and a posting lane at the first write", async () => {
    const store = new InMemoryDepositCounters();
    const deposits = DepositLane.open(store, 0n, null);
    await deposits.landed(await deposits.reserve());
    const postings = DepositLane.openPosting(store, 0n, null);
    await expect(postings.reserve()).rejects.toThrow(
      /holds a deposit lane, not a posting lane/,
    );
    await expect(postings.state()).rejects.toBeInstanceOf(DepositLaneError);
    expect((await deposits.reserve()).counter).toBe(1n);
  });

  it("a seed-only restore opens a posting lane only once every request of the wiped device has expired", async () => {
    const restoredAt = 1_000_000n;
    const restored = [{ lane: 1n, highestCounter: 4n }];
    expect(() =>
      DepositLane.openPostingAfterSeedRestore(
        new InMemoryDepositCounters(),
        restored,
        restoredAt,
        restoredAt + MAX_REQUEST_LIFETIME - 1n,
      ),
    ).toThrow(/may still be paid until then/);
    const lane = DepositLane.openPostingAfterSeedRestore(
      new InMemoryDepositCounters(),
      restored,
      restoredAt,
      restoredAt + MAX_REQUEST_LIFETIME,
    );
    expect(lane).toMatchObject({ kind: "posting", lane: 2n });
  });

  it("gives up with a typed error when every write loses to another writer", async () => {
    let n = 0n;
    const racing: DepositCounterPersistence = {
      read: async (): Promise<DepositLaneState> => ({
        kind: "deposit",
        next: n++,
        landedHigh: null,
      }),
      compareAndSet: async () => false,
    };
    await expect(DepositLane.open(racing, 0n, null).reserve()).rejects.toThrow(
      /lost to another writer/,
    );
  });
});
