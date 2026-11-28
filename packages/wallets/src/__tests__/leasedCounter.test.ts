import { describe, it, expect } from "vitest";
import {
  type EphemeralCounterStore,
  type EphemeralReservation,
  InMemoryEphemeralCounterStore,
} from "../state/EphemeralCounterStore";
import {
  EPHEMERAL_LEASE_SPAN,
  LeasedEphemeralCounterStore,
} from "../state/LeasedEphemeralCounterStore";
import { ratchetCounter } from "../discovery/reconcile";

const SCOPE = "self";

class CountingStore implements EphemeralCounterStore {
  writes = 0;
  constructor(readonly inner: EphemeralCounterStore) {}
  reserve(scope: string, span: number): Promise<EphemeralReservation> {
    this.writes += 1;
    return this.inner.reserve(scope, span);
  }
  highWater(scope: string): Promise<number> {
    return this.inner.highWater(scope);
  }
}

async function take(store: EphemeralCounterStore): Promise<number> {
  const reservation = await store.reserve(SCOPE, 1);
  await reservation.commit(reservation.base);
  return reservation.base;
}

describe("leased ephemeral counter", () => {
  it("serves a whole lease from one durable reservation made before the first index", async () => {
    const durable = new CountingStore(new InMemoryEphemeralCounterStore());
    const leased = new LeasedEphemeralCounterStore(durable);
    const first = await take(leased);
    expect(first).toBe(0);
    expect(await durable.highWater(SCOPE)).toBe(EPHEMERAL_LEASE_SPAN);
    for (let i = 1; i < EPHEMERAL_LEASE_SPAN; i++) {
      expect(await take(leased)).toBe(i);
    }
    expect(durable.writes).toBe(1);
    expect(await take(leased)).toBe(EPHEMERAL_LEASE_SPAN);
    expect(durable.writes).toBe(2);
  });

  it("never hands two devices on one counter the same index", async () => {
    const shared = new InMemoryEphemeralCounterStore();
    const phone = new LeasedEphemeralCounterStore(shared);
    const laptop = new LeasedEphemeralCounterStore(shared);
    const seen = new Set<number>();
    for (let round = 0; round < 60; round++) {
      const device = round % 3 === 0 ? laptop : phone;
      const index = await take(device);
      expect(seen.has(index)).toBe(false);
      seen.add(index);
    }
    const concurrent = await Promise.all(
      Array.from({ length: 24 }, (_, i) => take(i % 2 === 0 ? phone : laptop)),
    );
    for (const index of concurrent) {
      expect(seen.has(index)).toBe(false);
      seen.add(index);
    }
  });

  it("burns the unused rest of a lease across a restart instead of reissuing it", async () => {
    const shared = new InMemoryEphemeralCounterStore();
    const before = new LeasedEphemeralCounterStore(shared);
    const used = [await take(before), await take(before)];
    const after = new LeasedEphemeralCounterStore(shared);
    const next = await take(after);
    expect(used).toEqual([0, 1]);
    expect(next).toBe(EPHEMERAL_LEASE_SPAN);
  });

  it("makes a ratchet exact inside a held lease", async () => {
    const leased = new LeasedEphemeralCounterStore(
      new InMemoryEphemeralCounterStore(),
    );
    await take(leased);
    await take(leased);
    await take(leased);
    // Index 3 is the lease's next index; a chain that shows it used must stop it being handed out.
    await ratchetCounter(leased, SCOPE, 4);
    expect(await leased.highWater(SCOPE)).toBeGreaterThanOrEqual(4);
    expect(await take(leased)).toBeGreaterThanOrEqual(4);
  });

  it("drops the local lease on a wider ratchet and reserves above every lease", async () => {
    const shared = new InMemoryEphemeralCounterStore();
    const leased = new LeasedEphemeralCounterStore(shared);
    await take(leased);
    const target = EPHEMERAL_LEASE_SPAN + 5;
    await ratchetCounter(leased, SCOPE, target);
    expect(await shared.highWater(SCOPE)).toBeGreaterThanOrEqual(target);
    for (let i = 0; i < EPHEMERAL_LEASE_SPAN * 2; i++) {
      expect(await take(leased)).toBeGreaterThanOrEqual(target);
    }
  });

  it("ratchets a displaced lease to the chain's highest index without stacking the span on other leases", async () => {
    const shared = new InMemoryEphemeralCounterStore();
    const phone = new LeasedEphemeralCounterStore(shared);
    const laptop = new LeasedEphemeralCounterStore(shared);
    expect(await take(phone)).toBe(0);
    const laptopUsed: number[] = [];
    for (let i = 0; i <= EPHEMERAL_LEASE_SPAN; i++)
      laptopUsed.push(await take(laptop));
    const highestOnChain = Math.max(...laptopUsed);
    expect(highestOnChain).toBe(2 * EPHEMERAL_LEASE_SPAN);
    const durableBefore = await shared.highWater(SCOPE);

    await ratchetCounter(phone, SCOPE, highestOnChain + 1);

    expect(await shared.highWater(SCOPE)).toBe(durableBefore);
    const next = await take(phone);
    expect(next).toBe(durableBefore);
    // A seed-only restore scans the discovery window (20) past the highest index found.
    expect(next - highestOnChain).toBeLessThanOrEqual(20);
  });

  it("refuses to commit an index other than the one it leased", async () => {
    const leased = new LeasedEphemeralCounterStore(
      new InMemoryEphemeralCounterStore(),
    );
    const reservation = await leased.reserve(SCOPE, 1);
    await expect(reservation.commit(reservation.base + 1)).rejects.toThrow(
      /not the leased index/,
    );
  });

  it("refuses a durable counter that answers a lease with the wrong span", async () => {
    const lying: EphemeralCounterStore = {
      reserve: (_scope, _span) =>
        new InMemoryEphemeralCounterStore().reserve(SCOPE, 1),
      highWater: () => Promise.resolve(0),
    };
    await expect(
      new LeasedEphemeralCounterStore(lying).reserve(SCOPE, 1),
    ).rejects.toThrow(/lease/);
  });

  it("fails closed when the durable write fails, handing out nothing", async () => {
    const durable = new InMemoryEphemeralCounterStore();
    durable.failNextWrite();
    const leased = new LeasedEphemeralCounterStore(durable);
    await expect(leased.reserve(SCOPE, 1)).rejects.toThrow(/durable write/);
    expect(await take(leased)).toBe(0);
  });
});
