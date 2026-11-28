import { describe, expect, it } from "vitest";
import type { CounterPersistence } from "@hisoka/wallets";
import { emptyStatePayload, type ParsedStatePayload } from "@hisoka/pss-client";
import {
  pssCounterPersistence,
  PssEphemeralCounterStore,
  type CounterPayloadPort,
} from "../../pss/counterStore.js";
import { DISCOVERY_LOOKAHEAD } from "../../discovery/sync.js";
import { CounterLease } from "../../experimental/counterLease.js";

const SCOPE = "self";
const SPAN = 8;
const MINTS = 100;

interface HonestPss extends CounterPayloadPort {
  readonly writes: () => number;
}

/** One durable payload with serialized compare-and-swap writes, as an honest server provides. */
function honestPss(): HonestPss {
  let payload: ParsedStatePayload = emptyStatePayload(
    `0x${"ab".repeat(16)}`,
    "web",
    0,
  );
  let queue: Promise<unknown> = Promise.resolve();
  let writes = 0;
  return {
    current: () => payload,
    mutateAsWriterDurably: <T>(
      change: (current: ParsedStatePayload) => {
        readonly payload: ParsedStatePayload;
        readonly value: T;
      },
    ): Promise<T> => {
      const run = queue.then(() => {
        const next = change(payload);
        payload = next.payload;
        writes += 1;
        return next.value;
      });
      queue = run.catch(() => undefined);
      return run;
    },
    writes: () => writes,
  };
}

function rng(seed: number): () => number {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 0x1_0000_0000;
  };
}

describe("counter lease", () => {
  it("writes once per lease instead of once per mint", async () => {
    const today = honestPss();
    const store = new PssEphemeralCounterStore(today);
    for (let i = 0; i < MINTS; i++) await store.reserve(SCOPE, 1);
    expect(today.writes()).toBe(MINTS);

    const pss = honestPss();
    const lease = new CounterLease(pssCounterPersistence(pss), SCOPE, SPAN);
    const taken: number[] = [];
    for (let i = 0; i < MINTS; i++) {
      taken.push(await lease.take());
      if (i % 2 === 1) await lease.onCadence();
    }
    expect(taken).toEqual(Array.from({ length: MINTS }, (_, i) => i));
    expect(lease.writesAtMint).toBe(1);
    expect(lease.writesOnCadence).toBe(13);
    expect(pss.writes()).toBe(14);
  });

  it("never hands one index to two devices on one honest server", async () => {
    for (let seed = 1; seed <= 50; seed++) {
      const rand = rng(seed);
      const pss = honestPss();
      const devices = [0, 1, 2].map(
        () => new CounterLease(pssCounterPersistence(pss), SCOPE, SPAN),
      );
      const taken: number[] = [];
      for (let step = 0; step < 120; step++) {
        const burst = devices.filter(() => rand() < 0.5);
        await Promise.all(
          burst.map(async (d) => {
            if (rand() < 0.3) await d.onCadence();
            else taken.push(await d.take());
          }),
        );
      }
      expect(new Set(taken).size).toBe(taken.length);
    }
  });

  it("leaves a dead device's gap inside the seed-only restore's gap limit", async () => {
    const pss = honestPss();
    const persistence = pssCounterPersistence(pss);
    const dead = new CounterLease(persistence, SCOPE, SPAN);
    for (let i = 0; i < SPAN / 2; i++) await dead.take();
    await dead.onCadence();

    const idle = new CounterLease(persistence, SCOPE, SPAN);
    await idle.onCadence();
    const writesBefore = pss.writes();

    const next = new CounterLease(persistence, SCOPE, SPAN);
    const first = await next.take();
    const unusedRun = first - (SPAN / 2 - 1) - 1;
    expect(writesBefore).toBe(2);
    expect(unusedRun).toBe(Math.floor(SPAN / 2) + SPAN);
    expect(unusedRun).toBeLessThanOrEqual(DISCOVERY_LOOKAHEAD);
  });

  it("refuses a server that hands back an index it already leased", async () => {
    const forked: CounterPersistence = {
      read: () => ({}),
      reserve: () => Promise.resolve(0),
    };
    const lease = new CounterLease(forked, SCOPE, SPAN);
    for (let i = 0; i < SPAN; i++) await lease.take();
    await expect(lease.take()).rejects.toThrow(/at or below the highest/);
  });
});
