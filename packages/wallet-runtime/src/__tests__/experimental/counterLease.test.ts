import { beforeAll, describe, expect, it } from "vitest";
import {
  completeComplianceHistory,
  isEvenY,
  publicKey,
  type CounterPersistence,
  type DarkAccount,
} from "@hisoka/wallets";
import { emptyStatePayload, type ParsedStatePayload } from "@hisoka/pss-client";
import { SelfIndexDiscovery } from "../../adapters/selfIndex/selfIndex.js";
import { RpcChainReader } from "../../chain/chainReader.js";
import { RpcLogSource } from "../../chain/logs.js";
import {
  pssCounterPersistence,
  PssEphemeralCounterStore,
  type CounterPayloadPort,
} from "../../pss/counterStore.js";
import { DISCOVERY_LOOKAHEAD, discoverWallet } from "../../discovery/sync.js";
import {
  CounterLease,
  CounterLeaseError,
  leaseGapPerDevice,
  restoreLookahead,
  type LeaseJournal,
  type LeaseState,
} from "../../experimental/counterLease.js";
import { selfNote } from "../fixtures/mint.js";
import { accounts, COMPLIANCE_PK, SimPool } from "../fixtures/pool.js";
import { MemoryStore } from "../fixtures/store.js";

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

function memoryJournal(): LeaseJournal {
  let saved: LeaseState | null = null;
  return {
    load: () => Promise.resolve(saved),
    save: (s) => {
      saved = s;
      return Promise.resolve();
    },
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

/**
 * The window rule of `discoverWallet` from a seed-only restore (high-water 0): scan `[0, lookahead)`, then keep
 * scanning to `highest found + 1 + lookahead`. The test "agrees with discoverWallet" pins it to the real loop.
 */
function scanFinds(
  landed: ReadonlySet<number>,
  lookahead: number,
): Set<number> {
  const found = new Set<number>();
  let from = 0;
  let to = lookahead;
  while (from < to) {
    let highest = -1;
    for (let i = from; i < to; i++) {
      if (landed.has(i)) {
        found.add(i);
        highest = i;
      }
    }
    from = to;
    to = Math.max(to, highest + 1 + lookahead);
  }
  return found;
}

const missed = (landed: ReadonlySet<number>, lookahead: number): number[] => {
  const found = scanFinds(landed, lookahead);
  return [...landed].filter((i) => !found.has(i));
};

describe("counter lease writes", () => {
  it("writes once per lease instead of once per mint", async () => {
    const today = honestPss();
    const store = new PssEphemeralCounterStore(today);
    for (let i = 0; i < MINTS; i++) await store.reserve(SCOPE, 1);
    expect(today.writes()).toBe(MINTS);

    const pss = honestPss();
    const lease = new CounterLease(
      pssCounterPersistence(pss),
      memoryJournal(),
      SCOPE,
      SPAN,
    );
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

  it("resumes the journaled lease in a new app session, with no write at its first mint", async () => {
    const pss = honestPss();
    const persistence = pssCounterPersistence(pss);
    const journal = memoryJournal();
    const first = new CounterLease(persistence, journal, SCOPE, SPAN);
    for (let i = 0; i < SPAN / 2; i++) await first.take();
    await first.onCadence();

    const second = new CounterLease(persistence, journal, SCOPE, SPAN);
    expect(await second.take()).toBe(SPAN / 2);
    expect(second.writesAtMint).toBe(0);
    expect(pss.writes()).toBe(2);
  });

  it("prefetches only once the current lease is half used", async () => {
    const lease = new CounterLease(
      pssCounterPersistence(honestPss()),
      memoryJournal(),
      SCOPE,
      SPAN,
    );
    for (let i = 0; i < SPAN / 2 - 1; i++) await lease.take();
    await lease.onCadence();
    expect(lease.writesOnCadence).toBe(0);
    await lease.take();
    await lease.onCadence();
    expect(lease.writesOnCadence).toBe(1);
  });

  it("hands out one contiguous run to concurrent takes on one device", async () => {
    const pss = honestPss();
    const lease = new CounterLease(
      pssCounterPersistence(pss),
      memoryJournal(),
      SCOPE,
      SPAN,
    );
    const taken = await Promise.all(
      Array.from({ length: 10 }, () => lease.take()),
    );
    expect([...taken].sort((a, b) => a - b)).toEqual(
      Array.from({ length: 10 }, (_, i) => i),
    );
    expect(lease.writesAtMint).toBe(2);
  });
});

describe("counter lease safety", () => {
  it("never hands one index to two devices on one honest server", async () => {
    for (let seed = 1; seed <= 50; seed++) {
      const rand = rng(seed);
      const pss = honestPss();
      const devices = [0, 1, 2].map(
        () =>
          new CounterLease(
            pssCounterPersistence(pss),
            memoryJournal(),
            SCOPE,
            SPAN,
          ),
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

  it("refuses a server that hands back an index it already leased", async () => {
    const forked: CounterPersistence = {
      read: () => ({}),
      reserve: () => Promise.resolve(0),
    };
    const lease = new CounterLease(forked, memoryJournal(), SCOPE, SPAN);
    for (let i = 0; i < SPAN; i++) await lease.take();
    await expect(lease.take()).rejects.toThrow(/at or below the highest/);
  });

  it("refuses a journal whose lease the server no longer covers", async () => {
    const pss = honestPss();
    const journal = memoryJournal();
    const lease = new CounterLease(
      pssCounterPersistence(pss),
      journal,
      SCOPE,
      SPAN,
    );
    await lease.take();
    const rewound: CounterPersistence = {
      read: () => ({}),
      reserve: () => Promise.resolve(0),
    };
    const resumed = new CounterLease(rewound, journal, SCOPE, SPAN);
    await expect(resumed.take()).rejects.toThrow(
      /PERSISTENCE_REWOUND: durable high-water 0 .* below the journaled lease end 8/,
    );
  });
});

describe("counter lease gap against the seed-only restore", () => {
  let alice: DarkAccount;
  beforeAll(async () => {
    ({ alice } = await accounts());
  });

  it("agrees with discoverWallet: a run of 19 unused indices is crossed, a run of 20 is not", async () => {
    const even: boolean[] = [];
    for (let i = 0; i < DISCOVERY_LOOKAHEAD * 3; i++) {
      even.push(isEvenY(publicKey(await alice.getSelfEphemeral(BigInt(i)))));
    }
    const pairWithRun = (run: number): [number, number] => {
      for (let a = 0; a < DISCOVERY_LOOKAHEAD; a++) {
        if (even[a] === true && even[a + run + 1] === true) {
          return [a, a + run + 1];
        }
      }
      throw new Error(`no even-y pair with ${run} indices between`);
    };
    const history = completeComplianceHistory({
      genesisPk: COMPLIANCE_PK[0]!,
      rotations: [],
      currentPk: COMPLIANCE_PK[0]!,
      currentVersion: 1,
    });
    for (const run of [DISCOVERY_LOOKAHEAD - 1, DISCOVERY_LOOKAHEAD]) {
      const [low, high] = pairWithRun(run);
      const pool = await SimPool.create();
      await pool.insertSelf(
        10,
        await selfNote(alice, low, 1n, COMPLIANCE_PK[0]!),
      );
      await pool.insertSelf(
        11,
        await selfNote(alice, high, 2n, COMPLIANCE_PK[0]!),
      );
      const index = await SelfIndexDiscovery.open({
        config: pool.config,
        chain: RpcChainReader.over(pool.chain.rpc, pool.config),
        logs: RpcLogSource.over(pool.chain.rpc, pool.config),
        store: new MemoryStore(),
      });
      const found = await discoverWallet(
        index,
        await index.sync(),
        alice,
        history,
        { self: 0, incoming: 0 },
        100,
      );
      const real = found.notes
        .filter((n) => n.origin === "self")
        .map((n) => n.derivationIndex)
        .sort((a, b) => a - b);
      const modeled = [
        ...scanFinds(new Set([low, high]), DISCOVERY_LOOKAHEAD),
      ].sort((a, b) => a - b);
      expect(real).toEqual(modeled);
      expect(real.includes(high)).toBe(run < DISCOVERY_LOOKAHEAD);
    }
  });

  it("loses a self note at today's lookahead when sessions abandon in-memory leases", async () => {
    const pss = honestPss();
    const persistence = pssCounterPersistence(pss);
    const landed = new Set<number>();
    const a = new CounterLease(persistence, memoryJournal(), SCOPE, SPAN);
    for (let i = 0; i < SPAN / 2; i++) landed.add(await a.take());
    await a.onCadence();
    const b = new CounterLease(persistence, memoryJournal(), SCOPE, SPAN);
    await b.take();
    const c = new CounterLease(persistence, memoryJournal(), SCOPE, SPAN);
    const lost = await c.take();
    landed.add(lost);
    expect(missed(landed, DISCOVERY_LOOKAHEAD)).toEqual([lost]);
    expect(missed(landed, restoreLookahead(SPAN, 3))).toEqual([]);
  });

  it("loses a self note at today's lookahead when two idle devices hold prefetched leases", async () => {
    const pss = honestPss();
    const persistence = pssCounterPersistence(pss);
    const landed = new Set<number>();
    const devices = [0, 1].map(
      () => new CounterLease(persistence, memoryJournal(), SCOPE, SPAN),
    );
    for (const d of devices) {
      for (let i = 0; i < SPAN / 2; i++) landed.add(await d.take());
    }
    for (const d of devices) await d.onCadence();
    const third = new CounterLease(persistence, memoryJournal(), SCOPE, SPAN);
    const lost = await third.take();
    landed.add(lost);
    expect(missed(landed, DISCOVERY_LOOKAHEAD)).toEqual([lost]);
    expect(missed(landed, restoreLookahead(SPAN, 3))).toEqual([]);
  });

  it("stays inside restoreLookahead over random sessions, devices, lost devices, failed mints and odd-y skips", async () => {
    const MAX_DEVICES = 3;
    for (let seed = 1; seed <= 200; seed++) {
      const rand = rng(seed);
      const odd = new Map<number, boolean>();
      const isOdd = (i: number): boolean => {
        const known = odd.get(i);
        if (known !== undefined) return known;
        const fresh = rand() < 0.5;
        odd.set(i, fresh);
        return fresh;
      };
      const persistence = pssCounterPersistence(honestPss());
      interface Device {
        journal: LeaseJournal;
        lease: CounterLease;
      }
      const open = (journal: LeaseJournal): Device => ({
        journal,
        lease: new CounterLease(persistence, journal, SCOPE, SPAN),
      });
      const devices: Device[] = [open(memoryJournal())];
      let devicesEver = 1;
      const landed = new Set<number>();
      for (let step = 0; step < 150; step++) {
        const r = rand();
        const at = Math.floor(rand() * devices.length);
        const device = devices[at];
        if (device === undefined) continue;
        if (r < 0.04 && devicesEver < MAX_DEVICES) {
          devices.push(open(memoryJournal()));
          devicesEver += 1;
        } else if (r < 0.07 && devicesEver < MAX_DEVICES) {
          devices[at] = open(memoryJournal());
          devicesEver += 1;
        } else if (r < 0.17) {
          devices[at] = open(device.journal);
        } else if (r < 0.37) {
          await device.lease.onCadence();
        } else {
          let index = await device.lease.take();
          while (isOdd(index)) index = await device.lease.take();
          if (rand() < 0.95) landed.add(index);
        }
      }
      expect(
        missed(landed, restoreLookahead(SPAN, devicesEver)),
        `seed ${seed}`,
      ).toEqual([]);
    }
  });

  it("sizes the restore window from the per-device bound", () => {
    expect(leaseGapPerDevice(SPAN)).toBe(12);
    expect(restoreLookahead(SPAN, 1)).toBe(12 + DISCOVERY_LOOKAHEAD);
    expect(restoreLookahead(SPAN, 3)).toBe(36 + DISCOVERY_LOOKAHEAD);
    expect(() => restoreLookahead(SPAN, 0)).toThrow(CounterLeaseError);
  });
});
