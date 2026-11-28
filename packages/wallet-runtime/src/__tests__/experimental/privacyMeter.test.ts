import { describe, expect, it } from "vitest";
import {
  candidateDeposits,
  meterExit,
  oneTwoFive,
  PrivacyMeterError,
  rootPolicyFor,
  significantDigits,
  type ExitIntent,
  type MeterPolicy,
  type PublicTrace,
  type TraceDeposit,
} from "../../experimental/privacyMeter.js";

const USDC = "0x00000000000000000000000000000000000000a1";
const WETH = "0x00000000000000000000000000000000000000b2";
const DAI = "0x00000000000000000000000000000000000000c3";
const ASSETS = [USDC, WETH, DAI];

const addr = (n: number): string => `0x${n.toString(16).padStart(40, "0")}`;
const ME = addr(0xfeed);
const FRESH = addr(0xf00d);

const POLICY: MeterPolicy = {
  minDepositors: 5,
  minCrowdSinceOwnDeposit: 3,
  maxSignificantDigits: 2,
};

function deposit(
  leafIndex: number,
  assetId: string,
  value: bigint,
  depositor: string,
): TraceDeposit {
  return {
    leafIndex,
    assetId,
    value,
    depositor,
    timestamp: BigInt(1_000 + leafIndex),
  };
}

/** 12 strangers deposit 1,000 USDC each at leaves 1..12, the wallet deposits at 13, strangers again at 14..17. */
function busyPool(): { trace: PublicTrace; own: TraceDeposit[] } {
  const deposits: TraceDeposit[] = [];
  for (let i = 1; i <= 12; i++)
    deposits.push(deposit(i, USDC, 1_000n, addr(i)));
  const mine = deposit(13, USDC, 777n, ME);
  deposits.push(mine);
  for (let i = 14; i <= 17; i++)
    deposits.push(deposit(i, USDC, 1_000n, addr(i)));
  return {
    trace: { deposits, joinOutputs: [], headLeafCount: 18 },
    own: [mine],
  };
}

const exit = (over: Partial<ExitIntent> = {}): ExitIntent => ({
  assetId: USDC,
  value: 500n,
  recipient: FRESH,
  rootLeafCount: 18,
  ...over,
});

const codes = (r: ReturnType<typeof meterExit>): string[] =>
  r.findings.map((f) => f.code);

describe("privacy meter findings", () => {
  it("rates a fresh-root, round-amount exit to a fresh address in a busy pool as strong", () => {
    const { trace, own } = busyPool();
    const r = meterExit(trace, own, exit(), POLICY);
    expect(r.findings).toEqual([]);
    expect(r.rating).toBe("strong");
    expect(r.atRoot).toEqual({
      baselineDeposits: 17,
      baselineDepositors: 17,
      assetDepositors: 17,
      depositors: 17,
    });
  });

  it("prunes deposits of another asset and deposits too small to fund the exit", () => {
    const { trace, own } = busyPool();
    const mixed: PublicTrace = {
      ...trace,
      deposits: [
        ...trace.deposits,
        deposit(18, WETH, 9_000n, addr(18)),
        deposit(19, USDC, 10n, addr(19)),
      ],
      headLeafCount: 20,
    };
    const r = meterExit(mixed, own, exit({ rootLeafCount: 20 }), POLICY);
    expect(r.atRoot).toEqual({
      baselineDeposits: 19,
      baselineDepositors: 19,
      assetDepositors: 18,
      depositors: 17,
    });
  });

  it("keeps a small deposit once a join follows it, never a deposit of another asset", () => {
    const { trace, own } = busyPool();
    const mixed: PublicTrace = {
      deposits: [
        ...trace.deposits,
        deposit(18, WETH, 9_000n, addr(18)),
        deposit(19, USDC, 10n, addr(19)),
      ],
      joinOutputs: [20],
      headLeafCount: 25,
    };
    const r = meterExit(mixed, own, exit({ rootLeafCount: 25 }), POLICY);
    expect(r.atRoot.depositors).toBe(18);
    expect(
      candidateDeposits(mixed, { assetId: USDC, value: 500n }, 25).some(
        (d) => d.assetId === WETH,
      ),
    ).toBe(false);
  });

  it("flags a recipient that has deposited as severe", () => {
    const { trace, own } = busyPool();
    expect(
      codes(meterExit(trace, own, exit({ recipient: ME }), POLICY)),
    ).toContain("RECIPIENT_HAS_DEPOSITED");
    const stranger = meterExit(
      trace,
      own,
      exit({ recipient: addr(4) }),
      POLICY,
    );
    expect(stranger.rating).toBe("weak");
  });

  it("flags an exit of exactly the wallet's own deposit amount as severe", () => {
    const { trace, own } = busyPool();
    const r = meterExit(trace, own, exit({ value: 777n }), POLICY);
    expect(codes(r)).toContain("AMOUNT_MATCHES_OWN_DEPOSIT");
    expect(r.rating).toBe("weak");
  });

  it("flags a stale root with the depositors it loses", () => {
    const { trace, own } = busyPool();
    const r = meterExit(trace, own, exit({ rootLeafCount: 11 }), POLICY);
    const stale = r.findings.find((f) => f.code === "STALE_ROOT");
    expect(stale?.detail.lostDepositors).toBe("7");
    expect(r.atHead.depositors - r.atRoot.depositors).toBe(7);
  });

  it("flags an exit too soon after the wallet's own deposit", () => {
    const { trace, own } = busyPool();
    const r = meterExit(trace, own, exit({ rootLeafCount: 16 }), POLICY);
    const recent = r.findings.find((f) => f.code === "RECENT_OWN_DEPOSIT");
    expect(recent?.detail.crowd).toBe("2");
    expect(r.rating).toBe("fair");
  });

  it("flags an amount fingerprint and offers 1-2-5 pieces that sum to it", () => {
    const { trace, own } = busyPool();
    const r = meterExit(trace, own, exit({ value: 493n }), POLICY);
    expect(
      r.findings.find((f) => f.code === "AMOUNT_FINGERPRINT")?.detail.pieces,
    ).toBe("7");
    expect(oneTwoFive(493n)).toEqual([200n, 200n, 50n, 20n, 20n, 2n, 1n]);
    for (const v of [1n, 9n, 10n, 493n, 1_999_999n, 10n ** 18n + 7n]) {
      expect(oneTwoFive(v).reduce((a, b) => a + b, 0n)).toBe(v);
      expect(oneTwoFive(v).every((p) => /^[125]0*$/.test(p.toString()))).toBe(
        true,
      );
    }
    expect(significantDigits(1_500_000n)).toBe(2);
    expect(significantDigits(0n)).toBe(0);
  });

  it("flags a small set as severe", () => {
    const deposits = [1, 2, 3].map((i) => deposit(i, USDC, 1_000n, addr(i)));
    const trace: PublicTrace = {
      deposits,
      joinOutputs: [],
      headLeafCount: 4,
    };
    const r = meterExit(trace, [], exit({ rootLeafCount: 4 }), POLICY);
    expect(codes(r)).toEqual(["SMALL_SET"]);
    expect(r.rating).toBe("weak");
  });

  it("refuses an unsorted trace, a root past the head and a zero policy", () => {
    const { trace, own } = busyPool();
    const unsorted: PublicTrace = { ...trace, joinOutputs: [9, 3] };
    expect(() => meterExit(unsorted, own, exit(), POLICY)).toThrow(
      PrivacyMeterError,
    );
    expect(() =>
      meterExit(trace, own, exit({ rootLeafCount: 19 }), POLICY),
    ).toThrow(/INTENT_INVALID/);
    expect(() =>
      meterExit(trace, own, exit(), { ...POLICY, minDepositors: 0 }),
    ).toThrow(/POLICY_INVALID/);
  });
});

describe("root policy", () => {
  const policy = {
    everyday: { kind: "depth", blocks: 2 } as const,
    largeExit: new Map([[USDC, 50_000n]]),
  };
  it("pins the newest root for an everyday exit and a finalized root for a large one", () => {
    expect(rootPolicyFor(USDC, 49_999n, policy)).toEqual({
      kind: "depth",
      blocks: 2,
    });
    expect(rootPolicyFor(USDC, 50_000n, policy)).toEqual({
      kind: "tag",
      tag: "finalized",
    });
    expect(rootPolicyFor(WETH, 1n, policy)).toEqual({
      kind: "tag",
      tag: "finalized",
    });
  });
});

/** Deterministic xorshift, so a failing history replays from its seed. */
function rng(seed: number): () => number {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 0x1_0000_0000;
  };
}

interface Live {
  readonly leafIndex: number;
  readonly asset: string;
  readonly value: bigint;
  /** Leaf indices of every deposit whose value reached this note. */
  readonly sources: ReadonlySet<number>;
}

interface Checked {
  readonly withdraws: number;
  readonly pruned: number;
}

/**
 * Plays a random pool history with Howl's action shapes (deposit, 1-in-2-out transfer, 2-in-1-out join, a swap
 * settlement that crosses two parties' assets, 1-in withdraw with change) and checks, at every withdraw, that
 * every deposit whose value reached the spent note survives the meter's pruning at that root. Swaps are played
 * but never shown to the meter: they move value between owners and never convert it.
 */
function playHistory(seed: number, steps: number): Checked {
  const rand = rng(seed);
  const pick = <T>(xs: readonly T[]): T =>
    xs[Math.floor(rand() * xs.length)] as T;
  const deposits: TraceDeposit[] = [];
  const joinOutputs: number[] = [];
  let live: Live[] = [];
  let next = 1;
  let withdraws = 0;
  let pruned = 0;
  const take = (n: Live): void => {
    live = live.filter((l) => l !== n);
  };
  const mint = (
    asset: string,
    value: bigint,
    sources: ReadonlySet<number>,
  ): void => {
    if (value > 0n) live.push({ leafIndex: next, asset, value, sources });
    next += 1;
  };

  for (let s = 0; s < steps; s++) {
    const roll = rand();
    if (live.length < 2 || roll < 0.3) {
      const asset = pick(ASSETS);
      const value = BigInt(1 + Math.floor(rand() * 1_000));
      deposits.push(
        deposit(next, asset, value, addr(1 + Math.floor(rand() * 25))),
      );
      mint(asset, value, new Set([next]));
    } else if (roll < 0.5) {
      const n = pick(live);
      take(n);
      const out = BigInt(Math.floor(rand() * Number(n.value)));
      mint(n.asset, out, n.sources);
      mint(n.asset, n.value - out, n.sources);
    } else if (roll < 0.65) {
      const a = pick(live);
      const b = live.find((l) => l !== a && l.asset === a.asset);
      if (b === undefined) continue;
      take(a);
      take(b);
      joinOutputs.push(next);
      mint(a.asset, a.value + b.value, new Set([...a.sources, ...b.sources]));
    } else if (roll < 0.72) {
      const taker = pick(live);
      const maker = live.find((l) => l !== taker && l.asset !== taker.asset);
      if (maker === undefined) continue;
      take(taker);
      take(maker);
      const give = BigInt(Math.floor(rand() * Number(taker.value)));
      const get = BigInt(Math.floor(rand() * Number(maker.value)));
      mint(maker.asset, get, maker.sources);
      mint(taker.asset, taker.value - give, taker.sources);
      mint(taker.asset, give, taker.sources);
      mint(maker.asset, maker.value - get, maker.sources);
    } else {
      const n = pick(live);
      take(n);
      const value = BigInt(1 + Math.floor(rand() * Number(n.value)));
      const trace: PublicTrace = {
        deposits,
        joinOutputs,
        headLeafCount: next,
      };
      const rootLeafCount =
        n.leafIndex + 1 + Math.floor(rand() * (next - n.leafIndex - 1));
      const survivors = new Set(
        candidateDeposits(
          trace,
          { assetId: n.asset, value },
          rootLeafCount,
        ).map((d) => d.leafIndex),
      );
      for (const src of n.sources) {
        if (!survivors.has(src)) {
          throw new Error(
            `seed ${seed} step ${s}: source deposit ${src} of leaf ${n.leafIndex} was pruned`,
          );
        }
      }
      withdraws += 1;
      pruned +=
        deposits.filter((d) => d.leafIndex < rootLeafCount).length -
        survivors.size;
      mint(n.asset, n.value - value, n.sources);
    }
  }
  return { withdraws, pruned };
}

describe("privacy meter soundness", () => {
  it("never prunes a deposit that funded the exit, over 300 random histories", () => {
    let withdraws = 0;
    let pruned = 0;
    for (let seed = 1; seed <= 300; seed++) {
      const r = playHistory(seed, 120);
      withdraws += r.withdraws;
      pruned += r.pruned;
    }
    expect(withdraws).toBeGreaterThan(5_000);
    expect(pruned).toBeGreaterThan(0);
  });
});
