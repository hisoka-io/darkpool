import { describe, expect, it } from "vitest";
import {
  candidateSources,
  meterExit,
  oneTwoFive,
  PrivacyMeterError,
  significantDigits,
  type ExitIntent,
  type MeterPolicy,
  type PublicTrace,
  type TraceClaim,
  type TraceDeposit,
} from "../../experimental/privacyMeter.js";

const USDC = "0x00000000000000000000000000000000000000a1";
const WETH = "0x00000000000000000000000000000000000000b2";
const DAI = "0x00000000000000000000000000000000000000c3";
const ASSETS = [USDC, WETH, DAI];

const addr = (n: number): string => `0x${n.toString(16).padStart(40, "0")}`;
const ME = addr(0xfeed);
const FRESH = addr(0xf00d);
const ADAPTOR = addr(0xada);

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
    trace: {
      deposits,
      claims: [],
      joinOutputs: [],
      adaptors: [ADAPTOR],
      headLeafCount: 18,
    },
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

const TRACE_INVALID_RE = /TRACE_INVALID/;

const codes = (r: ReturnType<typeof meterExit>): string[] =>
  r.findings.map((f) => f.code);

describe("privacy meter findings", () => {
  it("rates a fresh-root, round-amount exit to a fresh address in a busy pool as strong", () => {
    const { trace, own } = busyPool();
    const r = meterExit(trace, own, exit(), POLICY);
    expect(r.findings).toEqual([]);
    expect(r.rating).toBe("strong");
    expect(r.atRoot).toEqual({
      baselineSources: 17,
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
      baselineSources: 19,
      baselineDepositors: 19,
      assetDepositors: 18,
      depositors: 17,
    });
  });

  it("keeps a small deposit once a join follows it, never a deposit of another asset", () => {
    const { trace, own } = busyPool();
    const mixed: PublicTrace = {
      ...trace,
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
      candidateSources(mixed, { assetId: USDC, value: 500n }, 25).deposits.some(
        (d) => d.assetId === WETH,
      ),
    ).toBe(false);
  });

  it("counts a join only when it lands after the deposit and before the root", () => {
    const { trace } = busyPool();
    const small = deposit(18, USDC, 10n, addr(18));
    const at = (joinOutputs: number[], root: number): boolean =>
      candidateSources(
        {
          ...trace,
          deposits: [...trace.deposits, small],
          joinOutputs,
          headLeafCount: 30,
        },
        { assetId: USDC, value: 500n },
        root,
      ).deposits.includes(small);
    expect(at([20], 21)).toBe(true);
    expect(at([20], 20)).toBe(false);
    expect(at([25], 21)).toBe(false);
    expect(at([18], 21)).toBe(false);
  });

  it("traces an adaptor claim back to the deposits of the asset its withdraw spent", () => {
    const { trace, own } = busyPool();
    const claim: TraceClaim = {
      leafIndex: 20,
      assetId: WETH,
      value: 3n,
      funder: ADAPTOR,
      conversion: { assetIn: USDC, valueIn: 900n, rootLeafCount: 18 },
    };
    const swapped: PublicTrace = {
      ...trace,
      claims: [claim],
      headLeafCount: 21,
    };
    const found = candidateSources(swapped, { assetId: WETH, value: 2n }, 21);
    expect(found.claims).toEqual([]);
    expect(found.deposits.map((d) => d.leafIndex)).toEqual(
      [...Array(12).keys(), 13, 14, 15, 16].map((i) => i + 1),
    );
    const r = meterExit(
      swapped,
      own,
      exit({ assetId: WETH, value: 2n, rootLeafCount: 21, recipient: ADAPTOR }),
      POLICY,
    );
    expect(codes(r)).not.toContain("RECIPIENT_HAS_DEPOSITED");
    expect(r.atRoot.depositors).toBe(16);
  });

  it("counts a public memo's funder as a source and as a deposited recipient", () => {
    const { trace, own } = busyPool();
    const funder = addr(0xbeef);
    const claim: TraceClaim = {
      leafIndex: 18,
      assetId: USDC,
      value: 600n,
      funder,
    };
    const withMemo: PublicTrace = {
      ...trace,
      claims: [claim],
      headLeafCount: 19,
    };
    const r = meterExit(withMemo, own, exit({ rootLeafCount: 19 }), POLICY);
    expect(r.atRoot.depositors).toBe(18);
    expect(
      codes(
        meterExit(
          withMemo,
          own,
          exit({ rootLeafCount: 19, recipient: funder }),
          POLICY,
        ),
      ),
    ).toContain("RECIPIENT_HAS_DEPOSITED");
  });

  it("does not count later deposits from the wallet's own address as crowd", () => {
    const { trace, own } = busyPool();
    const later = [14, 15, 16, 17].map((i) => deposit(i, USDC, 1_000n, ME));
    const mine: PublicTrace = {
      ...trace,
      deposits: [...trace.deposits.filter((d) => d.leafIndex < 14), ...later],
    };
    const r = meterExit(mine, own, exit(), POLICY);
    expect(
      r.findings.find((f) => f.code === "RECENT_OWN_DEPOSIT")?.detail.crowd,
    ).toBe("0");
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
      claims: [],
      joinOutputs: [],
      adaptors: [],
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

  it("refuses an address that is not lowercase hex instead of missing a linker", () => {
    const { trace, own } = busyPool();
    const checksummed = `0x${"AbCd".repeat(10)}`;
    expect(() =>
      meterExit(trace, own, exit({ recipient: checksummed }), POLICY),
    ).toThrow(/INTENT_INVALID: exit recipient/);
    const bad: PublicTrace = {
      ...trace,
      deposits: [deposit(1, USDC, 1n, checksummed)],
    };
    expect(() => meterExit(bad, own, exit(), POLICY)).toThrow(/TRACE_INVALID/);
  });

  it("refuses an adaptor claim without its conversion, and a conversion from a stranger", () => {
    const { trace, own } = busyPool();
    const base: TraceClaim = {
      leafIndex: 18,
      assetId: WETH,
      value: 1n,
      funder: ADAPTOR,
    };
    const missing: PublicTrace = {
      ...trace,
      claims: [base],
      headLeafCount: 19,
    };
    expect(() => meterExit(missing, own, exit(), POLICY)).toThrow(
      /conversion must be recorded exactly when the funder is an adaptor/,
    );
    const stranger: PublicTrace = {
      ...trace,
      claims: [
        {
          ...base,
          funder: addr(9),
          conversion: { assetIn: USDC, valueIn: 1n, rootLeafCount: 18 },
        },
      ],
      headLeafCount: 19,
    };
    expect(() => meterExit(stranger, own, exit(), POLICY)).toThrow(
      TRACE_INVALID_RE,
    );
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
  /** Leaf indices of every deposit or non-adaptor claim whose value reached this note. */
  readonly sources: ReadonlySet<number>;
}

interface Checked {
  readonly withdraws: number;
  readonly adaptorClaims: number;
  readonly pruned: number;
}

/**
 * Plays a random pool history and checks, at every withdraw, that every source whose value reached the spent
 * note survives the meter's pruning at that root. Shapes: deposit; public memo claimed by its funder's payee;
 * 1-in-2-out transfer; 2-in-1-out join; a 2-in-2-out settlement module that merges and re-splits (listed as a
 * join); a Kage swap (two parties, distinct assets, each output from one input, not listed); 1-in withdraw with
 * change; and an adaptor round trip (withdraw of one asset, a claim of another funded by the adaptor, whose value
 * truly descends from the withdrawn note across assets). The simulator tracks true provenance; only the public
 * trace reaches the meter.
 */
function playHistory(seed: number, steps: number): Checked {
  const rand = rng(seed);
  const pick = <T>(xs: readonly T[]): T =>
    xs[Math.floor(rand() * xs.length)] as T;
  const deposits: TraceDeposit[] = [];
  const claims: TraceClaim[] = [];
  const joinOutputs: number[] = [];
  let live: Live[] = [];
  let next = 1;
  let withdraws = 0;
  let adaptorClaims = 0;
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
  const trace = (): PublicTrace => ({
    deposits,
    claims,
    joinOutputs,
    adaptors: [ADAPTOR],
    headLeafCount: next,
  });
  const withdraw = (n: Live): { value: bigint; rootLeafCount: number } => {
    take(n);
    const value = BigInt(1 + Math.floor(rand() * Number(n.value)));
    const rootLeafCount =
      n.leafIndex + 1 + Math.floor(rand() * (next - n.leafIndex - 1));
    const found = candidateSources(
      trace(),
      { assetId: n.asset, value },
      rootLeafCount,
    );
    const survivors = new Set([
      ...found.deposits.map((d) => d.leafIndex),
      ...found.claims.map((c) => c.leafIndex),
    ]);
    for (const src of n.sources) {
      if (!survivors.has(src)) {
        throw new Error(
          `seed ${seed}: source ${src} of leaf ${n.leafIndex} was pruned`,
        );
      }
    }
    withdraws += 1;
    pruned +=
      deposits.filter((d) => d.leafIndex < rootLeafCount).length +
      claims.filter(
        (c) => c.leafIndex < rootLeafCount && c.conversion === undefined,
      ).length -
      survivors.size;
    mint(n.asset, n.value - value, n.sources);
    return { value, rootLeafCount };
  };

  for (let s = 0; s < steps; s++) {
    const roll = rand();
    if (live.length < 2 || roll < 0.25) {
      const asset = pick(ASSETS);
      const value = BigInt(1 + Math.floor(rand() * 1_000));
      deposits.push(
        deposit(next, asset, value, addr(1 + Math.floor(rand() * 25))),
      );
      mint(asset, value, new Set([next]));
    } else if (roll < 0.3) {
      const asset = pick(ASSETS);
      const value = BigInt(1 + Math.floor(rand() * 1_000));
      claims.push({
        leafIndex: next,
        assetId: asset,
        value,
        funder: addr(100 + Math.floor(rand() * 25)),
      });
      mint(asset, value, new Set([next]));
    } else if (roll < 0.45) {
      const n = pick(live);
      take(n);
      const out = BigInt(Math.floor(rand() * Number(n.value)));
      mint(n.asset, out, n.sources);
      mint(n.asset, n.value - out, n.sources);
    } else if (roll < 0.55) {
      const a = pick(live);
      const b = live.find((l) => l !== a && l.asset === a.asset);
      if (b === undefined) continue;
      take(a);
      take(b);
      joinOutputs.push(next);
      mint(a.asset, a.value + b.value, new Set([...a.sources, ...b.sources]));
    } else if (roll < 0.6) {
      const a = pick(live);
      const b = live.find((l) => l !== a && l.asset === a.asset);
      if (b === undefined) continue;
      take(a);
      take(b);
      const total = a.value + b.value;
      const first = BigInt(Math.floor(rand() * Number(total)));
      const merged = new Set([...a.sources, ...b.sources]);
      joinOutputs.push(next, next + 1);
      mint(a.asset, first, merged);
      mint(a.asset, total - first, merged);
    } else if (roll < 0.66) {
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
    } else if (roll < 0.76) {
      const n = pick(live);
      const { value, rootLeafCount } = withdraw(n);
      const assetOut = pick(ASSETS.filter((a) => a !== n.asset));
      const out = BigInt(1 + Math.floor(rand() * 1_000));
      claims.push({
        leafIndex: next,
        assetId: assetOut,
        value: out,
        funder: ADAPTOR,
        conversion: { assetIn: n.asset, valueIn: value, rootLeafCount },
      });
      adaptorClaims += 1;
      mint(assetOut, out, n.sources);
    } else {
      withdraw(pick(live));
    }
  }
  return { withdraws, adaptorClaims, pruned };
}

describe("privacy meter soundness", () => {
  it("never prunes a source that funded the exit, over 300 random histories with adaptor round trips", () => {
    let withdraws = 0;
    let adaptorClaims = 0;
    let pruned = 0;
    for (let seed = 1; seed <= 300; seed++) {
      const r = playHistory(seed, 120);
      withdraws += r.withdraws;
      adaptorClaims += r.adaptorClaims;
      pruned += r.pruned;
    }
    expect(withdraws).toBeGreaterThan(5_000);
    expect(adaptorClaims).toBeGreaterThan(1_000);
    expect(pruned).toBeGreaterThan(0);
  });
});
