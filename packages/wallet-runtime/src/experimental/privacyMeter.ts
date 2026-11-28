import type { ConfirmationPolicy } from "../config.js";

/**
 * Pre-flight privacy meter for an exit (withdraw, or an adaptor action that publishes asset and value).
 *
 * The anonymity set follows the non-heuristic pipeline of Guo, Chaliasos, Feng and Xu, "The Anonymity Gap"
 * (arXiv 2608.22987): the temporal baseline is every deposit in the tree at the proof's root, then public
 * constraints prune it. Here the constraints are Howl's: the exit names its asset and value, value of an asset
 * only ever comes from deposits of that asset (a private swap moves value between owners, it never converts it),
 * and a join is the only action that adds two notes' values. A pruned deposit is one that provably cannot fund
 * the exit, so the true source always survives. The set is counted in distinct depositor addresses, as the paper
 * does. It is a ceiling: an analyst that also solves the value flow across earlier exits can prune further.
 *
 * The linkers are wallet-local: they read the wallet's own deposits, which never leave the device.
 */

export interface TraceDeposit {
  readonly leafIndex: number;
  /** Lowercase 0x address. */
  readonly assetId: string;
  readonly value: bigint;
  /** Lowercase 0x address that funded the deposit. */
  readonly depositor: string;
  /** Chain seconds. */
  readonly timestamp: bigint;
}

/** The public pool trace the meter needs. Every list ascends by leaf index. */
export interface PublicTrace {
  readonly deposits: readonly TraceDeposit[];
  /** Output leaf of every join (standard or multisig): the only action that adds two notes' values. */
  readonly joinOutputs: readonly number[];
  /** Leaf count at the pool's newest root. */
  readonly headLeafCount: number;
}

export interface ExitIntent {
  readonly assetId: string;
  readonly value: bigint;
  /** Lowercase 0x address the value leaves to. */
  readonly recipient: string;
  /** Leaf count at the root the proof will use. */
  readonly rootLeafCount: number;
}

export interface MeterPolicy {
  /** A set below this many depositors is reported as small. */
  readonly minDepositors: number;
  /** Other depositors of the asset that must follow the wallet's newest own deposit before an exit. */
  readonly minCrowdSinceOwnDeposit: number;
  /** An exit value with more significant decimal digits than this is an amount fingerprint. */
  readonly maxSignificantDigits: number;
}

export type FindingCode =
  | "RECIPIENT_HAS_DEPOSITED"
  | "AMOUNT_MATCHES_OWN_DEPOSIT"
  | "SMALL_SET"
  | "RECENT_OWN_DEPOSIT"
  | "STALE_ROOT"
  | "AMOUNT_FINGERPRINT";

export interface Finding {
  readonly code: FindingCode;
  readonly severity: "severe" | "warn";
  readonly detail: Readonly<Record<string, string>>;
  /** What the user can do about it. */
  readonly fix: string;
}

export interface SetEstimate {
  /** Deposits in the tree at the root (the temporal baseline), and their depositors. */
  readonly baselineDeposits: number;
  readonly baselineDepositors: number;
  /** After the asset rule. */
  readonly assetDepositors: number;
  /** After the value rule: the anonymity set. */
  readonly depositors: number;
}

export interface MeterReport {
  readonly rating: "strong" | "fair" | "weak";
  readonly atRoot: SetEstimate;
  readonly atHead: SetEstimate;
  readonly findings: readonly Finding[];
}

export class PrivacyMeterError extends Error {
  constructor(
    readonly code: "TRACE_INVALID" | "INTENT_INVALID" | "POLICY_INVALID",
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "PrivacyMeterError";
  }
}

function ascending(list: readonly number[], what: string): void {
  for (let i = 1; i < list.length; i++) {
    if ((list[i] ?? 0) <= (list[i - 1] ?? 0)) {
      throw new PrivacyMeterError(
        "TRACE_INVALID",
        `${what} must ascend strictly by leaf index (position ${i})`,
      );
    }
  }
}

/** True when some leaf in `sorted` lies strictly between `after` and `before`. */
function anyBetween(
  sorted: readonly number[],
  after: number,
  before: number,
): boolean {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if ((sorted[mid] ?? 0) <= after) lo = mid + 1;
    else hi = mid;
  }
  return lo < sorted.length && (sorted[lo] ?? 0) < before;
}

type ExitShape = Pick<ExitIntent, "assetId" | "value">;

function assetRule(intent: ExitShape) {
  return (d: TraceDeposit): boolean => d.assetId === intent.assetId;
}

function valueRule(trace: PublicTrace, intent: ExitShape, leafCount: number) {
  return (d: TraceDeposit): boolean =>
    d.value >= intent.value ||
    anyBetween(trace.joinOutputs, d.leafIndex, leafCount);
}

/** Deposits that can fund `intent` at a root over the first `leafCount` leaves, under the public rules only. */
export function candidateDeposits(
  trace: PublicTrace,
  intent: ExitShape,
  leafCount: number,
): TraceDeposit[] {
  const asset = assetRule(intent);
  const value = valueRule(trace, intent, leafCount);
  return trace.deposits.filter(
    (d) => d.leafIndex < leafCount && asset(d) && value(d),
  );
}

export function estimateSet(
  trace: PublicTrace,
  intent: ExitShape,
  leafCount: number,
): SetEstimate {
  const baseline = trace.deposits.filter((d) => d.leafIndex < leafCount);
  const assetOk = baseline.filter(assetRule(intent));
  const valueOk = candidateDeposits(trace, intent, leafCount);
  const depositors = (ds: readonly TraceDeposit[]): number =>
    new Set(ds.map((d) => d.depositor)).size;
  return {
    baselineDeposits: baseline.length,
    baselineDepositors: depositors(baseline),
    assetDepositors: depositors(assetOk),
    depositors: depositors(valueOk),
  };
}

export function significantDigits(value: bigint): number {
  if (value <= 0n) return 0;
  return value.toString().replace(/0+$/, "").length;
}

const ONE_TWO_FIVE: Readonly<Record<string, readonly bigint[]>> = {
  "0": [],
  "1": [1n],
  "2": [2n],
  "3": [2n, 1n],
  "4": [2n, 2n],
  "5": [5n],
  "6": [5n, 1n],
  "7": [5n, 2n],
  "8": [5n, 2n, 1n],
  "9": [5n, 2n, 2n],
};

/** `value` as 1-2-5 denominations (d * 10^k, d in {1, 2, 5}), largest first, as ZIP 318 prepares migrations. */
export function oneTwoFive(value: bigint): bigint[] {
  if (value <= 0n) return [];
  const digits = value.toString();
  const pieces: bigint[] = [];
  for (let i = 0; i < digits.length; i++) {
    const scale = 10n ** BigInt(digits.length - 1 - i);
    for (const d of ONE_TWO_FIVE[digits[i] ?? "0"] ?? [])
      pieces.push(d * scale);
  }
  return pieces;
}

function validate(
  trace: PublicTrace,
  intent: ExitIntent,
  policy: MeterPolicy,
): void {
  ascending(
    trace.deposits.map((d) => d.leafIndex),
    "deposits",
  );
  ascending(trace.joinOutputs, "joinOutputs");
  if (!Number.isSafeInteger(trace.headLeafCount) || trace.headLeafCount < 1) {
    throw new PrivacyMeterError(
      "TRACE_INVALID",
      `headLeafCount ${trace.headLeafCount} is not a positive integer`,
    );
  }
  if (intent.value <= 0n) {
    throw new PrivacyMeterError(
      "INTENT_INVALID",
      `exit value ${intent.value} must be positive`,
    );
  }
  if (
    !Number.isSafeInteger(intent.rootLeafCount) ||
    intent.rootLeafCount < 1 ||
    intent.rootLeafCount > trace.headLeafCount
  ) {
    throw new PrivacyMeterError(
      "INTENT_INVALID",
      `root leaf count ${intent.rootLeafCount} is outside [1, ${trace.headLeafCount}]`,
    );
  }
  for (const [name, v] of Object.entries(policy)) {
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 1) {
      throw new PrivacyMeterError(
        "POLICY_INVALID",
        `meter policy ${name} must be a positive integer (got ${String(v)})`,
      );
    }
  }
}

/** Scores one exit before it is proved. Pure: every input is explicit, nothing is read or sent. */
export function meterExit(
  trace: PublicTrace,
  own: readonly TraceDeposit[],
  intent: ExitIntent,
  policy: MeterPolicy,
): MeterReport {
  validate(trace, intent, policy);
  const atRoot = estimateSet(trace, intent, intent.rootLeafCount);
  const atHead = estimateSet(trace, intent, trace.headLeafCount);
  const findings: Finding[] = [];
  const ownDepositors = new Set(own.map((d) => d.depositor));

  if (
    ownDepositors.has(intent.recipient) ||
    trace.deposits.some((d) => d.depositor === intent.recipient)
  ) {
    findings.push({
      code: "RECIPIENT_HAS_DEPOSITED",
      severity: "severe",
      detail: { recipient: intent.recipient },
      fix: "send the exit to an address that has never deposited to the pool",
    });
  }
  const sameAssetOwn = own.filter((d) => d.assetId === intent.assetId);
  const twin = sameAssetOwn.find((d) => d.value === intent.value);
  if (twin !== undefined) {
    findings.push({
      code: "AMOUNT_MATCHES_OWN_DEPOSIT",
      severity: "severe",
      detail: {
        leafIndex: String(twin.leafIndex),
        value: intent.value.toString(),
      },
      fix: "exit a different amount than you deposited, or split it into 1-2-5 pieces sent at different times",
    });
  }
  if (atRoot.depositors < policy.minDepositors) {
    findings.push({
      code: "SMALL_SET",
      severity: "severe",
      detail: {
        depositors: String(atRoot.depositors),
        minimum: String(policy.minDepositors),
      },
      fix: "wait until more people have deposited this asset, or exit a smaller amount",
    });
  }
  const newest = sameAssetOwn.reduce<TraceDeposit | null>(
    (best, d) => (best === null || d.leafIndex > best.leafIndex ? d : best),
    null,
  );
  if (newest !== null) {
    const crowd = new Set(
      trace.deposits
        .filter(
          (d) =>
            d.assetId === intent.assetId &&
            d.leafIndex > newest.leafIndex &&
            d.leafIndex < intent.rootLeafCount &&
            !ownDepositors.has(d.depositor),
        )
        .map((d) => d.depositor),
    ).size;
    if (crowd < policy.minCrowdSinceOwnDeposit) {
      findings.push({
        code: "RECENT_OWN_DEPOSIT",
        severity: "warn",
        detail: {
          crowd: String(crowd),
          minimum: String(policy.minCrowdSinceOwnDeposit),
        },
        fix: "wait until more people have deposited this asset since your own deposit",
      });
    }
  }
  if (atRoot.depositors < atHead.depositors) {
    findings.push({
      code: "STALE_ROOT",
      severity: "warn",
      detail: {
        rootLeafCount: String(intent.rootLeafCount),
        headLeafCount: String(trace.headLeafCount),
        lostDepositors: String(atHead.depositors - atRoot.depositors),
      },
      fix: "prove against the newest root",
    });
  }
  const digits = significantDigits(intent.value);
  if (digits > policy.maxSignificantDigits) {
    findings.push({
      code: "AMOUNT_FINGERPRINT",
      severity: "warn",
      detail: {
        significantDigits: String(digits),
        pieces: String(oneTwoFive(intent.value).length),
      },
      fix: "round the amount, or exit it as 1-2-5 pieces at different times",
    });
  }

  const rating = findings.some((f) => f.severity === "severe")
    ? "weak"
    : findings.length > 0
      ? "fair"
      : "strong";
  return { rating, atRoot, atHead, findings };
}

export interface RootPolicy {
  /** The everyday pin: the newest root at the chain's spendable depth. */
  readonly everyday: ConfirmationPolicy;
  /** Exits at or above `largeExit[asset]` pin a finalized root instead. */
  readonly largeExit: ReadonlyMap<string, bigint>;
}

/**
 * The pin for one exit: the newest root by default, a finalized root for a large exit, where a reorg that drops
 * the root would cost the most. An asset with no threshold is treated as large, so it fails toward finality.
 */
export function rootPolicyFor(
  assetId: string,
  value: bigint,
  policy: RootPolicy,
): ConfirmationPolicy {
  const threshold = policy.largeExit.get(assetId);
  if (threshold === undefined || value >= threshold)
    return { kind: "tag", tag: "finalized" };
  return policy.everyday;
}
