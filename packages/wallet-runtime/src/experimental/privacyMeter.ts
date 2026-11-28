/**
 * Pre-flight privacy meter for an exit (withdraw, or an adaptor action that publishes asset and value).
 *
 * The anonymity set follows the non-heuristic pipeline of Guo, Chaliasos, Feng and Xu, "The Anonymity Gap"
 * (arXiv 2608.22987): the temporal baseline is every value source in the tree at the proof's root, then public
 * constraints prune it. Howl's constraints: every circuit binds each output's asset to an input's asset (Kage
 * also requires the two swapped assets to differ), so value of an asset enters a note only through a deposit or
 * a public claim of that asset. The one public conversion is an adaptor action, a withdraw of one asset and a
 * public memo of another in the same transaction, which the trace records, so an adaptor claim's sources are
 * those of the adaptor's withdraw. A join, or a settlement module that spends two or more notes, is the only
 * action that adds two notes' values. A pruned source is one that provably cannot fund the exit, so the true
 * source survives whenever the trace is complete. The set is counted in distinct funder addresses, as the paper
 * does. It is a ceiling: an analyst that also solves value flow across earlier exits can prune further.
 *
 * The linkers are wallet-local: they read the wallet's own deposits, which never leave the device.
 */

const ADDRESS = /^0x[0-9a-f]{40}$/;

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

/** An adaptor's public conversion: the pool withdraw whose output the adaptor re-shielded as another asset. */
export interface TraceConversion {
  readonly assetIn: string;
  readonly valueIn: bigint;
  /** Leaf count at the root the adaptor's withdraw proved against. */
  readonly rootLeafCount: number;
}

/** A public memo (`publicTransfer`) claimed into a note (`publicClaim`). */
export interface TraceClaim {
  /** Leaf of the note the claim inserted. */
  readonly leafIndex: number;
  /** Lowercase 0x address. */
  readonly assetId: string;
  readonly value: bigint;
  /** Lowercase 0x address that sent the `publicTransfer`. */
  readonly funder: string;
  /** Present exactly when `funder` is one of the trace's adaptors. */
  readonly conversion?: TraceConversion;
}

/** The public pool trace the meter needs. Every list ascends by leaf index. */
export interface PublicTrace {
  readonly deposits: readonly TraceDeposit[];
  readonly claims: readonly TraceClaim[];
  /**
   * Output leaves of every action that can add two notes' values: standard and multisig joins, and every
   * settlement module that spends two or more notes, except Kage, whose circuit binds each output to one input.
   */
  readonly joinOutputs: readonly number[];
  /** Lowercase 0x addresses of the pool's adaptor contracts. */
  readonly adaptors: readonly string[];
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
  /** Deposits and non-adaptor claims in the tree at the root (the temporal baseline), and their funders. */
  readonly baselineSources: number;
  readonly baselineDepositors: number;
  /** Direct sources of the exit's asset, before the value rule. */
  readonly assetDepositors: number;
  /** After the value rule, with adaptor claims traced back through their conversions: the anonymity set. */
  readonly depositors: number;
}

export interface CandidateSources {
  readonly deposits: readonly TraceDeposit[];
  readonly claims: readonly TraceClaim[];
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

function collect(
  trace: PublicTrace,
  intent: ExitShape,
  leafCount: number,
  deposits: Set<TraceDeposit>,
  claims: Set<TraceClaim>,
  traced: Set<TraceClaim>,
): void {
  const funds = (leafIndex: number, assetId: string, value: bigint): boolean =>
    leafIndex < leafCount &&
    assetId === intent.assetId &&
    (value >= intent.value ||
      anyBetween(trace.joinOutputs, leafIndex, leafCount));
  for (const d of trace.deposits) {
    if (funds(d.leafIndex, d.assetId, d.value)) deposits.add(d);
  }
  for (const c of trace.claims) {
    if (!funds(c.leafIndex, c.assetId, c.value)) continue;
    if (c.conversion === undefined) {
      claims.add(c);
    } else if (!traced.has(c)) {
      traced.add(c);
      collect(
        trace,
        { assetId: c.conversion.assetIn, value: c.conversion.valueIn },
        c.conversion.rootLeafCount,
        deposits,
        claims,
        traced,
      );
    }
  }
}

/**
 * Sources that can fund `intent` at a root over the first `leafCount` leaves, under the public rules only. An
 * adaptor claim is replaced by the sources of the withdraw it converted, so a cross-asset source survives.
 */
export function candidateSources(
  trace: PublicTrace,
  intent: ExitShape,
  leafCount: number,
): CandidateSources {
  const deposits = new Set<TraceDeposit>();
  const claims = new Set<TraceClaim>();
  collect(trace, intent, leafCount, deposits, claims, new Set());
  const byLeaf = (a: { leafIndex: number }, b: { leafIndex: number }) =>
    a.leafIndex - b.leafIndex;
  return {
    deposits: [...deposits].sort(byLeaf),
    claims: [...claims].sort(byLeaf),
  };
}

export function estimateSet(
  trace: PublicTrace,
  intent: ExitShape,
  leafCount: number,
): SetEstimate {
  const deposits = trace.deposits.filter((d) => d.leafIndex < leafCount);
  const claims = trace.claims.filter(
    (c) => c.leafIndex < leafCount && c.conversion === undefined,
  );
  const funders = (
    ds: readonly TraceDeposit[],
    cs: readonly TraceClaim[],
  ): number =>
    new Set([...ds.map((d) => d.depositor), ...cs.map((c) => c.funder)]).size;
  const found = candidateSources(trace, intent, leafCount);
  return {
    baselineSources: deposits.length + claims.length,
    baselineDepositors: funders(deposits, claims),
    assetDepositors: funders(
      deposits.filter((d) => d.assetId === intent.assetId),
      claims.filter((c) => c.assetId === intent.assetId),
    ),
    depositors: funders(found.deposits, found.claims),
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

function address(
  value: string,
  what: string,
  code: "TRACE_INVALID" | "INTENT_INVALID",
): void {
  if (!ADDRESS.test(value)) {
    throw new PrivacyMeterError(
      code,
      `${what} ${value} must be a lowercase 0x address of 40 hex digits`,
    );
  }
}

function validate(
  trace: PublicTrace,
  own: readonly TraceDeposit[],
  intent: ExitIntent,
  policy: MeterPolicy,
): void {
  ascending(
    trace.deposits.map((d) => d.leafIndex),
    "deposits",
  );
  ascending(
    trace.claims.map((c) => c.leafIndex),
    "claims",
  );
  ascending(trace.joinOutputs, "joinOutputs");
  for (const a of trace.adaptors) address(a, "adaptor", "TRACE_INVALID");
  const adaptors = new Set(trace.adaptors);
  for (const d of [...trace.deposits, ...own]) {
    address(d.assetId, `deposit ${d.leafIndex} asset`, "TRACE_INVALID");
    address(d.depositor, `deposit ${d.leafIndex} depositor`, "TRACE_INVALID");
  }
  for (const c of trace.claims) {
    address(c.assetId, `claim ${c.leafIndex} asset`, "TRACE_INVALID");
    address(c.funder, `claim ${c.leafIndex} funder`, "TRACE_INVALID");
    if (adaptors.has(c.funder) !== (c.conversion !== undefined)) {
      throw new PrivacyMeterError(
        "TRACE_INVALID",
        `claim ${c.leafIndex}: a conversion must be recorded exactly when the funder is an adaptor`,
      );
    }
    if (c.conversion !== undefined) {
      address(
        c.conversion.assetIn,
        `claim ${c.leafIndex} conversion asset`,
        "TRACE_INVALID",
      );
      const r = c.conversion.rootLeafCount;
      if (!Number.isSafeInteger(r) || r < 1 || r > c.leafIndex) {
        throw new PrivacyMeterError(
          "TRACE_INVALID",
          `claim ${c.leafIndex}: conversion root leaf count ${r} is outside [1, ${c.leafIndex}]`,
        );
      }
    }
  }
  if (!Number.isSafeInteger(trace.headLeafCount) || trace.headLeafCount < 1) {
    throw new PrivacyMeterError(
      "TRACE_INVALID",
      `headLeafCount ${trace.headLeafCount} is not a positive integer`,
    );
  }
  address(intent.assetId, "exit asset", "INTENT_INVALID");
  address(intent.recipient, "exit recipient", "INTENT_INVALID");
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
  validate(trace, own, intent, policy);
  const atRoot = estimateSet(trace, intent, intent.rootLeafCount);
  const atHead = estimateSet(trace, intent, trace.headLeafCount);
  const findings: Finding[] = [];
  const ownDepositors = new Set(own.map((d) => d.depositor));

  if (
    !trace.adaptors.includes(intent.recipient) &&
    (ownDepositors.has(intent.recipient) ||
      trace.deposits.some((d) => d.depositor === intent.recipient) ||
      trace.claims.some((c) => c.funder === intent.recipient))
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
