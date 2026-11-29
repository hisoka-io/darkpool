import { Point } from "@zk-kit/baby-jubjub";
import { assertBjjSubgroupPoint } from "./keys.js";

export const COMPLIANCE_INITIAL_VERSION = 1;

/**
 * The compliance key history a scanner needs to open its own notes.
 *
 * A note binds its content key to the compliance key it was minted against, the current key or, inside a rotation
 * overlap, the previous one (`cek = (eph * C).x`), and `rotateComplianceKey` changes that key without touching any existing note.
 * So a wallet holding only the latest key derives the wrong `cek` for every older note, the leaf check
 * fails, and the balance silently shrinks. The chain keeps only the current key in storage; the history
 * lives in the `ComplianceKeyRotated` log, which is public.
 */
export interface ComplianceKeyEpoch {
  /** The on-chain version this key was assigned; 1 is the key set at initialization. */
  readonly version: number;
  readonly pk: Point<bigint>;
  /**
   * Block at which this version became current. Optional because a caller may know the ORDER of
   * rotations without knowing where they landed; ordering alone is enough to stay correct, and a block
   * only makes the first attempt more likely to be the right one.
   */
  readonly fromBlock?: number;
}

/**
 * Shape of one `ComplianceKeyRotated` log, as the scanner needs it. `initialize` emits the first one,
 * `(0, 1, genesis x, genesis y)`; every later one is a `rotateComplianceKey`.
 */
export interface ComplianceKeyRotation {
  readonly oldVersion: number;
  readonly newVersion: number;
  readonly newX: bigint;
  readonly newY: bigint;
  readonly blockNumber?: number;
}

export class ComplianceKeyError extends Error {
  constructor(
    readonly reason:
      | "EMPTY_RING"
      | "DUPLICATE_VERSION"
      | "INVALID_VERSION_SEQUENCE"
      | "CURRENT_KEY_MISMATCH"
      | "INCOMPLETE_HISTORY"
      | "INVALID_KEY",
    message: string,
  ) {
    super(message);
    this.name = "ComplianceKeyError";
  }
}

/**
 * An ordered set of compliance key versions, newest last.
 *
 * Scanners try every version rather than guessing one. The cost is one ECDH per extra version on notes
 * that miss, and the alternative is a wallet that under-reports its balance with no error.
 */
export class ComplianceKeyRing {
  private readonly ordered: readonly ComplianceKeyEpoch[];

  private constructor(epochs: readonly ComplianceKeyEpoch[]) {
    if (epochs.length === 0) {
      throw new ComplianceKeyError(
        "EMPTY_RING",
        "a compliance key ring needs at least one key; a scanner with no key can open nothing",
      );
    }
    const seen = new Set<number>();
    for (const e of epochs) {
      if (seen.has(e.version)) {
        throw new ComplianceKeyError(
          "DUPLICATE_VERSION",
          `compliance key version ${e.version} appears twice; versions are unique on chain, so the caller merged two histories`,
        );
      }
      seen.add(e.version);
    }
    this.ordered = Object.freeze(
      [...epochs]
        .sort((a, b) => a.version - b.version)
        .map((epoch) =>
          Object.freeze({
            ...epoch,
            pk: Object.freeze([epoch.pk[0], epoch.pk[1]]) as Point<bigint>,
          }),
        ),
    );
  }

  /** A wallet that has never seen a rotation. Equivalent to the old single-key behaviour. */
  static of(pk: Point<bigint>, fromBlock?: number): ComplianceKeyRing {
    return new ComplianceKeyRing([
      {
        version: COMPLIANCE_INITIAL_VERSION,
        pk,
        ...(fromBlock !== undefined ? { fromBlock } : {}),
      },
    ]);
  }

  static from(epochs: readonly ComplianceKeyEpoch[]): ComplianceKeyRing {
    return new ComplianceKeyRing(epochs);
  }

  /**
   * Build from the genesis key plus the `ComplianceKeyRotated` logs read off the pool, in log order. The
   * log may start with the initialization event `(0 -> 1)`; it must then carry `genesis`, and its block
   * stands in for an omitted `genesisBlock`.
   */
  static fromRotations(
    genesis: Point<bigint>,
    rotations: readonly ComplianceKeyRotation[],
    genesisBlock?: number,
  ): ComplianceKeyRing {
    const init = splitInitialization(genesis, rotations, genesisBlock);
    assertInitializationBlock(init.genesisBlock);
    const epochs: ComplianceKeyEpoch[] = [
      {
        version: COMPLIANCE_INITIAL_VERSION,
        pk: genesis,
        ...(init.genesisBlock !== undefined
          ? { fromBlock: init.genesisBlock }
          : {}),
      },
    ];
    let expectedOld = COMPLIANCE_INITIAL_VERSION;
    for (const r of init.rotations) {
      if (r.oldVersion !== expectedOld || r.newVersion !== expectedOld + 1) {
        throw new ComplianceKeyError(
          "INVALID_VERSION_SEQUENCE",
          `compliance version sequence expected ${expectedOld}->${expectedOld + 1}, got ${r.oldVersion}->${r.newVersion}`,
        );
      }
      epochs.push({
        version: r.newVersion,
        pk: [r.newX, r.newY] as Point<bigint>,
        ...(r.blockNumber !== undefined ? { fromBlock: r.blockNumber } : {}),
      });
      expectedOld = r.newVersion;
    }
    return new ComplianceKeyRing(epochs);
  }

  /** Accepts either a bare key (the common single-version case) or a ring, so callers need not branch. */
  static coerce(source: Point<bigint> | ComplianceKeyRing): ComplianceKeyRing {
    return source instanceof ComplianceKeyRing
      ? source
      : ComplianceKeyRing.of(source);
  }

  get epochs(): readonly ComplianceKeyEpoch[] {
    return this.ordered;
  }

  /** The key a NEW note should be minted against; after a rotation the pool also accepts the previous key until its overlap ends. */
  get current(): Point<bigint> {
    return this.ordered[this.ordered.length - 1]!.pk;
  }

  get currentVersion(): number {
    return this.ordered[this.ordered.length - 1]!.version;
  }

  /**
   * Every version, ordered by how likely it is to open a note seen at `blockNumber`: the epoch covering
   * that block first, then the rest newest-first. The full set is always returned, because a caller that
   * learned rotations from a partial log range has approximate blocks, and a missed note is worse than
   * a second ECDH.
   */
  candidatesFor(blockNumber?: number): readonly ComplianceKeyEpoch[] {
    const newestFirst = [...this.ordered].reverse();
    if (blockNumber === undefined) return newestFirst;

    const covering = newestFirst.find(
      (e) => e.fromBlock !== undefined && e.fromBlock <= blockNumber,
    );
    if (covering === undefined) return newestFirst;
    return [covering, ...newestFirst.filter((e) => e !== covering)];
  }
}

/**
 * Consumes a leading initialization event `(0 -> 1)`. It is accepted only as the first log and only when it
 * carries the genesis key and agrees with any `genesisBlock` given; a version-0 log anywhere else, or one
 * naming a different key, fails the sequence check exactly as an unknown rotation does.
 */
function splitInitialization(
  genesis: Point<bigint>,
  rotations: readonly ComplianceKeyRotation[],
  genesisBlock: number | undefined,
): {
  readonly rotations: readonly ComplianceKeyRotation[];
  readonly genesisBlock: number | undefined;
} {
  const first = rotations[0];
  if (first === undefined || first.oldVersion !== 0) {
    return { rotations, genesisBlock };
  }
  if (first.newVersion !== COMPLIANCE_INITIAL_VERSION) {
    throw new ComplianceKeyError(
      "INVALID_VERSION_SEQUENCE",
      `the initialization event ComplianceKeyRotated(0, ${first.newVersion}) must set version ${COMPLIANCE_INITIAL_VERSION}`,
    );
  }
  if (first.newX !== genesis[0] || first.newY !== genesis[1]) {
    throw new ComplianceKeyError(
      "INVALID_VERSION_SEQUENCE",
      "the initialization event ComplianceKeyRotated(0, 1) carries a key other than the configured genesis key; the genesis key or the pool address is wrong",
    );
  }
  if (
    first.blockNumber !== undefined &&
    genesisBlock !== undefined &&
    first.blockNumber !== genesisBlock
  ) {
    throw new ComplianceKeyError(
      "INVALID_VERSION_SEQUENCE",
      `the initialization event is at block ${first.blockNumber}, but the genesis block given is ${genesisBlock}`,
    );
  }
  return {
    rotations: rotations.slice(1),
    genesisBlock: genesisBlock ?? first.blockNumber,
  };
}

function assertInitializationBlock(block: number | undefined): void {
  if (block !== undefined && (!Number.isSafeInteger(block) || block < 0)) {
    throw new ComplianceKeyError(
      "INVALID_VERSION_SEQUENCE",
      `compliance initialization block ${block} is not a block number`,
    );
  }
}

/** Trusted application/Raven history, validated for internal sequence and current-key consistency. */
export interface CompleteComplianceHistory {
  readonly ring: ComplianceKeyRing;
  readonly currentPk: Point<bigint>;
  readonly currentVersion: number;
}

const completeHistories = new WeakSet<object>();

function samePoint(left: Point<bigint>, right: Point<bigint>): boolean {
  return left[0] === right[0] && left[1] === right[1];
}

function assertVersion(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < COMPLIANCE_INITIAL_VERSION) {
    throw new ComplianceKeyError(
      "INVALID_VERSION_SEQUENCE",
      `${label} must be an integer at or above ${COMPLIANCE_INITIAL_VERSION}, got ${value}`,
    );
  }
}

/**
 * `rotations` is the pool's `ComplianceKeyRotated` log in order, with or without the leading
 * initialization event `(0 -> 1)`; when present it must carry `genesisPk`.
 */
// The pool checks a rotated key only for being on the curve. A key outside the prime-order subgroup fails
// every circuit's compliance check: a wallet must never mint to it, and no note can exist under it.
function assertComplianceKey(pk: Point<bigint>, which: string): void {
  try {
    assertBjjSubgroupPoint(pk, `compliance key ${which}`);
  } catch (e) {
    throw new ComplianceKeyError(
      "INVALID_KEY",
      e instanceof Error ? e.message : String(e),
    );
  }
}

function inComplianceSubgroup(pk: Point<bigint>): boolean {
  try {
    assertBjjSubgroupPoint(pk, "compliance key");
    return true;
  } catch {
    return false;
  }
}

export function completeComplianceHistory(input: {
  readonly genesisPk: Point<bigint>;
  readonly rotations: readonly ComplianceKeyRotation[];
  readonly currentPk: Point<bigint>;
  readonly currentVersion: number;
}): CompleteComplianceHistory {
  assertVersion(input.currentVersion, "current compliance version");
  assertComplianceKey(input.currentPk, "current");
  const init = splitInitialization(input.genesisPk, input.rotations, undefined);
  assertInitializationBlock(init.genesisBlock);
  let previousBlock = init.genesisBlock ?? -1;
  const epochs: ComplianceKeyEpoch[] = [
    {
      version: COMPLIANCE_INITIAL_VERSION,
      pk: input.genesisPk,
      ...(init.genesisBlock === undefined
        ? {}
        : { fromBlock: init.genesisBlock }),
    },
  ];
  let expectedOld = COMPLIANCE_INITIAL_VERSION;
  for (const rotation of init.rotations) {
    assertVersion(rotation.oldVersion, "rotation oldVersion");
    assertVersion(rotation.newVersion, "rotation newVersion");
    if (
      rotation.oldVersion !== expectedOld ||
      rotation.newVersion !== expectedOld + 1
    ) {
      throw new ComplianceKeyError(
        "INVALID_VERSION_SEQUENCE",
        `compliance version sequence expected ${expectedOld}->${expectedOld + 1}, got ${rotation.oldVersion}->${rotation.newVersion}`,
      );
    }
    if (rotation.blockNumber !== undefined) {
      if (
        !Number.isSafeInteger(rotation.blockNumber) ||
        rotation.blockNumber < 0 ||
        rotation.blockNumber < previousBlock
      ) {
        throw new ComplianceKeyError(
          "INVALID_VERSION_SEQUENCE",
          `compliance rotation block ${rotation.blockNumber} is out of order after ${previousBlock}`,
        );
      }
      previousBlock = rotation.blockNumber;
    }
    epochs.push({
      version: rotation.newVersion,
      pk: [rotation.newX, rotation.newY],
      ...(rotation.blockNumber === undefined
        ? {}
        : { fromBlock: rotation.blockNumber }),
    });
    expectedOld = rotation.newVersion;
  }
  if (expectedOld !== input.currentVersion) {
    throw new ComplianceKeyError(
      "INCOMPLETE_HISTORY",
      `compliance history ends at version ${expectedOld}, current chain version is ${input.currentVersion}`,
    );
  }
  const latest = epochs[epochs.length - 1];
  if (!samePoint(latest.pk, input.currentPk)) {
    throw new ComplianceKeyError(
      "CURRENT_KEY_MISMATCH",
      `compliance history current key does not match chain version ${input.currentVersion}`,
    );
  }
  // A past version outside the subgroup holds no note, so it is left out of the ring instead of failing
  // the history: one mistaken rotation, later corrected, must not stop every wallet from syncing and exiting.
  const history = Object.freeze({
    ring: ComplianceKeyRing.from(
      epochs.filter((e) => inComplianceSubgroup(e.pk)),
    ),
    currentPk: Object.freeze([
      input.currentPk[0],
      input.currentPk[1],
    ]) as Point<bigint>,
    currentVersion: input.currentVersion,
  });
  completeHistories.add(history);
  return history;
}

export function assertCompleteComplianceHistory(
  history: CompleteComplianceHistory,
): void {
  if (!completeHistories.has(history)) {
    throw new ComplianceKeyError(
      "INCOMPLETE_HISTORY",
      "compliance history was not created from the trusted genesis, contiguous rotations, and configured current key",
    );
  }
}
