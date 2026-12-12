import { MAX_REQUEST_LIFETIME } from "../keys/request.js";
import { assertRestorable, type IndexFamily } from "../keys/scan.js";

export class DepositLaneError extends Error {
  constructor(message: string) {
    super(`deposit lane: ${message}`);
    this.name = "DepositLaneError";
  }
}

/**
 * What a lane's counters are for: deposits, or a payee's postings for public payers. Each kind has its own lanes,
 * counters, restore scan and durable store, so postings a payer never pays hold back no deposit.
 */
export type LaneKind = "deposit" | "posting";

const FAMILIES: Record<LaneKind, { lane: IndexFamily; counter: IndexFamily }> =
  {
    deposit: { lane: "depositLane", counter: "depositCounter" },
    posting: { lane: "postingLane", counter: "postingCounter" },
  };

/** One lane's durable state: which kind of lane it is, the next counter never handed out, and the highest counter
 *  seen landed on chain. A lane refuses a stored state of the other kind. */
export interface DepositLaneState {
  readonly kind: LaneKind;
  readonly next: bigint;
  readonly landedHigh: bigint | null;
}

/**
 * Durable storage behind the deposit counters, injected so the package stays free of storage dependencies (PSS or a
 * device store supplies it). `compareAndSet` must be durable before it resolves true: a counter handed out before its
 * advance is stored could be handed out again after a crash, and two deposits under one counter publish one
 * `eph_pub.x` and link. Deposit lanes and posting lanes each take a store of their own: a lane refuses a stored state
 * of the other kind, so one store shared by both kinds stops at the first write instead of moving a deposit counter
 * past the deposit restore window.
 */
export interface DepositCounterPersistence {
  read(lane: bigint): Promise<DepositLaneState | null>;
  /** Writes `next` only if the stored state still equals `expected` (null: nothing stored); false otherwise. */
  compareAndSet(
    lane: bigint,
    expected: DepositLaneState | null,
    next: DepositLaneState,
  ): Promise<boolean>;
}

/** A lane as a restore finds it: the highest counter with a deposit (or, on a posting lane, a paid posting) on
 *  chain. */
export interface RestoredDepositLane {
  readonly lane: bigint;
  readonly highestCounter: bigint;
}

const MAX_CONTENDED_WRITES = 16;

const RESERVED: unique symbol = Symbol("deposit reservation");

/** A counter a lane consumed for one deposit or one posting. Only `DepositLane.reserve` makes one, and
 *  `assembleDeposit` and `payeePostingOutput` take nothing else, each only of its own kind, so every deposit and
 *  posting sits on a lane and counter a seed-only restore scans. */
export class DepositReservation {
  readonly kind: LaneKind;
  readonly lane: bigint;
  readonly counter: bigint;

  constructor(
    key: typeof RESERVED,
    kind: LaneKind,
    lane: bigint,
    counter: bigint,
  ) {
    if (key !== RESERVED)
      throw new DepositLaneError(
        "a reservation comes only from DepositLane.reserve",
      );
    this.kind = kind;
    this.lane = lane;
    this.counter = counter;
  }
}

const sameState = (a: DepositLaneState | null, b: DepositLaneState | null) =>
  a === null || b === null
    ? a === b
    : a.kind === b.kind && a.next === b.next && a.landedHigh === b.landedHigh;

const max = (a: bigint | null, b: bigint | null): bigint | null =>
  a === null ? b : b === null ? a : a > b ? a : b;

/**
 * A device's deposit lane. Counters only move forward: a reserved counter whose deposit never lands is skipped for
 * good, never reissued. `open` refuses a lane and `reserve` a counter that a seed-only restore could not find (more
 * than the lane gap past the highest lane with a landed deposit, more than the counter gap past the highest landed
 * counter), so the wallet waits for a pending deposit to land instead of making one no restore would see.
 */
export class DepositLane {
  private constructor(
    private readonly persistence: DepositCounterPersistence,
    readonly lane: bigint,
    readonly kind: LaneKind,
  ) {}

  /** Deposit lane `lane` over its durable store; `highestUsedLane` is the highest lane with a landed deposit (null:
   *  none). */
  static open(
    persistence: DepositCounterPersistence,
    lane: bigint,
    highestUsedLane: bigint | null,
  ): DepositLane {
    return DepositLane.#open(persistence, lane, highestUsedLane, "deposit");
  }

  /** Posting lane `lane` over its own durable store (never the deposit lanes' store); `highestUsedLane` is the
   *  highest posting lane with a paid posting (null: none). */
  static openPosting(
    persistence: DepositCounterPersistence,
    lane: bigint,
    highestUsedLane: bigint | null,
  ): DepositLane {
    return DepositLane.#open(persistence, lane, highestUsedLane, "posting");
  }

  /**
   * The posting lane of a wallet restored from its seed alone, with no surviving counter store. A posting request the
   * wiped device signed leaves nothing on chain until a payer pays it, so the restore cannot see it, and a counter
   * reissued while it is still payable would publish its `eph_pub.x` and core twice. Every such request expires at
   * most MAX_REQUEST_LIFETIME after the device was wiped, and the pool refuses a payment past its expiry. So this
   * refuses until `scannedAt`, the chain time of the restore scan whose lanes `restored` holds, lies at least
   * MAX_REQUEST_LIFETIME after `restoredAt`, the chain time of the first restore after the wipe; past it every request
   * of the wiped device is paid (and in `restored`) or can no longer be paid. It then enrols the lane past every one
   * the scan found, as deposits do.
   */
  static openPostingAfterSeedRestore(
    persistence: DepositCounterPersistence,
    restored: readonly RestoredDepositLane[],
    restoredAt: bigint,
    scannedAt: bigint,
  ): DepositLane {
    const opensAt = restoredAt + MAX_REQUEST_LIFETIME;
    if (scannedAt < opensAt)
      throw new DepositLaneError(
        `a seed-only restore opens a posting lane from ${opensAt} (the restore at ${restoredAt} plus the longest request lifetime), after a fresh restore scan; this scan ran at ${scannedAt}. A request the wiped device signed may still be paid until then`,
      );
    const highest = restored.reduce<bigint | null>(
      (h, r) => (h === null || r.lane > h ? r.lane : h),
      null,
    );
    return DepositLane.#open(
      persistence,
      laneAfterSeedRestore(restored),
      highest,
      "posting",
    );
  }

  static #open(
    persistence: DepositCounterPersistence,
    lane: bigint,
    highestUsedLane: bigint | null,
    kind: LaneKind,
  ): DepositLane {
    if (lane < 0n) throw new DepositLaneError(`lane ${lane} is negative`);
    assertLaneEnrollable(lane, highestUsedLane, kind);
    return new DepositLane(persistence, lane, kind);
  }

  async state(): Promise<DepositLaneState> {
    return this.#stored(await this.persistence.read(this.lane));
  }

  #stored(stored: DepositLaneState | null): DepositLaneState {
    if (stored === null) return { kind: this.kind, next: 0n, landedHigh: null };
    if (stored.kind !== this.kind)
      throw new DepositLaneError(
        `lane ${this.lane}'s store holds a ${stored.kind} lane, not a ${this.kind} lane; deposit and posting lanes each take a store of their own`,
      );
    return stored;
  }

  /** The counter for the next deposit or posting, durably consumed before it is returned. */
  async reserve(): Promise<DepositReservation> {
    const counter = await this.#update((s) => {
      assertRestorable(FAMILIES[this.kind].counter, s.next, s.landedHigh);
      return [
        { kind: this.kind, next: s.next + 1n, landedHigh: s.landedHigh },
        s.next,
      ];
    });
    return new DepositReservation(RESERVED, this.kind, this.lane, counter);
  }

  /** Records that the deposit or posting under `reservation` landed. */
  async landed(reservation: DepositReservation): Promise<void> {
    const { counter } = reservation;
    if (reservation.kind !== this.kind)
      throw new DepositLaneError(
        `a ${reservation.kind} reservation landed on a ${this.kind} lane`,
      );
    if (reservation.lane !== this.lane)
      throw new DepositLaneError(
        `a reservation on lane ${reservation.lane} landed, not one on lane ${this.lane}`,
      );
    await this.#update((s) => {
      if (counter < 0n || counter >= s.next)
        throw new DepositLaneError(
          `counter ${counter} on lane ${this.lane} was never reserved (next is ${s.next})`,
        );
      return [
        {
          kind: this.kind,
          next: s.next,
          landedHigh: max(s.landedHigh, counter),
        },
        undefined,
      ];
    });
  }

  /**
   * After a restore, on a lane whose durable store survived (PSS or the device's own storage): move past every
   * counter the chain shows. Never moves backwards. A seed-only restore with no surviving store does not resume a
   * restored lane, since a deposit pending at the wipe may still land on its next counter; it enrols
   * `laneAfterSeedRestore` instead.
   */
  async resume(restored: RestoredDepositLane | undefined): Promise<void> {
    if (restored === undefined) return;
    if (restored.lane !== this.lane)
      throw new DepositLaneError(
        `restored lane ${restored.lane} is not lane ${this.lane}`,
      );
    const seen = restored.highestCounter;
    await this.#update((s) => [
      {
        kind: this.kind,
        next: s.next > seen ? s.next : seen + 1n,
        landedHigh: max(s.landedHigh, seen),
      },
      undefined,
    ]);
  }

  async #update<T>(
    step: (s: DepositLaneState) => [DepositLaneState, T],
  ): Promise<T> {
    for (let attempt = 0; attempt < MAX_CONTENDED_WRITES; attempt++) {
      const stored = await this.persistence.read(this.lane);
      const [next, result] = step(this.#stored(stored));
      if (sameState(stored, next)) return result;
      if (await this.persistence.compareAndSet(this.lane, stored, next))
        return result;
    }
    throw new DepositLaneError(
      `lane ${this.lane}: ${MAX_CONTENDED_WRITES} writes in a row lost to another writer; two devices share this lane`,
    );
  }
}

/** A reference store for tests and single-process wallets; it forgets everything on restart. */
export class InMemoryDepositCounters implements DepositCounterPersistence {
  readonly #lanes = new Map<bigint, DepositLaneState>();

  read(lane: bigint): Promise<DepositLaneState | null> {
    return Promise.resolve(this.#lanes.get(lane) ?? null);
  }

  compareAndSet(
    lane: bigint,
    expected: DepositLaneState | null,
    next: DepositLaneState,
  ): Promise<boolean> {
    if (!sameState(this.#lanes.get(lane) ?? null, expected))
      return Promise.resolve(false);
    this.#lanes.set(lane, next);
    return Promise.resolve(true);
  }
}

/** Refuses a lane a restore would not reach: lanes of one kind are enrolled in order, at most the lane gap past the
 *  highest lane of that kind with a landed deposit or paid posting. */
export function assertLaneEnrollable(
  lane: bigint,
  highestUsedLane: bigint | null,
  kind: LaneKind = "deposit",
): void {
  assertRestorable(FAMILIES[kind].lane, lane, highestUsedLane);
}

/**
 * The lane a device enrols after a seed-only restore with no surviving counter store: one past every lane the restore
 * found. A restored lane may still carry a deposit pending at the wipe on its next counter, and reusing that counter
 * would publish one `eph_pub.x` on two deposits. Inside the lane gap, so a later restore finds it.
 */
export function laneAfterSeedRestore(
  restored: readonly RestoredDepositLane[],
): bigint {
  return restored.reduce(
    (next, r) => (r.lane + 1n > next ? r.lane + 1n : next),
    0n,
  );
}
