import { assertRestorable } from "../keys/scan.js";

export class DepositLaneError extends Error {
  constructor(message: string) {
    super(`deposit lane: ${message}`);
    this.name = "DepositLaneError";
  }
}

/** One lane's durable state: the next counter never handed out, and the highest counter seen landed on chain. */
export interface DepositLaneState {
  readonly next: bigint;
  readonly landedHigh: bigint | null;
}

/**
 * Durable storage behind the deposit counters, injected so the package stays free of storage dependencies (PSS or a
 * device store supplies it). `compareAndSet` must be durable before it resolves true: a counter handed out before its
 * advance is stored could be handed out again after a crash, and two deposits under one counter publish one
 * `eph_pub.x` and link.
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

/** A lane as a restore finds it: the highest counter with a deposit on chain. */
export interface RestoredDepositLane {
  readonly lane: bigint;
  readonly highestCounter: bigint;
}

const MAX_CONTENDED_WRITES = 16;

const sameState = (a: DepositLaneState | null, b: DepositLaneState | null) =>
  a === null || b === null
    ? a === b
    : a.next === b.next && a.landedHigh === b.landedHigh;

const max = (a: bigint | null, b: bigint | null): bigint | null =>
  a === null ? b : b === null ? a : a > b ? a : b;

/**
 * A device's deposit lane. Counters only move forward: a reserved counter whose deposit never lands is skipped for
 * good, never reissued. `reserve` refuses a counter a seed-only restore could not find (more than the counter gap
 * past the highest landed one), so the wallet waits for a pending deposit to land instead of making one no restore
 * would see.
 */
export class DepositLane {
  constructor(
    private readonly persistence: DepositCounterPersistence,
    readonly lane: bigint,
  ) {
    if (lane < 0n) throw new DepositLaneError(`lane ${lane} is negative`);
  }

  async state(): Promise<DepositLaneState> {
    return (
      (await this.persistence.read(this.lane)) ?? { next: 0n, landedHigh: null }
    );
  }

  /** The counter for the next deposit, durably consumed before it is returned. */
  async reserve(): Promise<bigint> {
    return this.#update((s) => {
      assertRestorable("depositCounter", s.next, s.landedHigh);
      return [{ next: s.next + 1n, landedHigh: s.landedHigh }, s.next];
    });
  }

  /** Records that the deposit under `counter` landed. */
  async landed(counter: bigint): Promise<void> {
    await this.#update((s) => {
      if (counter < 0n || counter >= s.next)
        throw new DepositLaneError(
          `counter ${counter} on lane ${this.lane} was never reserved (next is ${s.next})`,
        );
      return [
        { next: s.next, landedHigh: max(s.landedHigh, counter) },
        undefined,
      ];
    });
  }

  /** After a restore: move past every counter the chain shows on this lane. Never moves backwards. */
  async resume(restored: RestoredDepositLane | undefined): Promise<void> {
    if (restored === undefined) return;
    if (restored.lane !== this.lane)
      throw new DepositLaneError(
        `restored lane ${restored.lane} is not lane ${this.lane}`,
      );
    const seen = restored.highestCounter;
    await this.#update((s) => [
      {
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
      const [next, result] = step(stored ?? { next: 0n, landedHigh: null });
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

/** Refuses a lane a restore would not reach: lanes are enrolled in order, at most the lane gap past the highest lane
 *  with a landed deposit. */
export function assertLaneEnrollable(
  lane: bigint,
  highestUsedLane: bigint | null,
): void {
  assertRestorable("depositLane", lane, highestUsedLane);
}
