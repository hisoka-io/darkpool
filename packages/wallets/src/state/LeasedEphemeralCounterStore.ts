import type {
  EphemeralCounterStore,
  EphemeralReservation,
} from "./EphemeralCounterStore.js";

/**
 * Indices one lease takes from the shared counter. Kept below the discovery gap limit (20) so a lease a
 * crashed device abandoned still leaves its successor's notes inside a seed-only restore's scan window.
 */
export const EPHEMERAL_LEASE_SPAN = 8;

interface Lease {
  next: number;
  readonly end: number;
}

/**
 * Hands out single indices from leases: each lease is one durable reservation of `EPHEMERAL_LEASE_SPAN`
 * indices on the shared counter, made before any index in it is used.
 *
 * Every device of one seed that leases through the same durable counter holds a disjoint range, because the
 * counter's high-water already covers every index any device was ever leased. A device that loses the
 * writer role may finish its lease; the next device leases above it. Indices a device never used die with
 * it and are never reissued. The durable store is written once per lease rather than once per mint, so its
 * write times no longer line up with each self-minting transaction.
 */
export class LeasedEphemeralCounterStore implements EphemeralCounterStore {
  readonly #durable: EphemeralCounterStore;
  readonly #leases = new Map<string, Lease>();
  #lock: Promise<unknown> = Promise.resolve();

  constructor(durable: EphemeralCounterStore) {
    this.#durable = durable;
  }

  reserve(scope: string, span: number): Promise<EphemeralReservation> {
    if (span !== 1) {
      // A wider span is a ratchet: `highWater() + span` is its target. The rest of the local lease may sit
      // below the target, so it is dropped. The durable counter is raised only to the target: other devices'
      // leases may already hold it higher, and reserving the full span on top of them would open a gap of
      // unused indices wider than the discovery window.
      return this.#withLock(async () => {
        const from = await this.#nextFor(scope);
        this.#leases.delete(scope);
        const target = from + span;
        const durable = await this.#durable.highWater(scope);
        if (target > durable)
          return this.#durable.reserve(scope, target - durable);
        return burned(from, span);
      });
    }
    return this.#withLock(async () => {
      const lease = await this.#leaseFor(scope);
      const index = lease.next;
      lease.next += 1;
      return single(index);
    });
  }

  /**
   * The lowest index this store can still hand out: the next index of a held lease, else the durable
   * high-water. That is what makes `ratchetCounter` exact over a lease. Discovery windows should read the
   * durable counter, which also covers other devices' leases.
   */
  highWater(scope: string): Promise<number> {
    return this.#withLock(() => this.#nextFor(scope));
  }

  async #nextFor(scope: string): Promise<number> {
    const held = this.#leases.get(scope);
    if (held !== undefined && held.next < held.end) return held.next;
    return this.#durable.highWater(scope);
  }

  async #leaseFor(scope: string): Promise<Lease> {
    const held = this.#leases.get(scope);
    if (held !== undefined && held.next < held.end) return held;
    const reservation = await this.#durable.reserve(
      scope,
      EPHEMERAL_LEASE_SPAN,
    );
    if (
      !Number.isSafeInteger(reservation.base) ||
      reservation.base < 0 ||
      reservation.span !== EPHEMERAL_LEASE_SPAN
    ) {
      throw new Error(
        `ephemeral lease: durable counter returned base ${reservation.base} span ${reservation.span} for a ${EPHEMERAL_LEASE_SPAN}-index lease on scope ${scope}`,
      );
    }
    await reservation.commit(reservation.base + EPHEMERAL_LEASE_SPAN - 1);
    const lease = {
      next: reservation.base,
      end: reservation.base + EPHEMERAL_LEASE_SPAN,
    };
    this.#leases.set(scope, lease);
    return lease;
  }

  #withLock<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#lock.then(fn, fn);
    this.#lock = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
}

function single(index: number): EphemeralReservation {
  return {
    base: index,
    span: 1,
    commit: (usedThrough: number): Promise<void> =>
      usedThrough === index
        ? Promise.resolve()
        : Promise.reject(
            new Error(
              `ephemeral commit: usedThrough ${usedThrough} is not the leased index ${index}`,
            ),
          ),
    release: (): Promise<void> => Promise.resolve(),
  };
}

/** A ratchet span that the durable counter already covers: every index in it is burned, none is handed out. */
function burned(base: number, span: number): EphemeralReservation {
  return {
    base,
    span,
    commit: (usedThrough: number): Promise<void> =>
      Promise.reject(
        new Error(
          `ephemeral commit: indices ${base}..${base + span - 1} were burned by a ratchet, usedThrough ${usedThrough} was never handed out`,
        ),
      ),
    release: (): Promise<void> => Promise.resolve(),
  };
}
