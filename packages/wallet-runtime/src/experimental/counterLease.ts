import type { CounterPersistence } from "@hisoka/wallets";
import { DISCOVERY_LOOKAHEAD } from "../discovery/sync.js";

export interface LeaseSpan {
  /** Next index to hand out. */
  readonly next: number;
  /** One past the last index of the span. */
  readonly end: number;
}

export interface LeaseState {
  readonly current: LeaseSpan | null;
  readonly prefetched: LeaseSpan | null;
}

/**
 * Device-local store for the in-flight lease, so closing the app resumes the lease instead of abandoning it.
 * One writer per device: two processes sharing a journal would hand out the same index. `save` must be durable
 * before it resolves.
 */
export interface LeaseJournal {
  load(): Promise<LeaseState | null>;
  save(state: LeaseState): Promise<void>;
}

export class CounterLeaseError extends Error {
  constructor(
    readonly code: "SPAN_INVALID" | "PERSISTENCE_REWOUND" | "JOURNAL_INVALID",
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "CounterLeaseError";
  }
}

/**
 * Most unused indices one device can hold at once: a prefetched span plus at most half of the current one, or
 * one partly used span.
 */
export function leaseGapPerDevice(span: number): number {
  return Math.floor(span / 2) + span;
}

/**
 * Self-family lookahead a seed-only restore needs when up to `devices` devices (live, idle or lost, counted
 * between two landed self notes) hold leases: their unused indices, plus today's margin for failed mints and
 * odd-y skips, which leases leave unchanged.
 */
export function restoreLookahead(span: number, devices: number): number {
  if (!Number.isSafeInteger(devices) || devices < 1) {
    throw new CounterLeaseError(
      "SPAN_INVALID",
      `device count must be a positive integer (got ${devices})`,
    );
  }
  return devices * leaseGapPerDevice(span) + DISCOVERY_LOOKAHEAD;
}

function validSpan(s: LeaseSpan | null, span: number): boolean {
  return (
    s === null ||
    (Number.isSafeInteger(s.next) &&
      Number.isSafeInteger(s.end) &&
      s.next >= 0 &&
      s.next <= s.end &&
      s.end - s.next <= span)
  );
}

/**
 * Counter lease: ephemeral indices reserved a span at a time in one durable write and handed out locally, so a
 * self mint needs no PSS write of its own.
 *
 * No index is handed out twice while the persistence serializes reservations honestly and each device keeps one
 * journal: the durable high-water mark covers a lease before any of its indices is used, every index is
 * journaled as taken before it is returned, and calls on one device run one at a time.
 *
 * The first lease is taken lazily, at the first mint, so an install that never mints leaves no gap; the next one
 * is prefetched on the write cadence once the current one is half used. One device holds at most
 * `leaseGapPerDevice(span)` unused indices, and a seed-only restore must scan `restoreLookahead(span, devices)`
 * past each found self note. A forking server that hands two devices one lease makes them reuse up to `span`
 * indices: the same content key and keystream on two public ciphertexts.
 */
export class CounterLease {
  readonly #persistence: CounterPersistence;
  readonly #journal: LeaseJournal;
  readonly #scope: string;
  readonly #span: number;
  #state: LeaseState = { current: null, prefetched: null };
  #loaded = false;
  #queue: Promise<unknown> = Promise.resolve();
  #writesAtMint = 0;
  #writesOnCadence = 0;
  #highest = -1;

  constructor(
    persistence: CounterPersistence,
    journal: LeaseJournal,
    scope: string,
    span: number,
  ) {
    if (!Number.isSafeInteger(span) || span < 2) {
      throw new CounterLeaseError(
        "SPAN_INVALID",
        `counter lease span must be an integer of at least 2 (got ${span})`,
      );
    }
    this.#persistence = persistence;
    this.#journal = journal;
    this.#scope = scope;
    this.#span = span;
  }

  /** Durable reservations made inside `take`, right before a mint: the writes whose timing tracks a mint. */
  get writesAtMint(): number {
    return this.#writesAtMint;
  }

  /** Durable reservations made by `onCadence`, at the scheduled write. */
  get writesOnCadence(): number {
    return this.#writesOnCadence;
  }

  #serial<T>(run: () => Promise<T>): Promise<T> {
    const result = this.#queue.then(run);
    this.#queue = result.catch(() => undefined);
    return result;
  }

  async #load(): Promise<void> {
    if (this.#loaded) return;
    const saved = await this.#journal.load();
    if (saved !== null) {
      if (
        !validSpan(saved.current, this.#span) ||
        !validSpan(saved.prefetched, this.#span)
      ) {
        throw new CounterLeaseError(
          "JOURNAL_INVALID",
          `journaled lease for scope ${this.#scope} is malformed for span ${this.#span}`,
        );
      }
      const ends = [saved.current, saved.prefetched].map((s) => s?.end ?? 0);
      const covered = Math.max(...ends);
      const durable = this.#persistence.read()[this.#scope] ?? 0;
      if (durable < covered) {
        throw new CounterLeaseError(
          "PERSISTENCE_REWOUND",
          `durable high-water ${durable} for scope ${this.#scope} is below the journaled lease end ${covered}; the server lost or forked reservations, so leased indices could be handed out again`,
        );
      }
      this.#state = saved;
      this.#highest = covered - 1;
    }
    this.#loaded = true;
  }

  async #reserve(): Promise<LeaseSpan> {
    const base = await this.#persistence.reserve(this.#scope, this.#span);
    if (!Number.isSafeInteger(base) || base <= this.#highest) {
      throw new CounterLeaseError(
        "PERSISTENCE_REWOUND",
        `persistence returned base ${base} for scope ${this.#scope}, at or below the highest leased index ${this.#highest}`,
      );
    }
    this.#highest = base + this.#span - 1;
    return { next: base, end: base + this.#span };
  }

  /** The scheduled write: prefetches the next lease once the current one is half used. */
  onCadence(): Promise<void> {
    return this.#serial(async () => {
      await this.#load();
      const { current, prefetched } = this.#state;
      if (current === null || prefetched !== null) return;
      if (current.end - current.next > Math.floor(this.#span / 2)) return;
      const next: LeaseState = { current, prefetched: await this.#reserve() };
      this.#writesOnCadence += 1;
      await this.#journal.save(next);
      this.#state = next;
    });
  }

  /** The next index for a self mint, journaled as taken before it is returned. */
  take(): Promise<number> {
    return this.#serial(async () => {
      await this.#load();
      let { current, prefetched } = this.#state;
      if (current === null || current.next >= current.end) {
        if (prefetched !== null) {
          current = prefetched;
          prefetched = null;
        } else {
          current = await this.#reserve();
          this.#writesAtMint += 1;
        }
      }
      const index = current.next;
      const next: LeaseState = {
        current: { next: index + 1, end: current.end },
        prefetched,
      };
      await this.#journal.save(next);
      this.#state = next;
      return index;
    });
  }
}
