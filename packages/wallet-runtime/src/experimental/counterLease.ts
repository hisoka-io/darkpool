import type { CounterPersistence } from "@hisoka/wallets";

interface Span {
  next: number;
  readonly end: number;
}

/**
 * Counter lease: ephemeral indices reserved a span at a time in one durable write and handed out locally, so a
 * self mint needs no PSS write of its own and write timing stops tracking mints.
 *
 * No index is handed out twice while the persistence serializes reservations honestly: the durable high-water
 * mark covers a lease before any of its indices is used, so a restarted or second device starts above it.
 *
 * Gaps stay bounded for a seed-only restore. The first lease is taken lazily, at the first mint, so an install
 * that never mints leaves no gap; after that the next lease is prefetched on the write cadence once the current
 * one is half used. A device that dies leaves at most `floor(span / 2) + span` unused indices in a row.
 */
export class CounterLease {
  readonly #persistence: CounterPersistence;
  readonly #scope: string;
  readonly #span: number;
  #current: Span | null = null;
  #prefetched: Span | null = null;
  #writesAtMint = 0;
  #writesOnCadence = 0;
  #highest = -1;

  constructor(persistence: CounterPersistence, scope: string, span: number) {
    if (!Number.isSafeInteger(span) || span < 2) {
      throw new RangeError(
        `counter lease span must be an integer of at least 2 (got ${span})`,
      );
    }
    this.#persistence = persistence;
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

  async #reserve(): Promise<Span> {
    const base = await this.#persistence.reserve(this.#scope, this.#span);
    if (!Number.isSafeInteger(base) || base <= this.#highest) {
      throw new RangeError(
        `counter lease: persistence returned base ${base}, at or below the highest leased index ${this.#highest}`,
      );
    }
    this.#highest = base + this.#span - 1;
    return { next: base, end: base + this.#span };
  }

  /** The scheduled write: prefetches the next lease once the current one is half used. */
  async onCadence(): Promise<void> {
    const current = this.#current;
    if (current === null || this.#prefetched !== null) return;
    if (current.end - current.next > Math.floor(this.#span / 2)) return;
    this.#prefetched = await this.#reserve();
    this.#writesOnCadence += 1;
  }

  /** The next index for a self mint. */
  async take(): Promise<number> {
    if (this.#current === null || this.#current.next >= this.#current.end) {
      if (this.#prefetched !== null) {
        this.#current = this.#prefetched;
        this.#prefetched = null;
      } else {
        this.#current = await this.#reserve();
        this.#writesAtMint += 1;
      }
    }
    const index = this.#current.next;
    this.#current.next += 1;
    return index;
  }
}
