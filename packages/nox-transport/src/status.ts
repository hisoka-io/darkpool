/** The road to every server: the mixnet's state when the switch is on, `direct` when it is off. */
export type NetworkState =
  | "direct"
  | "connecting"
  | "ready"
  | "no-entry"
  /** An entry node answers, and no exit does. */
  | "no-exit"
  | "failed"
  | "closed";

/** What one server last did: `slow` while a request to it has waited past `SLOW_MS`. */
export type ServerState =
  | "unknown"
  | "ok"
  | "slow"
  | "refusing"
  | "unreachable";

/** What the spend in hand is doing: `checking` after its answer was lost and the relayer is being asked about it. */
export type SpendState = "idle" | "sending" | "checking" | "landing";

export interface TransportStatus {
  readonly mode: "nox" | "direct";
  readonly network: NetworkState;
  /** One per RPC URL, in the order they were given. */
  readonly rpc: readonly ServerState[];
  /** `none` when no relayer URL was given. */
  readonly relayer: ServerState | "none" | "paused";
  readonly spend: SpendState;
}

/** No entry node after this long: the page says so and offers to go direct. */
export const NO_ENTRY_MS = 20_000;
/** A request that has waited this long is reported as slow while it goes on. */
export const SLOW_MS = 12_000;

export class StatusFeed {
  #now: TransportStatus;
  readonly #listeners = new Set<(status: TransportStatus) => void>();

  constructor(first: TransportStatus) {
    this.#now = Object.freeze(first);
  }

  get now(): TransportStatus {
    return this.#now;
  }

  set(change: Partial<TransportStatus>): void {
    if (this.#now.network === "closed") return;
    const keys = Object.keys(change) as (keyof TransportStatus)[];
    if (keys.every((key) => change[key] === this.#now[key])) return;
    this.#now = Object.freeze({ ...this.#now, ...change });
    for (const listener of this.#listeners) this.#tell(listener);
  }

  rpc(index: number, state: ServerState): void {
    if (this.#now.rpc[index] === state) return;
    this.set({ rpc: this.#now.rpc.map((s, i) => (i === index ? state : s)) });
  }

  /** Calls `listener` with the present status, then with every change, until the returned function runs. */
  subscribe(listener: (status: TransportStatus) => void): () => void {
    this.#listeners.add(listener);
    this.#tell(listener);
    return () => this.#listeners.delete(listener);
  }

  /** A listener's own mistake is reported as the page's, and never stops a request or a close. */
  #tell(listener: (status: TransportStatus) => void): void {
    try {
      listener(this.#now);
    } catch (cause) {
      queueMicrotask(() => {
        throw cause;
      });
    }
  }
}

/** Follows the requests to one server: `slow` holds while any of them has waited past `SLOW_MS`. */
export class ServerWatch {
  #slow = 0;
  #last: ServerState = "unknown";

  constructor(
    private readonly show: (state: ServerState) => void,
    /** Whether requests can leave at all; a server is not to blame while they cannot. */
    private readonly roadOpen: () => boolean,
  ) {}

  /** Call as a request leaves; call what it returns with how it ended. */
  begin(): (state: ServerState) => void {
    let slow = false;
    const timer = setTimeout(() => {
      if (!this.roadOpen()) return;
      slow = true;
      this.#slow++;
      this.show("slow");
    }, SLOW_MS);
    return (state) => {
      clearTimeout(timer);
      if (slow) this.#slow--;
      if (this.roadOpen()) this.#last = state;
      this.show(this.#slow > 0 ? "slow" : this.#last);
    };
  }
}
