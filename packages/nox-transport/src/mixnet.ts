import { TransportError } from "./errors.js";
import { NO_ENTRY_MS, type NetworkState } from "./status.js";
import type { WorkerConfig } from "./worker.js";

/** What the transport asks of the anon-rpc harness. */
export interface MixWorker {
  readonly ready: Promise<void>;
  readonly fetch: (
    input: string | URL | Request,
    init?: MixInit,
  ) => Promise<Response>;
  /** The next log entry; rejects once the worker has failed or is closed. */
  acceptLog(): Promise<unknown>;
  close(): void;
}
export type MixInit = RequestInit & {
  anonOptions?: { isolationKey: string };
};

/** A worker closed as it starts goes on starting, so it is closed again until it has surely started. */
const CLOSE_AGAIN_MS = 100;
const START_LIMIT_MS = 60_000;

/**
 * The worker's words when no exit opened a tunnel for a request, which therefore never left. It leaves an exit alone for
 * ten minutes after one open that took too long, so a short break in the visitor's own network can use up every exit.
 * Matched whole: an exit's own words can stand further on in a message.
 */
const NO_EXIT =
  /^(NoTunnelExitError: )?No exit offers TLS tunnels$|^TunnelOpenTimeoutError: The tunnel exit did not answer the open within \d+ ms$/;

/** The exit could not reach the server: it refused the tunnel's first exchange, which carries no part of the request. */
const NOT_OPENED = /^TunnelRejectedError: The tunnel exit refused seq 0:/;

/** While no request gets through, fresh workers come this far apart: at once, then after 15 s, 30 s and each minute. */
const FIRST_REST_MS = 15_000;
const MOST_REST_MS = 60_000;

const unsent = (cause: unknown) =>
  new TransportError(
    "unsent",
    `no connection opened, so the request never left: ${(cause as Error)?.message}`,
    undefined,
    { cause },
  );

interface Run {
  readonly worker: MixWorker;
  busy: number;
  started: boolean;
  /** Its worker ended by itself, or never loaded: nothing given to it now can leave. */
  dead: boolean;
  /** Another run took over; this one ends with its last request. */
  retired: boolean;
}

/** Waits for a fresh worker's entry node. A request that ends before then never left. */
function opened(
  run: Run,
  closed: AbortSignal,
  signal?: AbortSignal | null,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const end = () =>
      reject(
        signal?.reason?.name === "TimeoutError"
          ? unsent(signal.reason)
          : signal?.reason,
      );
    if (signal?.aborted) return end();
    signal?.addEventListener("abort", end, { once: true });
    closed.addEventListener("abort", () => reject(closed.reason), {
      once: true,
    });
    run.worker.ready.then(resolve, (cause) => reject(unsent(cause)));
  });
}

/** The road through the mixnet: one worker at a time, and a fresh one when the present one has no exit left. */
export class MixRoad {
  readonly ready: Promise<void>;
  readonly #runs = new Set<Run>();
  readonly #closed = new AbortController();
  #run: Run;
  #alarm: ReturnType<typeof setTimeout> | undefined;
  /** Fresh workers since a request last got through, and when the last of them started. */
  #fresh = 0;
  #freshAt = 0;

  constructor(
    private readonly start: (url: string, config: WorkerConfig) => MixWorker,
    private readonly url: string,
    private readonly config: WorkerConfig,
    private readonly show: (network: NetworkState) => void,
  ) {
    this.#run = this.#open();
    this.ready = this.#run.worker.ready;
    this.ready.catch(() => undefined);
  }

  /**
   * A request that found no exit runs once more on a fresh worker, and fails as `unsent` when that has none either, or
   * when the exits cannot reach its server. Any other failure is the caller's: the request may have left. A worker that
   * ended is replaced by the next request.
   */
  async fetch(input: string | URL | Request, init: MixInit): Promise<Response> {
    let again = false;
    if (this.#run.dead && this.#runs.size > 0) {
      if (!this.#renew(this.#run))
        throw unsent(new Error("the mixnet worker ended"));
      again = true;
    }
    for (; ; again = true) {
      const run = this.#run;
      run.busy++;
      try {
        if (again) await opened(run, this.#closed.signal, init.signal);
        const answer = await run.worker.fetch(
          input instanceof Request ? input.clone() : input,
          init,
        );
        this.#through(run);
        return answer;
      } catch (cause) {
        if (cause instanceof TransportError || this.#runs.size === 0)
          throw cause;
        const words = String((cause as Error)?.message);
        if (NOT_OPENED.test(words)) throw unsent(cause);
        if (!NO_EXIT.test(words)) throw cause;
        if (again || (run === this.#run && !this.#renew(run))) {
          if (run === this.#run) this.#tell(run, "no-exit");
          throw unsent(cause);
        }
      } finally {
        run.busy--;
        if (run.retired && run.busy === 0) this.#end(run);
      }
    }
  }

  close(): void {
    clearTimeout(this.#alarm);
    this.#closed.abort(new TransportError("closed", "the transport is closed"));
    for (const run of [...this.#runs]) this.#end(run);
  }

  /** Starts a fresh worker, unless the last one is too recent. */
  #renew(run: Run): boolean {
    const rest =
      this.#fresh === 0
        ? 0
        : Math.min(FIRST_REST_MS * 2 ** (this.#fresh - 1), MOST_REST_MS);
    if (Date.now() - this.#freshAt < rest) return false;
    this.#fresh++;
    this.#freshAt = Date.now();
    run.retired = true;
    this.show("connecting");
    this.#run = this.#open();
    if (run.busy === 0) this.#end(run);
    return true;
  }

  /** A request got through: the road works. */
  #through(run: Run): void {
    if (run !== this.#run) return;
    this.#fresh = 0;
    clearTimeout(this.#alarm);
    this.#tell(run, "ready");
  }

  #tell(run: Run, network: NetworkState): void {
    if (!run.retired && this.#runs.has(run)) this.show(network);
  }

  #open(): Run {
    const worker = this.start(this.url, this.config);
    const run: Run = {
      worker,
      busy: 0,
      started: false,
      dead: false,
      retired: false,
    };
    this.#runs.add(run);
    clearTimeout(this.#alarm);
    const alarm = setTimeout(
      () => this.#tell(run, run.started ? "no-exit" : "no-entry"),
      NO_ENTRY_MS,
    );
    this.#alarm = alarm;
    const died = () => {
      run.dead = true;
      clearTimeout(alarm);
      this.#tell(run, "failed");
    };
    worker.ready.then(() => {
      run.started = true;
      // A fresh worker has its entry node; the request that asked for it shows whether an exit answers too.
      if (this.#fresh === 0) this.#through(run);
    }, died);
    // The harness says nothing when a running worker dies, except that its log ends.
    void (async () => {
      for (;;) await worker.acceptLog();
    })().catch(died);
    return run;
  }

  #end(run: Run): void {
    if (!this.#runs.delete(run)) return;
    run.worker.close();
    if (run.started) return;
    const again = setInterval(() => run.worker.close(), CLOSE_AGAIN_MS);
    setTimeout(() => clearInterval(again), START_LIMIT_MS);
  }
}
