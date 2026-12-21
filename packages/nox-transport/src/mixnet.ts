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
 */
const NO_EXIT =
  /No exit offers TLS tunnels|did not answer the open within \d+ ms/;

interface Run {
  readonly worker: MixWorker;
  busy: number;
  started: boolean;
  /** Another run took over; this one ends with its last request. */
  retired: boolean;
}

/** The road through the mixnet: one worker at a time, and a fresh one when the present one has no exit left. */
export class MixRoad {
  readonly ready: Promise<void>;
  readonly #runs = new Set<Run>();
  #run: Run;
  #alarm: ReturnType<typeof setTimeout> | undefined;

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

  /** A request that found no exit runs once more on a fresh worker; any other failure is the caller's. */
  async fetch(input: string | URL | Request, init: MixInit): Promise<Response> {
    for (let again = false; ; again = true) {
      const run = this.#run;
      run.busy++;
      try {
        return await run.worker.fetch(
          input instanceof Request ? input.clone() : input,
          init,
        );
      } catch (cause) {
        const lost = NO_EXIT.test(String((cause as Error)?.message));
        if (again || !lost || this.#runs.size === 0) throw cause;
        if (run === this.#run) this.#renew(run);
      } finally {
        run.busy--;
        if (run.retired && run.busy === 0) this.#end(run);
      }
    }
  }

  close(): void {
    clearTimeout(this.#alarm);
    for (const run of [...this.#runs]) this.#end(run);
  }

  #renew(run: Run): void {
    run.retired = true;
    this.show("connecting");
    this.#run = this.#open();
  }

  #open(): Run {
    const worker = this.start(this.url, this.config);
    const run: Run = { worker, busy: 0, started: false, retired: false };
    this.#runs.add(run);
    const tell = (network: NetworkState) => {
      if (!run.retired && this.#runs.has(run)) this.show(network);
    };
    clearTimeout(this.#alarm);
    const alarm = setTimeout(() => tell("no-entry"), NO_ENTRY_MS);
    this.#alarm = alarm;
    worker.ready.then(
      () => {
        run.started = true;
        clearTimeout(alarm);
        tell("ready");
      },
      () => {
        clearTimeout(alarm);
        tell("failed");
      },
    );
    // The harness says nothing when a running worker dies, except that its log ends.
    void (async () => {
      for (;;) await worker.acceptLog();
    })().catch(() => tell("failed"));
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
