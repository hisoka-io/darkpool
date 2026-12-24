/**
 * The browser prover: the wallet's circuits proved in the page, by circom's witness calculator and the Groth16 prover
 * compiled to WebAssembly (packages/circuits-circom/prover-wasm). It runs in a worker of its own, which this class
 * ends and starts again when it stops answering.
 *
 * `scripts/browser-site.mjs` writes the folder a page serves and its manifest. The page builds the manifest in, and
 * every key file is checked against it before use. The script files (`scriptFiles` lists them) are code of the page:
 * serve them from the page's own origin, and let the page's build run `scripts/browser-site.mjs --check <folder>`,
 * which fails when a served file differs from its pin.
 *
 * A page served with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`
 * proves on several threads; any other page proves on one.
 */
import type {
  DepositWitness,
  JoinWitness,
  PostingWitness,
  SplitWitness,
  TransferWitness,
  WithdrawWitness,
} from "@hisoka/wallets/tx";
import {
  type KeystoreRegisterInputs,
  type KeystoreRotateInputs,
  depositInputs,
  joinInputs,
  keystoreRegisterInputs,
  keystoreRotateInputs,
  postingInputs,
  splitInputs,
  swapSideInputs,
  transferInputs,
  withdrawInputs,
} from "./circom/inputs.js";
import type { CircomInput } from "./circom/witness.js";
import {
  ProofError,
  ProofInputError,
  ProverFileError,
  UnverifiedProofError,
} from "./errors.js";
import {
  type ProverManifest,
  type UserCircuit,
  parseProverManifest,
} from "./browser/manifest.js";
import type {
  KeyFetch,
  ProofTimings,
  ProverProgress,
  WorkerFailure,
  WorkerReply,
  WorkerRequest,
} from "./browser/protocol.js";
import type { SwapSideInputs } from "./provers/kage/types.js";
import type { ProofData } from "./types.js";

export {
  ProofError,
  ProofInputError,
  ProverFileError,
  UnverifiedProofError,
} from "./errors.js";
export {
  PROVER_MANIFEST_FORMAT,
  USER_CIRCUITS,
  parseProverManifest,
  scriptFiles,
} from "./browser/manifest.js";
export type {
  CircuitFiles,
  PinnedFile,
  ProverBuild,
  ProverManifest,
  UserCircuit,
} from "./browser/manifest.js";
export { PROVER_CACHE } from "./browser/files.js";
export { MAX_BROWSER_THREADS } from "./browser/session.js";
export type {
  KeyFetch,
  ProofTimings,
  ProverProgress,
} from "./browser/protocol.js";
export type { KeystoreRegisterInputs, KeystoreRotateInputs, SwapSideInputs };
export type { ProofData } from "./types.js";

/** The largest circuit proves in seconds on one thread. A worker whose pool has trapped never answers: after this
 *  long without a sign of it, it counts as gone. */
export const ANSWER_TIMEOUT_MS = 90_000;
/** A host that sends nothing for this long has failed. */
export const HOST_STALL_MS = 15_000;

/** The part of a worker this class uses. */
export interface ProverWorker {
  onmessage: ((event: MessageEvent<WorkerReply>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
  postMessage(request: WorkerRequest): void;
  terminate(): void;
}

export interface BrowserProverOptions {
  /** The folder `scripts/browser-site.mjs` wrote, as the page serves it; relative to the page when not absolute. */
  readonly files: string;
  /** That folder's `manifest.json`, built into the page. */
  readonly manifest: ProverManifest;
  /** More folders that serve the same key files, for example on other hosts. One that stalls, answers with an error
   *  or sends other bytes than the pin gives way to the next, file by file. The scripts always come from `files`. */
  readonly mirrors?: readonly string[];
  /** Never more than the machine's threads or `MAX_BROWSER_THREADS`, which is also the default; 1 on a page without
   *  cross-origin isolation. */
  readonly threads?: number;
  /** `all` unless set: every circuit's files are fetched in one fixed order and nothing is proved before the last is
   *  in, so the server cannot tell the action. The first proof of a first visit waits for the whole download. */
  readonly fetch?: KeyFetch;
  /** How long the worker may stay silent before it counts as gone; `ANSWER_TIMEOUT_MS` unless set. */
  readonly answerTimeoutMs?: number;
  /** `HOST_STALL_MS` unless set. */
  readonly hostStallMs?: number;
  /** Downloads, the start of the worker and the steps of each proof; never a secret. */
  readonly onProgress?: (progress: ProverProgress) => void;
  /** Starts the worker script at `url`; `new Worker(url, { type: "module" })` unless set. */
  readonly startWorker?: (url: URL) => ProverWorker;
}

/** A proof with the time each of its steps took. */
export interface BrowserProofData extends ProofData {
  readonly timings: ProofTimings;
}

function asError(failure: WorkerFailure): Error {
  switch (failure.kind) {
    case "file":
      return new ProverFileError(failure.file, failure.message);
    case "input":
      return new ProofInputError(failure.circuit, failure.message);
    case "unverified":
      return new UnverifiedProofError(failure.circuit);
    case "proof":
      return new ProofError(failure.circuit, failure.message);
  }
}

type Reply = Exclude<WorkerReply, { progress: ProverProgress }>;
type Command =
  | Omit<Extract<WorkerRequest, { command: "start" }>, "id">
  | Omit<Extract<WorkerRequest, { command: "fetch" }>, "id">
  | Omit<Extract<WorkerRequest, { command: "prove" }>, "id">
  | Omit<Extract<WorkerRequest, { command: "verify" }>, "id">;

/** One worker from its start to its end. */
class Run {
  readonly #worker: ProverWorker;
  readonly #waiting = new Map<
    number,
    { resolve: (reply: Reply) => void; reject: (why: Error) => void }
  >();
  readonly #silenceMs: number;
  readonly #gone: (why: Error) => void;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #sent = 0;
  #ended: Error | null = null;

  constructor(
    worker: ProverWorker,
    silenceMs: number,
    progress: (p: ProverProgress) => void,
    gone: (why: Error) => void,
  ) {
    this.#worker = worker;
    this.#silenceMs = silenceMs;
    this.#gone = gone;
    worker.onmessage = ({ data }) => {
      if (this.#ended !== null) return;
      if (this.#waiting.size > 0) this.#watch();
      if ("progress" in data) {
        progress(data.progress);
        return;
      }
      const waiting = this.#waiting.get(data.id);
      this.#waiting.delete(data.id);
      if (this.#waiting.size === 0) clearTimeout(this.#timer);
      waiting?.resolve(data);
    };
    worker.onerror = (event) =>
      this.end(
        new Error(
          `the prover's worker failed: ${event.message || "no reason given"}`,
        ),
      );
  }

  /** Ends the worker once it has said nothing for the limit while an answer is due. */
  #watch(): void {
    clearTimeout(this.#timer);
    this.#timer = setTimeout(
      () =>
        this.end(
          new Error(
            `the prover gave no sign for ${this.#silenceMs / 1000} s and was stopped; try again`,
          ),
        ),
      this.#silenceMs,
    );
  }

  call(command: Command): Promise<Reply> {
    if (this.#ended !== null) return Promise.reject(this.#ended);
    const id = ++this.#sent;
    return new Promise((resolve, reject) => {
      this.#waiting.set(id, { resolve, reject });
      if (this.#waiting.size === 1) this.#watch();
      this.#worker.postMessage({ ...command, id });
    });
  }

  /** Stops the worker and its threads; what it was asked fails with `why`. */
  end(why: Error): void {
    if (this.#ended !== null) return;
    this.#ended = why;
    clearTimeout(this.#timer);
    this.#worker.terminate();
    for (const { reject } of this.#waiting.values()) reject(why);
    this.#waiting.clear();
    this.#gone(why);
  }
}

export class BrowserProver {
  /** The witness never leaves the page. */
  readonly runsOn = "device" as const;
  readonly #options: BrowserProverOptions;
  readonly #manifest: ProverManifest;
  #run: Run | null = null;
  #started: Promise<Run> | null = null;

  constructor(options: BrowserProverOptions) {
    const { threads } = options;
    if (
      threads !== undefined &&
      (!Number.isSafeInteger(threads) || threads < 1)
    )
      throw new RangeError(
        `the browser prover was asked for ${threads} threads, expected a whole number from 1 up`,
      );
    this.#options = options;
    this.#manifest = parseProverManifest(options.manifest);
  }

  #folderUrl(folder: string): string {
    return new URL(
      folder.endsWith("/") ? folder : `${folder}/`,
      globalThis.location?.href,
    ).href;
  }

  #start(): Promise<Run> {
    if (this.#started !== null) return this.#started;
    const files = this.#folderUrl(this.#options.files);
    const startWorker =
      this.#options.startWorker ??
      ((url: URL): ProverWorker =>
        new Worker(url, { type: "module", name: "howl-prover" }));
    const run = new Run(
      startWorker(new URL(this.#manifest.worker.path, files)),
      this.#options.answerTimeoutMs ?? ANSWER_TIMEOUT_MS,
      (progress) => this.#options.onProgress?.(progress),
      () => {
        if (this.#run === run) {
          this.#run = null;
          this.#started = null;
        }
      },
    );
    this.#run = run;
    const started = run
      .call({
        command: "start",
        options: {
          manifest: this.#manifest,
          files,
          mirrors: (this.#options.mirrors ?? []).map((m) => this.#folderUrl(m)),
          threads: this.#options.threads,
          fetch: this.#options.fetch ?? "all",
          stallMs: this.#options.hostStallMs ?? HOST_STALL_MS,
        },
      })
      .then((reply) => {
        if ("failure" in reply) {
          const why = asError(reply.failure);
          run.end(why);
          throw why;
        }
        return run;
      });
    this.#started = started;
    started.catch(() => undefined);
    return started;
  }

  /** Starts the worker and fetches what the proofs need, once; call it when the page opens so the first proof is
   *  warm. A failed start is tried again on the next call. */
  async warmUp(): Promise<void> {
    const run = await this.#start();
    if ((this.#options.fetch ?? "all") !== "all") return;
    const reply = await run.call({ command: "fetch" });
    if ("failure" in reply) throw asError(reply.failure);
  }

  async #prove(
    circuit: UserCircuit,
    input: CircomInput,
  ): Promise<BrowserProofData> {
    let reply: Reply;
    try {
      const run = await this.#start();
      reply = await run.call({ command: "prove", circuit, input });
    } catch (err) {
      if (err instanceof ProverFileError) throw err;
      throw new ProofError(
        circuit,
        err instanceof Error ? err.message : String(err),
        err,
      );
    }
    if ("failure" in reply) throw asError(reply.failure);
    if (!("proof" in reply))
      throw new ProofError(circuit, "the prover answered without a proof");
    const { proof, publicInputs, timings } = reply.proof;
    return { proof, publicInputs, verified: true, timings };
  }

  deposit = async (w: DepositWitness): Promise<BrowserProofData> =>
    this.#prove("deposit", depositInputs(w));
  transfer = async (w: TransferWitness): Promise<BrowserProofData> =>
    this.#prove("transfer", transferInputs(w));
  split = async (w: SplitWitness): Promise<BrowserProofData> =>
    this.#prove("split", splitInputs(w));
  join = async (w: JoinWitness): Promise<BrowserProofData> =>
    this.#prove("join", joinInputs(w));
  withdraw = async (w: WithdrawWitness): Promise<BrowserProofData> =>
    this.#prove("withdraw", withdrawInputs(w));
  posting = async (w: PostingWitness): Promise<BrowserProofData> =>
    this.#prove("posting", postingInputs(w));
  keystoreRegister = async (
    w: KeystoreRegisterInputs,
  ): Promise<BrowserProofData> =>
    this.#prove("keystore_register", keystoreRegisterInputs(w));
  keystoreRotate = async (w: KeystoreRotateInputs): Promise<BrowserProofData> =>
    this.#prove("keystore_rotate", keystoreRotateInputs(w));
  swapSide = async (w: SwapSideInputs): Promise<BrowserProofData> =>
    this.#prove("kage_side", swapSideInputs(w));

  /** Checks another party's proof under the circuit's own pinned key, so a proof of any other circuit is refused. */
  async verify(
    circuit: string,
    proof: Pick<ProofData, "proof" | "publicInputs">,
  ): Promise<boolean> {
    const run = await this.#start();
    const reply = await run.call({
      command: "verify",
      circuit,
      proof: proof.proof,
      publicInputs: proof.publicInputs,
    });
    if ("failure" in reply) throw asError(reply.failure);
    if (!("accepted" in reply))
      throw new ProofError(circuit, "the prover answered without a verdict");
    return reply.accepted;
  }

  /** Stops the worker and frees its memory; a proof in hand fails. The next proof starts it again. */
  async close(): Promise<void> {
    this.#run?.end(new Error("the prover was closed"));
  }
}
