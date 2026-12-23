import { CircomWitnessError } from "../circom/errors.js";
import {
  CircomWitnessCalculator,
  type CircomInput,
} from "../circom/witness.js";
import { ProverFileError } from "../errors.js";
import { type FileStore, PinnedFiles } from "./files.js";
import {
  type CircuitFiles,
  circuitFiles,
  type PinnedFile,
  type ProverManifest,
} from "./manifest.js";
import type {
  ProverProgress,
  StartOptions,
  WorkerFailure,
  WorkerProof,
} from "./protocol.js";

/** Threads past this add little to circuits of this size and cost memory. */
export const MAX_BROWSER_THREADS = 8;

const WORD_BYTES = 32;

export interface WasmProof {
  readonly proof: Uint8Array;
  readonly publicWords: Uint8Array;
  free(): void;
}

export interface WasmProver {
  /** Fills `wtns` with zeros before it returns. */
  prove(wtns: Uint8Array): WasmProof;
  free(): void;
}

export interface WasmVerifier {
  verify(proof: Uint8Array, publicWords: Uint8Array): boolean;
  free(): void;
}

/** The JavaScript module wasm-bindgen writes for the prover. */
export interface ProverModule {
  default(input: { module_or_path: BufferSource }): Promise<unknown>;
  initThreadPool?(threads: number): Promise<unknown>;
  threadCount(): number;
  Prover: new (bundle: Uint8Array, sha256: string) => WasmProver;
  Verifier: new (vk: Uint8Array, sha256: string) => WasmVerifier;
}

export interface SessionDeps {
  readonly fetch: typeof fetch;
  /** Opens the place checked files are kept between visits; null when the browser has none. */
  readonly openStore: () => Promise<FileStore | null>;
  readonly importModule: (url: string) => Promise<ProverModule>;
  /** Whether the page may share memory between threads. */
  readonly isolated: boolean;
  readonly hardwareThreads: number;
  readonly now: () => number;
  readonly emit: (progress: ProverProgress) => void;
}

/** What crosses to the page in place of an error object. */
export class SessionFailure extends Error {
  constructor(readonly failure: WorkerFailure) {
    super(failure.message);
    this.name = "SessionFailure";
  }
}

interface LoadedKey {
  readonly circuit: string;
  readonly calculator: CircomWitnessCalculator;
  readonly prover: WasmProver;
}

const hexWord = (bytes: Uint8Array): `0x${string}` =>
  `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;

const text = (err: unknown): string =>
  err instanceof Error ? err.message : String(err);

function failed(
  circuit: string,
  kind: "input" | "unverified" | "proof",
  message: string,
): SessionFailure {
  return new SessionFailure({ kind, circuit, message });
}

/** The prover as its worker runs it: one build of the wasm, the files by their pins, one loaded key at a time. */
export class ProverSession {
  readonly #deps: SessionDeps;
  #manifest: ProverManifest | null = null;
  #files: PinnedFiles | null = null;
  #module: ProverModule | null = null;
  #fetchUsed = false;
  #loaded: LoadedKey | null = null;
  readonly #verifiers = new Map<string, WasmVerifier>();
  #fetching: Promise<void> | null = null;
  #arrivals = new Map<string, Promise<void>>();
  #download = { loaded: 0, total: 0 };

  constructor(deps: SessionDeps) {
    this.#deps = deps;
  }

  async start(options: StartOptions): Promise<void> {
    const { manifest } = options;
    this.#manifest = manifest;
    this.#fetchUsed = options.fetch === "used";
    const files = new PinnedFiles({
      base: options.files,
      fetch: this.#deps.fetch,
      store: await this.#deps.openStore(),
      stallMs: options.stallMs,
      received: (file, bytes) => {
        this.#download.loaded += bytes;
        this.#deps.emit({
          stage: "download",
          file: file.path,
          ...this.#download,
        });
      },
    });
    this.#files = files;
    const asked =
      options.threads ??
      Math.min(this.#deps.hardwareThreads, MAX_BROWSER_THREADS);
    const build = this.#deps.isolated && asked > 1 ? "threads" : "single";
    await this.#expect([manifest[build].wasm]);
    const wasm = await files.read(manifest[build].wasm);
    const module = await this.#deps.importModule(
      new URL(manifest[build].script.path, options.files).href,
    );
    await module.default({ module_or_path: wasm });
    if (build === "threads") {
      if (module.initThreadPool === undefined)
        throw new ProverFileError(
          manifest.threads.script.path,
          "is not the threaded build: it has no initThreadPool",
        );
      await module.initThreadPool(asked);
    }
    this.#module = module;
    this.#deps.emit({ stage: "ready", build, threads: module.threadCount() });
  }

  /** Adds the bytes still to fetch for `files` to the progress total. */
  async #expect(files: readonly PinnedFile[]): Promise<void> {
    const store = this.#need(this.#files);
    for (const file of files)
      if (!(await store.holds(file))) this.#download.total += file.bytes;
  }

  #need<T>(v: T | null): T {
    if (v === null)
      throw new SessionFailure({
        kind: "file",
        file: "worker",
        message: "the prover was asked to work before it was started",
      });
    return v;
  }

  /** Every circuit's files, one after the other in the manifest's order; a failed run is tried again by the next
   *  call. */
  fetchAll(): Promise<void> {
    if (this.#fetching === null) {
      const files = this.#need(this.#files);
      const all = this.#need(this.#manifest).circuits.flatMap(circuitFiles);
      const arrivals = new Map<string, Promise<void>>();
      let run = this.#expect(all);
      for (const file of all) {
        run = run.then(() => files.ensure(file));
        run.catch(() => undefined);
        arrivals.set(file.sha256, run);
      }
      this.#fetching = run;
      this.#arrivals = arrivals;
      run.catch(() => {
        if (this.#fetching === run) this.#fetching = null;
      });
    }
    return this.#fetching;
  }

  /** Settles once the circuit's own files are kept, while the fetch of the others goes on. */
  async #arrived(c: CircuitFiles): Promise<void> {
    const files = this.#need(this.#files);
    if (this.#fetchUsed) {
      await this.#expect(circuitFiles(c));
      await files.ensureAll(circuitFiles(c));
      return;
    }
    void this.fetchAll();
    await this.#arrivals.get(c.bundle.sha256);
  }

  async #load(c: CircuitFiles): Promise<LoadedKey> {
    if (this.#loaded?.circuit === c.name) return this.#loaded;
    const files = this.#need(this.#files);
    const module = this.#need(this.#module);
    await this.#arrived(c);
    this.#loaded?.prover.free();
    this.#loaded = null;
    const calculator = await CircomWitnessCalculator.load(
      await files.read(c.calculator),
    );
    const prover = new module.Prover(
      await files.read(c.bundle),
      c.bundle.sha256,
    );
    this.#loaded = { circuit: c.name, calculator, prover };
    return this.#loaded;
  }

  /** The circuit's verifier; every one stays loaded, a verifying key is a few kilobytes. */
  async #verifier(c: CircuitFiles): Promise<WasmVerifier> {
    const held = this.#verifiers.get(c.name);
    if (held !== undefined) return held;
    await this.#arrived(c);
    const verifier = new (this.#need(this.#module).Verifier)(
      await this.#need(this.#files).read(c.vk),
      c.vk.sha256,
    );
    this.#verifiers.set(c.name, verifier);
    return verifier;
  }

  #circuit(circuit: string): CircuitFiles {
    const c = this.#need(this.#manifest).circuits.find(
      (x) => x.name === circuit,
    );
    if (c === undefined)
      throw failed(circuit, "input", "the prover manifest has no such circuit");
    return c;
  }

  /** Whether another party's proof holds under this circuit's pinned key; bytes that are no proof at all are
   *  refused like a proof that fails. */
  async verify(
    circuit: string,
    proof: Uint8Array,
    publicInputs: readonly string[],
  ): Promise<boolean> {
    const c = this.#circuit(circuit);
    const verifier = await this.#verifier(c);
    this.#deps.emit({ stage: "verify", circuit });
    if (
      publicInputs.length !== c.publicWords ||
      !publicInputs.every((w) => WORD.test(w))
    )
      return false;
    const words = new Uint8Array(WORD_BYTES * publicInputs.length);
    publicInputs.forEach((w, i) => {
      for (let j = 0; j < WORD_BYTES; j++)
        words[WORD_BYTES * i + j] = parseInt(w.slice(2 + 2 * j, 4 + 2 * j), 16);
    });
    try {
      return verifier.verify(proof, words);
    } catch {
      return false;
    }
  }

  async prove(circuit: string, input: CircomInput): Promise<WorkerProof> {
    const { now, emit } = this.#deps;
    const c = this.#circuit(circuit);
    let at = now();
    const lap = (): number => {
      const t = now();
      const ms = t - at;
      at = t;
      return ms;
    };

    emit({ stage: "key", circuit });
    const key = await this.#load(c);
    const verifier = await this.#verifier(c);
    const keyMs = lap();

    emit({ stage: "witness", circuit });
    const witness = await key.calculator.calculate(input).catch((err) => {
      throw failed(
        circuit,
        err instanceof CircomWitnessError && err.kind === "bad-input"
          ? "input"
          : "proof",
        text(err),
      );
    });
    const statement = witness.values
      .slice(1, 1 + c.publicWords)
      .map((w) => `0x${w.toString(16).padStart(2 * WORD_BYTES, "0")}`);
    (witness.values as bigint[]).fill(0n);
    const witnessMs = lap();

    emit({ stage: "prove", circuit });
    let proof: Uint8Array;
    let words: Uint8Array;
    try {
      const made = key.prover.prove(witness.wtns);
      proof = made.proof;
      words = made.publicWords;
      made.free();
    } catch (err) {
      throw failed(circuit, "proof", text(err));
    } finally {
      witness.wtns.fill(0);
    }
    const publicInputs = Array.from(
      { length: words.length / WORD_BYTES },
      (_, i) => hexWord(words.subarray(WORD_BYTES * i, WORD_BYTES * (i + 1))),
    );
    if (
      publicInputs.length !== statement.length ||
      publicInputs.some((w, i) => w !== statement[i])
    )
      throw failed(
        circuit,
        "proof",
        `the proof's ${publicInputs.length} public words are not the ${statement.length} words the witness computed`,
      );
    const proveMs = lap();

    emit({ stage: "verify", circuit });
    let verified: boolean;
    try {
      verified = verifier.verify(proof, words);
    } catch (err) {
      throw failed(circuit, "proof", text(err));
    }
    if (!verified)
      throw failed(
        circuit,
        "unverified",
        "the proof does not verify under the pinned key",
      );
    return {
      proof,
      publicInputs,
      timings: { keyMs, witnessMs, proveMs, verifyMs: lap() },
    };
  }
}

const WORD = /^0x[0-9a-f]{64}$/;

/** The failure to send to the page for anything a session throws. */
export function asFailure(err: unknown): WorkerFailure {
  if (err instanceof SessionFailure) return err.failure;
  if (err instanceof ProverFileError)
    return { kind: "file", file: err.file, message: err.message };
  return { kind: "file", file: "worker", message: text(err) };
}
