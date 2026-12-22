/**
 * The browser prover: the wallet's five note circuits proved in the page with bb.js's WASM worker. Every bb.js and
 * noir_js call of a page sits in this file. The bundler serves two WASM files of noir_js itself, so the page hands in
 * the loader for them (`noirWasm`).
 *
 * The page is served with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`
 * for a threaded proof; without them the same proof runs on one thread.
 */
import { BackendType, Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { type CompiledCircuit, type InputMap, Noir } from "@noir-lang/noir_js";
import type {
  DepositWitness,
  JoinWitness,
  SplitWitness,
  TransferWitness,
  WithdrawWitness,
} from "@hisoka/wallets/tx";
import {
  ProofError,
  SrsIntegrityError,
  UnverifiedProofError,
} from "./errors.js";
import { circuit as depositCircuit } from "./generated/deposit_circuit.js";
import { circuit as joinCircuit } from "./generated/join_circuit.js";
import { circuit as splitCircuit } from "./generated/split_circuit.js";
import { circuit as transferCircuit } from "./generated/transfer_circuit.js";
import { circuit as withdrawCircuit } from "./generated/withdraw_circuit.js";
import {
  depositInputs,
  joinInputs,
  splitInputs,
  transferInputs,
  withdrawInputs,
} from "./inputs.js";
import {
  SRS_G1_CHUNK_POINTS,
  SRS_G1_CHUNK_SHA256,
  SRS_G2_SHA256,
  SRS_HOSTS,
} from "./srs-pins.js";
import type { ProofData } from "./types.js";

export {
  ProofError,
  ProofInputError,
  SrsIntegrityError,
  UnverifiedProofError,
} from "./errors.js";
export type { ProofData } from "./types.js";

const CIRCUITS = {
  deposit: depositCircuit,
  transfer: transferCircuit,
  split: splitCircuit,
  join: joinCircuit,
  withdraw: withdrawCircuit,
};
type NoteCircuit = keyof typeof CIRCUITS;

/** Threads past this add little to a circuit of this size and cost memory. */
export const MAX_BROWSER_THREADS = 8;

/** A proof takes seconds even on a slow phone. bb.js does not say when its worker is gone: past this it is. */
export const ANSWER_TIMEOUT_MS = 90_000;
/** A worker that is gone cannot be stopped either. */
const CLOSE_TIMEOUT_MS = 5_000;
/** A host that sends nothing for this long gives way to the next one. */
const HOST_STALL_MS = 15_000;

/** One pinned chunk covers the five note circuits (log2 15 at most, blinded). */
const SRS_POINTS = SRS_G1_CHUNK_POINTS;
const G1_COMPRESSED_POINT_BYTES = 32;
const SRS_CACHE = "howl-srs";

export interface BrowserProverOptions {
  /** Loads noir_js's two WASM files, for example
   *  `() => Promise.all([initACVM(fetch(acvmUrl)), initNoirC(fetch(noircUrl))])`. */
  readonly noirWasm: () => Promise<unknown>;
  /** Defaults to the machine's threads, `MAX_BROWSER_THREADS` at most. */
  readonly threads?: number;
  /** Where the reference points are served; the page's own origin works too. Every byte is checked against its pin. */
  readonly srsHosts?: readonly string[];
  /** How long the worker may take over one proof or its start before it counts as gone; `ANSWER_TIMEOUT_MS` unless set. */
  readonly answerTimeoutMs?: number;
}

const hex = (bytes: ArrayBuffer): string =>
  Array.from(new Uint8Array(bytes), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");

/** Settles with `work`, or fails once `ms` pass without it. */
function within<T>(
  work: Promise<T>,
  ms: number,
  late: () => Error,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    work,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(late()), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

/** The first `bytes` of `url`, given up when the host goes quiet. */
async function firstBytes(
  url: string,
  bytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const stop = new AbortController();
  const quiet = () => new Error(`nothing for ${HOST_STALL_MS} ms`);
  try {
    const res = await within(
      fetch(url, {
        headers: { Range: `bytes=0-${bytes - 1}` },
        signal: stop.signal,
      }),
      HOST_STALL_MS,
      quiet,
    );
    if (!res.ok || res.body === null) throw new Error(`HTTP ${res.status}`);
    const body = new Uint8Array(bytes);
    const reader = res.body.getReader();
    let got = 0;
    while (got < bytes) {
      const { done, value } = await within(reader.read(), HOST_STALL_MS, quiet);
      if (done) break;
      // A host that ignores the range sends the whole file, which starts with the same bytes.
      const part = value.subarray(0, bytes - got);
      body.set(part, got);
      got += part.length;
    }
    return body.subarray(0, got);
  } finally {
    stop.abort();
  }
}

/** One pinned SRS file: from the page's cache, else from the first host that serves the pinned bytes. */
async function pinnedFile(
  file: string,
  bytes: number,
  sha256: string,
  hosts: readonly string[],
): Promise<Uint8Array<ArrayBuffer>> {
  const matches = async (body: Uint8Array<ArrayBuffer>): Promise<boolean> =>
    body.length === bytes &&
    hex(await crypto.subtle.digest("SHA-256", body)) === sha256;
  const cache =
    typeof caches === "undefined"
      ? null
      : await caches.open(SRS_CACHE).catch(() => null);
  const key = `/${SRS_CACHE}/${sha256}`;
  const held = await cache?.match(key);
  if (held !== undefined) {
    const body = new Uint8Array(await held.arrayBuffer());
    if (await matches(body)) return body;
  }
  const failures: string[] = [];
  for (const host of hosts) {
    const url = `${host}/${file}`;
    try {
      const body = await firstBytes(url, bytes);
      if (await matches(body)) {
        await cache?.put(key, new Response(body)).catch(() => undefined);
        return body;
      }
      failures.push(`${url}: ${body.length} bytes that do not match the pin`);
    } catch (err) {
      failures.push(
        `${url}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  throw new SrsIntegrityError(
    file,
    `no host served the pinned bytes (${failures.join("; ")})`,
  );
}

/** One run of the prover's worker: `ended` fails when it is closed or given up. */
class Life {
  end: (why: Error) => void = () => undefined;
  readonly ended = new Promise<never>((_, reject) => {
    this.end = reject;
  });

  constructor() {
    this.ended.catch(() => undefined);
  }
}

const noAnswer = (what: string, ms: number): Error =>
  new Error(`${what}: the prover gave no answer in ${ms / 1000} s; try again`);

export class BrowserProver {
  readonly #options: BrowserProverOptions;
  #ready: Promise<Barretenberg> | null = null;
  #life = new Life();

  constructor(options: BrowserProverOptions) {
    this.#options = options;
  }

  get #answerMs(): number {
    return this.#options.answerTimeoutMs ?? ANSWER_TIMEOUT_MS;
  }

  async #start(): Promise<Barretenberg> {
    const hosts = this.#options.srsHosts ?? SRS_HOSTS;
    const [g1, g2] = await Promise.all([
      pinnedFile(
        "g1_compressed.dat",
        SRS_POINTS * G1_COMPRESSED_POINT_BYTES,
        SRS_G1_CHUNK_SHA256[0],
        hosts,
      ),
      pinnedFile("g2.dat", 128, SRS_G2_SHA256, hosts),
      within(this.#options.noirWasm(), this.#answerMs, () =>
        noAnswer("the circuit files", this.#answerMs),
      ),
    ]);
    const threads =
      this.#options.threads ??
      Math.min(navigator.hardwareConcurrency || 1, MAX_BROWSER_THREADS);
    const running = (async () => {
      const api = await Barretenberg.new({
        backend: BackendType.WasmWorker,
        threads,
        skipSrsInit: true,
      });
      await api.srsInitSrs({
        pointsBuf: g1,
        numPoints: SRS_POINTS,
        g2Point: g2,
      });
      return api;
    })();
    return within(running, this.#answerMs, () =>
      noAnswer("start", this.#answerMs),
    );
  }

  /** Downloads and starts everything a proof needs, once; call it when the page opens so the first proof is warm.
   *  A failed start is tried again on the next call. */
  async warmUp(): Promise<void> {
    await this.#api();
  }

  #api(): Promise<Barretenberg> {
    if (this.#ready === null) {
      const ready = this.#start();
      this.#ready = ready;
      ready.catch(() => {
        if (this.#ready === ready) this.#ready = null;
      });
    }
    return Promise.race([this.#ready, this.#life.ended]);
  }

  /** Fails what runs in the worker and lets go of it, so the next proof starts a new one. */
  #leave(why: Error): Promise<Barretenberg> | null {
    const ready = this.#ready;
    this.#ready = null;
    this.#life.end(why);
    this.#life = new Life();
    return ready;
  }

  async #prove(name: NoteCircuit, inputs: InputMap): Promise<ProofData> {
    const api = await this.#api();
    const circuit = CIRCUITS[name] as unknown as CompiledCircuit;
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const work = (async () => {
      const { witness } = await new Noir(circuit).execute(inputs);
      const proof = await backend.generateProof(witness, {
        verifierTarget: "evm",
      });
      const verified = await backend.verifyProof(proof, {
        verifierTarget: "evm",
      });
      return { proof, verified };
    })();
    let made: Awaited<typeof work>;
    try {
      made = await within(
        Promise.race([work, this.#life.ended]),
        this.#answerMs,
        () => {
          const late = noAnswer(name, this.#answerMs);
          void this.#leave(late);
          return late;
        },
      );
    } catch (err) {
      throw new ProofError(
        name,
        err instanceof Error ? err.message : String(err),
        err,
      );
    }
    const { proof, verified } = made;
    if (!verified) throw new UnverifiedProofError(name);
    return { proof: proof.proof, publicInputs: proof.publicInputs, verified };
  }

  deposit = async (w: DepositWitness): Promise<ProofData> =>
    this.#prove("deposit", depositInputs(w));
  transfer = async (w: TransferWitness): Promise<ProofData> =>
    this.#prove("transfer", transferInputs(w));
  split = async (w: SplitWitness): Promise<ProofData> =>
    this.#prove("split", splitInputs(w));
  join = async (w: JoinWitness): Promise<ProofData> =>
    this.#prove("join", joinInputs(w));
  withdraw = async (w: WithdrawWitness): Promise<ProofData> =>
    this.#prove("withdraw", withdrawInputs(w));

  /** Stops the worker and frees its memory; a proof in hand fails. The next proof starts it again. */
  async close(): Promise<void> {
    const ready = this.#leave(new Error("the prover was closed"));
    if (ready === null) return;
    await within(
      ready.then((api) => api.destroy()),
      CLOSE_TIMEOUT_MS,
      () => noAnswer("close", CLOSE_TIMEOUT_MS),
    ).catch(() => undefined);
  }
}
