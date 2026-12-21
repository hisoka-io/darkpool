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
}

const hex = (bytes: ArrayBuffer): string =>
  Array.from(new Uint8Array(bytes), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");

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
      const res = await fetch(url, {
        headers: { Range: `bytes=0-${bytes - 1}` },
      });
      if (!res.ok) {
        failures.push(`${url}: HTTP ${res.status}`);
        continue;
      }
      // A host that ignores the range serves the whole file, which starts with the same bytes.
      const body = new Uint8Array((await res.arrayBuffer()).slice(0, bytes));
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

export class BrowserProver {
  readonly #options: BrowserProverOptions;
  #ready: Promise<Barretenberg> | null = null;

  constructor(options: BrowserProverOptions) {
    this.#options = options;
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
      this.#options.noirWasm(),
    ]);
    const api = await Barretenberg.new({
      backend: BackendType.WasmWorker,
      threads:
        this.#options.threads ??
        Math.min(navigator.hardwareConcurrency || 1, MAX_BROWSER_THREADS),
      skipSrsInit: true,
    });
    await api.srsInitSrs({ pointsBuf: g1, numPoints: SRS_POINTS, g2Point: g2 });
    return api;
  }

  /** Downloads and starts everything a proof needs, once; call it when the page opens so the first proof is warm.
   *  A failed start is tried again on the next call. */
  async warmUp(): Promise<void> {
    await this.#api();
  }

  #api(): Promise<Barretenberg> {
    this.#ready ??= this.#start().catch((err: unknown) => {
      this.#ready = null;
      throw err;
    });
    return this.#ready;
  }

  async #prove(name: NoteCircuit, inputs: InputMap): Promise<ProofData> {
    const api = await this.#api();
    const circuit = CIRCUITS[name] as unknown as CompiledCircuit;
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    let proof: Awaited<ReturnType<typeof backend.generateProof>>;
    let verified: boolean;
    try {
      const { witness } = await new Noir(circuit).execute(inputs);
      proof = await backend.generateProof(witness, { verifierTarget: "evm" });
      verified = await backend.verifyProof(proof, { verifierTarget: "evm" });
    } catch (err) {
      throw new ProofError(
        name,
        err instanceof Error ? err.message : String(err),
        err,
      );
    }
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

  /** Stops the worker and frees its memory. The next proof starts it again. */
  async close(): Promise<void> {
    const ready = this.#ready;
    this.#ready = null;
    if (ready !== null) await (await ready).destroy();
  }
}
