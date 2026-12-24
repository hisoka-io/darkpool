import type { CircomInput } from "../circom/witness.js";
import type { ProverManifest } from "./manifest.js";

/** `all`: every circuit's files are fetched in the manifest's order, and no key is loaded and nothing proved until
 *  the last of them is in, so whoever serves them sees the same requests at the same pace for every action. `used`: only the files of a circuit when it is first proved, which tells
 *  the server the action. */
export type KeyFetch = "all" | "used";

export interface StartOptions {
  readonly manifest: ProverManifest;
  /** The folder the files are served from, ending in a slash. */
  readonly files: string;
  /** More folders with the same key files, each ending in a slash, asked in this order when the one before fails. */
  readonly mirrors: readonly string[];
  readonly threads?: number;
  readonly fetch: KeyFetch;
  readonly stallMs: number;
}

export type ProverProgress =
  | {
      readonly stage: "download";
      readonly file: string;
      /** Bytes fetched so far and the bytes this fetch is for, over all files. */
      readonly loaded: number;
      readonly total: number;
    }
  | {
      readonly stage: "ready";
      readonly build: "threads" | "single";
      readonly threads: number;
    }
  | {
      readonly stage: "key" | "witness" | "prove" | "verify";
      readonly circuit: string;
    };

export interface ProofTimings {
  /** Reading and decoding the key; 0 when the circuit's key was already loaded. */
  readonly keyMs: number;
  readonly witnessMs: number;
  readonly proveMs: number;
  readonly verifyMs: number;
}

export interface WorkerProof {
  readonly proof: Uint8Array;
  readonly publicInputs: string[];
  readonly timings: ProofTimings;
}

export type WorkerFailure =
  | { readonly kind: "file"; readonly file: string; readonly message: string }
  | {
      readonly kind: "input" | "unverified" | "proof";
      readonly circuit: string;
      readonly message: string;
    };

export type WorkerRequest =
  | {
      readonly id: number;
      readonly command: "start";
      readonly options: StartOptions;
    }
  | { readonly id: number; readonly command: "fetch" }
  | {
      readonly id: number;
      readonly command: "prove";
      readonly circuit: string;
      readonly input: CircomInput;
    }
  | {
      readonly id: number;
      readonly command: "verify";
      readonly circuit: string;
      readonly proof: Uint8Array;
      readonly publicInputs: readonly string[];
    };

export type WorkerReply =
  | { readonly progress: ProverProgress }
  | { readonly id: number; readonly proof: WorkerProof }
  | { readonly id: number; readonly done: true }
  | { readonly id: number; readonly accepted: boolean }
  | { readonly id: number; readonly failure: WorkerFailure };
