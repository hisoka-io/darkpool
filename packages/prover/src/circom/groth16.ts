import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Readable } from "node:stream";
import { CIRCUITS_DIR, PROVER_TIMEOUT_MS } from "../config.js";
import {
  ownChild,
  withSecretWorkdir,
  withUnnamedFile,
} from "../secretWorkdir.js";
import { CircomProverError } from "./errors.js";
import { BLS12_381_R } from "./witness.js";

export type Hex = `0x${string}`;

export interface Groth16Proof {
  /** A (G1) || B (G2) || C (G1) in EIP-2537 encoding: 0x + 512 bytes, the verifier's calldata. */
  readonly proof: Hex;
  /** Public outputs then public inputs, each a 32-byte big-endian word below r. */
  readonly publicInputs: readonly Hex[];
}

export interface ProverBinaryOptions {
  /** Path of the howl-circom-prover binary; defaults to HOWL_CIRCOM_PROVER, then circuits-circom/.tools. */
  readonly prover?: string;
  /** Defaults to PROVER_TIMEOUT_MS. */
  readonly timeoutMs?: number;
}

const PROOF_FORMAT = "howl-groth16-proof-v1";
const CURVE = "BLS12-381";
const PROOF_HEX = /^[0-9a-f]{1024}$/;
const WORD_HEX = /^[0-9a-f]{64}$/;
const EXIT_REJECT = 1;
const WORKDIR = "howl-groth16-";
const LINKED_PROVER = path.join(CIRCUITS_DIR, ".tools", "howl-circom-prover");
const MAX_OUTPUT_BYTES = 1 << 24;
const WITNESS_FD = 3;

/** HOWL_CIRCOM_PROVER, else the binary linked in the circuits' own .tools folder. */
export function defaultProverPath(): string {
  const fromEnv = process.env.HOWL_CIRCOM_PROVER;
  if (fromEnv) return fromEnv;
  if (!existsSync(LINKED_PROVER))
    throw new CircomProverError(
      "lookup",
      `no prover binary: set HOWL_CIRCOM_PROVER or link one at ${LINKED_PROVER}`,
    );
  return LINKED_PROVER;
}

interface RunResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Runs the prover; `witnessFd`, when given, is the child's descriptor WITNESS_FD. */
function runProver(
  command: string,
  args: readonly string[],
  opts: ProverBinaryOptions & { readonly signal?: AbortSignal },
  witnessFd?: number,
): Promise<RunResult> {
  opts.signal?.throwIfAborted();
  const bin = opts.prover ?? defaultProverPath();
  const timeoutMs = opts.timeoutMs ?? PROVER_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const child = spawn(bin, [command, ...args], {
      stdio: [
        "ignore",
        "pipe",
        "pipe",
        ...(witnessFd === undefined ? [] : [witnessFd]),
      ],
    });
    ownChild(child);
    let stopped: string | null = null;
    const stop = (why: string) => {
      stopped ??= why;
      child.kill("SIGKILL");
    };
    const abort = () => stop("cancelled");
    opts.signal?.addEventListener("abort", abort, { once: true });
    const timer = setTimeout(
      () => stop(`killed after ${timeoutMs} ms`),
      timeoutMs,
    );
    const collect = (stream: Readable | null): (() => string) => {
      const chunks: Buffer[] = [];
      let size = 0;
      stream?.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_OUTPUT_BYTES)
          stop(`killed after ${MAX_OUTPUT_BYTES} bytes of output`);
        else chunks.push(chunk);
      });
      return () => Buffer.concat(chunks).toString("utf8");
    };
    const stdout = collect(child.stdout);
    const stderr = collect(child.stderr);
    const refuse = (why: string) =>
      reject(new CircomProverError(command, why, undefined, stderr()));
    child.once("error", (err: NodeJS.ErrnoException) => {
      stopped ??= `cannot run ${bin} (${err.code ?? err.message})`;
    });
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", abort);
      if (stopped !== null || code === null)
        refuse(stopped ?? `ended by ${signal}`);
      else resolve({ code, stdout: stdout(), stderr: stderr() });
    });
  });
}

function word(command: string, h: string, i: number): Hex {
  if (!WORD_HEX.test(h) || BigInt(`0x${h}`) >= BLS12_381_R) {
    throw new CircomProverError(
      command,
      `public input ${i} is not a 32-byte word below the scalar order`,
    );
  }
  return `0x${h}`;
}

export function parseProofJson(command: string, text: string): Groth16Proof {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    throw new CircomProverError(
      command,
      `proof file is not JSON (${e instanceof Error ? e.message : String(e)})`,
    );
  }
  const d = doc as {
    format?: unknown;
    curve?: unknown;
    proof?: unknown;
    public_inputs?: unknown;
  };
  if (d.format !== PROOF_FORMAT || d.curve !== CURVE) {
    throw new CircomProverError(
      command,
      `proof file is not ${PROOF_FORMAT} on ${CURVE}`,
    );
  }
  if (typeof d.proof !== "string" || !PROOF_HEX.test(d.proof)) {
    throw new CircomProverError(
      command,
      "proof is not 512 bytes of lowercase hex",
    );
  }
  if (
    !Array.isArray(d.public_inputs) ||
    !d.public_inputs.every((x): x is string => typeof x === "string")
  ) {
    throw new CircomProverError(
      command,
      "public_inputs is not an array of strings",
    );
  }
  return {
    proof: `0x${d.proof}`,
    publicInputs: d.public_inputs.map((h, i) => word(command, h, i)),
  };
}

async function readProof(file: string): Promise<string> {
  try {
    return await readFile(file, "utf8");
  } catch (e) {
    throw new CircomProverError(
      "prove",
      `exited 0 without a proof file (${e instanceof Error ? e.message : String(e)})`,
    );
  }
}

/** The verdict in the prover's own report, which must agree with its exit code. */
function acceptedInReport(r: RunResult): boolean {
  let doc: unknown;
  try {
    doc = JSON.parse(r.stdout);
  } catch {
    doc = undefined;
  }
  const report = doc as { command?: unknown; accepted?: unknown } | undefined;
  const accepted = r.code === 0;
  if (report?.command !== "verify" || report.accepted !== accepted) {
    throw new CircomProverError(
      "verify",
      `exited ${r.code} without a matching verdict on stdout`,
      r.code,
      r.stderr,
    );
  }
  return accepted;
}

/** Proves through the Rust prover, which refuses an unsatisfied witness and self-verifies before writing the proof. */
export async function prove(
  args: {
    readonly r1cs: string;
    readonly wtns: Uint8Array;
    readonly pk: string;
  } & ProverBinaryOptions,
): Promise<Groth16Proof> {
  return withSecretWorkdir(WORKDIR, async (dir) => {
    const proofFile = path.join(dir, "proof.json");
    const r = await withUnnamedFile(dir, args.wtns, (fd) =>
      runProver(
        "prove",
        [args.r1cs, `/dev/fd/${WITNESS_FD}`, args.pk, proofFile],
        args,
        fd,
      ),
    );
    if (r.code !== 0)
      throw new CircomProverError(
        "prove",
        `exited ${r.code}`,
        r.code,
        r.stderr,
      );
    return parseProofJson("prove", await readProof(proofFile));
  });
}

/** True when the proof verifies under vk.bin, false when it is rejected; throws when the inputs are malformed. */
export async function verify(
  args: {
    readonly vk: string | Uint8Array;
    readonly proof: Groth16Proof;
    readonly signal?: AbortSignal;
  } & ProverBinaryOptions,
): Promise<boolean> {
  args.signal?.throwIfAborted();
  const { proof, publicInputs } = args.proof;
  if (!PROOF_HEX.test(proof.slice(2)) || !proof.startsWith("0x")) {
    throw new CircomProverError(
      "verify",
      "proof is not 0x + 512 bytes of lowercase hex",
    );
  }
  const words = publicInputs.map((h, i) => {
    if (!h.startsWith("0x"))
      throw new CircomProverError(
        "verify",
        `public input ${i} has no 0x prefix`,
      );
    return word("verify", h.slice(2), i).slice(2);
  });
  return withSecretWorkdir(WORKDIR, async (dir) => {
    const proofFile = path.join(dir, "proof.json");
    const doc = {
      format: PROOF_FORMAT,
      curve: CURVE,
      proof: proof.slice(2),
      public_inputs: words,
    };
    await writeFile(proofFile, JSON.stringify(doc));
    const r =
      typeof args.vk === "string"
        ? await runProver("verify", [args.vk, proofFile], args)
        : await withUnnamedFile(dir, args.vk, (fd) =>
            runProver("verify", [`/dev/fd/${WITNESS_FD}`, proofFile], args, fd),
          );
    if (r.code === 0 || r.code === EXIT_REJECT) return acceptedInReport(r);
    throw new CircomProverError("verify", `exited ${r.code}`, r.code, r.stderr);
  });
}
