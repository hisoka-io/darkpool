import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ownChild, withSecretWorkdir } from "../secretWorkdir.js";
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
  readonly timeoutMs?: number;
}

const PROOF_FORMAT = "howl-groth16-proof-v1";
const CURVE = "BLS12-381";
const PROOF_HEX = /^[0-9a-f]{1024}$/;
const WORD_HEX = /^[0-9a-f]{64}$/;
const EXIT_REJECT = 1;
const WORKDIR = "howl-groth16-";
const LINKED_PROVER = path.join(
  "circuits-circom",
  ".tools",
  "howl-circom-prover",
);

/** HOWL_CIRCOM_PROVER, else the binary linked in the workspace's circuits-circom/.tools. */
export function defaultProverPath(): string {
  const fromEnv = process.env.HOWL_CIRCOM_PROVER;
  if (fromEnv) return fromEnv;
  // src/circom and the bundled dist sit at different depths below packages.
  let dir = path.dirname(fileURLToPath(import.meta.url));
  while (dir !== path.dirname(dir)) {
    const linked = path.join(dir, LINKED_PROVER);
    if (existsSync(linked)) return linked;
    dir = path.dirname(dir);
  }
  throw new CircomProverError(
    "lookup",
    `no prover binary: set HOWL_CIRCOM_PROVER or link one at packages/${LINKED_PROVER}`,
  );
}

interface RunResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

function runProver(
  command: string,
  args: readonly string[],
  opts: ProverBinaryOptions,
): Promise<RunResult> {
  const bin = opts.prover ?? defaultProverPath();
  return new Promise((resolve, reject) => {
    const child = execFile(
      bin,
      [command, ...args],
      { timeout: opts.timeoutMs ?? 0, maxBuffer: 1 << 24 },
      (err, stdout, stderr) => {
        if (!err) return resolve({ code: 0, stdout, stderr });
        if (typeof err.code === "number")
          return resolve({ code: err.code, stdout, stderr });
        const why = err.killed
          ? `killed after ${opts.timeoutMs} ms`
          : `cannot run ${bin} (${err.code ?? err.message})`;
        reject(new CircomProverError(command, why, undefined, stderr));
      },
    );
    ownChild(child);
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

function parseProofJson(command: string, text: string): Groth16Proof {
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
    const wtnsFile = path.join(dir, "witness.wtns");
    const proofFile = path.join(dir, "proof.json");
    await writeFile(wtnsFile, args.wtns, { mode: 0o600 });
    const r = await runProver(
      "prove",
      [args.r1cs, wtnsFile, args.pk, proofFile],
      args,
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
    readonly vk: string;
    readonly proof: Groth16Proof;
  } & ProverBinaryOptions,
): Promise<boolean> {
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
    const r = await runProver("verify", [args.vk, proofFile], args);
    if (r.code === 0 || r.code === EXIT_REJECT) return acceptedInReport(r);
    throw new CircomProverError("verify", `exited ${r.code}`, r.code, r.stderr);
  });
}
