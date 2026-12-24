import { ProverFileError } from "../errors.js";

export const PROVER_MANIFEST_FORMAT = "howl-browser-prover-v1";

/** The circuits a wallet proves, in the order a site serves and a page fetches them. */
export const USER_CIRCUITS = [
  "deposit",
  "transfer",
  "withdraw",
  "split",
  "join",
  "posting",
  "keystore_register",
  "keystore_rotate",
  "kage_side",
] as const;
export type UserCircuit = (typeof USER_CIRCUITS)[number];

/** One served file: where it is under the files folder, and the bytes the application pins for it. */
export interface PinnedFile {
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
}

export interface ProverBuild {
  /** The JavaScript module of the prover; code of the page, so it is served from the page's own origin. */
  readonly script: PinnedFile;
  /** The script files `script` loads itself; code of the page like it. */
  readonly helpers: readonly PinnedFile[];
  readonly wasm: PinnedFile;
}

export interface CircuitFiles {
  readonly name: string;
  readonly publicWords: number;
  /** circom's witness calculator. */
  readonly calculator: PinnedFile;
  /** `vk.bin`, the key the circuit's verifier contract was generated from. */
  readonly vk: PinnedFile;
  /** Proving key and constraint matrices. */
  readonly bundle: PinnedFile;
}

/** What a page pins: every file of the browser prover with its SHA-256. `circuits` is the download order. */
export interface ProverManifest {
  readonly format: typeof PROVER_MANIFEST_FORMAT;
  readonly worker: PinnedFile;
  readonly threads: ProverBuild;
  readonly single: ProverBuild;
  readonly circuits: readonly CircuitFiles[];
}

const SHA256 = /^[0-9a-f]{64}$/;
const SOURCE = "the prover manifest";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function pinned(v: unknown, what: string): PinnedFile {
  if (
    !isRecord(v) ||
    typeof v.path !== "string" ||
    v.path === "" ||
    v.path.startsWith("/") ||
    v.path.split("/").includes("..") ||
    typeof v.sha256 !== "string" ||
    !SHA256.test(v.sha256) ||
    typeof v.bytes !== "number" ||
    !Number.isSafeInteger(v.bytes) ||
    v.bytes <= 0
  )
    throw new ProverFileError(
      SOURCE,
      `${what} is not a relative path with a lowercase sha256 and a size`,
    );
  return { path: v.path, sha256: v.sha256, bytes: v.bytes };
}

function build(v: unknown, what: string): ProverBuild {
  if (!isRecord(v))
    throw new ProverFileError(SOURCE, `${what} is not an object`);
  if (!Array.isArray(v.helpers))
    throw new ProverFileError(SOURCE, `${what}.helpers is not a list`);
  return {
    script: pinned(v.script, `${what}.script`),
    helpers: v.helpers.map((h: unknown, i) =>
      pinned(h, `${what}.helpers[${i}]`),
    ),
    wasm: pinned(v.wasm, `${what}.wasm`),
  };
}

function circuit(v: unknown, i: number): CircuitFiles {
  const what = `circuits[${i}]`;
  if (
    !isRecord(v) ||
    typeof v.name !== "string" ||
    v.name === "" ||
    typeof v.publicWords !== "number" ||
    !Number.isSafeInteger(v.publicWords) ||
    v.publicWords <= 0
  )
    throw new ProverFileError(
      SOURCE,
      `${what} has no name or no count of public words`,
    );
  return {
    name: v.name,
    publicWords: v.publicWords,
    calculator: pinned(v.calculator, `${what}.calculator`),
    vk: pinned(v.vk, `${what}.vk`),
    bundle: pinned(v.bundle, `${what}.bundle`),
  };
}

/** The manifest behind `doc`, with every field checked; a page pins it by building it in. */
export function parseProverManifest(doc: unknown): ProverManifest {
  if (!isRecord(doc) || doc.format !== PROVER_MANIFEST_FORMAT)
    throw new ProverFileError(
      SOURCE,
      `is not in the format ${PROVER_MANIFEST_FORMAT}`,
    );
  if (!Array.isArray(doc.circuits) || doc.circuits.length === 0)
    throw new ProverFileError(SOURCE, "names no circuit");
  const circuits = doc.circuits.map(circuit);
  const names = new Set(circuits.map((c) => c.name));
  if (names.size !== circuits.length)
    throw new ProverFileError(SOURCE, "names a circuit twice");
  return {
    format: PROVER_MANIFEST_FORMAT,
    worker: pinned(doc.worker, "worker"),
    threads: build(doc.threads, "threads"),
    single: build(doc.single, "single"),
    circuits,
  };
}

/** The files a proof of `circuit` needs, in the order they are fetched. */
export function circuitFiles(c: CircuitFiles): readonly PinnedFile[] {
  return [c.calculator, c.vk, c.bundle];
}

/** Every script file of the prover: the code a page serves from its own origin and its build compares with the pins. */
export function scriptFiles(m: ProverManifest): readonly PinnedFile[] {
  return [
    m.worker,
    ...[m.threads, m.single].flatMap((b) => [b.script, ...b.helpers]),
  ];
}
