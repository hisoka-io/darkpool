import { createHash } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { CIRCUITS_DIR } from "../config.js";
import { ArtifactError } from "../errors.js";

const MANIFEST = "keys/manifest.json";
const SOURCES = "circuits";
const REBUILD =
  "build the circuits and run their setup (packages/circuits-circom)";
const PROVING_FILES = ["r1cs", "wasm", "pk", "vk"] as const;
type ProvingFile = (typeof PROVING_FILES)[number];

/** One circuit's proving files, each checked against the SHA-256 the key manifest records for it. */
export interface CircuitArtifacts {
  readonly circuit: string;
  readonly publicWords: number;
  readonly wasm: Uint8Array;
  readonly r1cs: string;
  readonly pk: string;
  readonly vk: string;
}

interface ManifestEntry {
  readonly publicWords: number;
  readonly files: Readonly<
    Record<ProvingFile, { readonly path: string; readonly sha256: string }>
  >;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null;

function isEntry(v: unknown): v is ManifestEntry {
  if (!isRecord(v) || !isRecord(v.files)) return false;
  const files = v.files;
  return (
    Number.isSafeInteger(v.publicWords) &&
    PROVING_FILES.every((k) => {
      const f = files[k];
      return (
        isRecord(f) &&
        typeof f.path === "string" &&
        typeof f.sha256 === "string"
      );
    })
  );
}

async function bytes(dir: string, file: string): Promise<Buffer> {
  try {
    return await readFile(path.resolve(dir, file));
  } catch (err) {
    throw new ArtifactError(file, `cannot be read; ${REBUILD}`, err);
  }
}

async function manifestCircuits(dir: string): Promise<Record<string, unknown>> {
  let doc: unknown;
  try {
    doc = JSON.parse((await bytes(dir, MANIFEST)).toString("utf8"));
  } catch (err) {
    if (err instanceof ArtifactError) throw err;
    throw new ArtifactError(MANIFEST, "is not JSON", err);
  }
  if (!isRecord(doc) || !isRecord(doc.circuits))
    throw new ArtifactError(MANIFEST, 'has no "circuits" object');
  return doc.circuits;
}

async function manifestEntry(
  circuit: string,
  dir: string,
): Promise<ManifestEntry> {
  const circuits = await manifestCircuits(dir);
  const entry = Object.hasOwn(circuits, circuit) ? circuits[circuit] : null;
  if (entry === null)
    throw new ArtifactError(MANIFEST, `has no circuit ${circuit}; ${REBUILD}`);
  if (!isEntry(entry))
    throw new ArtifactError(MANIFEST, `entry ${circuit} is incomplete`);
  return entry;
}

/** The file's bytes, once they have the SHA-256 the manifest records. */
async function checked(
  dir: string,
  { path: file, sha256 }: { readonly path: string; readonly sha256: string },
): Promise<Buffer> {
  const body = await bytes(dir, file);
  const got = createHash("sha256").update(body).digest("hex");
  if (got !== sha256)
    throw new ArtifactError(
      file,
      `has sha256 ${got}, the manifest names ${sha256}; ${REBUILD}`,
    );
  return body;
}

export async function circuitArtifacts(
  circuit: string,
  dir: string = CIRCUITS_DIR,
): Promise<CircuitArtifacts> {
  const { publicWords, files } = await manifestEntry(circuit, dir);
  const wasm = await checked(dir, files.wasm);
  for (const kind of ["r1cs", "pk", "vk"] as const)
    await checked(dir, files[kind]);
  return {
    circuit,
    publicWords,
    wasm,
    r1cs: path.resolve(dir, files.r1cs.path),
    pk: path.resolve(dir, files.pk.path),
    vk: path.resolve(dir, files.vk.path),
  };
}

interface ArtifactPin {
  readonly path: string;
  readonly sha256: string;
}

/** Node resident transfer setup. Native code checks the R1CS and key pins. */
export async function residentTransferArtifacts(dir: string = CIRCUITS_DIR) {
  const { publicWords, files } = await manifestEntry("transfer", dir);
  if (publicWords !== 26)
    throw new ArtifactError(MANIFEST, "transfer must have 26 public words");
  const pin = (key: "r1cs" | "pk" | "vk"): ArtifactPin => ({
    path: path.resolve(dir, files[key].path),
    sha256: files[key].sha256,
  });
  return {
    publicWords,
    wasm: await checked(dir, files.wasm),
    vkBytes: await checked(dir, files.vk),
    r1cs: pin("r1cs"),
    pk: pin("pk"),
    vk: pin("vk"),
  };
}

/** The path of one circuit's verifying key, checked like the rest. */
export async function verifyingKey(
  circuit: string,
  dir: string = CIRCUITS_DIR,
): Promise<string> {
  const { files } = await manifestEntry(circuit, dir);
  await checked(dir, files.vk);
  return path.resolve(dir, files.vk.path);
}

async function newestSource(
  dir: string,
): Promise<{ file: string; ms: number }> {
  let newest = { file: "", ms: 0 };
  for (const entry of await readdir(dir, {
    recursive: true,
    withFileTypes: true,
  })) {
    if (!entry.isFile() || !entry.name.endsWith(".circom")) continue;
    const file = path.join(entry.parentPath, entry.name);
    const { mtimeMs } = await stat(file);
    if (mtimeMs > newest.ms) newest = { file, ms: mtimeMs };
  }
  return newest;
}

/** Refuses circuits compiled before the newest circom source changed: their proofs would be about old constraints. */
export async function assertCircuitsFresh(
  circuits: readonly string[],
  dir: string = CIRCUITS_DIR,
): Promise<void> {
  const sources = path.join(dir, SOURCES);
  const newest = await newestSource(sources);
  if (newest.ms === 0)
    throw new ArtifactError(SOURCES, "holds no circom source");
  for (const circuit of circuits) {
    const { r1cs } = (await manifestEntry(circuit, dir)).files;
    await checked(dir, r1cs);
    if ((await stat(path.resolve(dir, r1cs.path))).mtimeMs < newest.ms)
      throw new ArtifactError(
        r1cs.path,
        `is older than ${path.relative(dir, newest.file)}; ${REBUILD}`,
      );
  }
}
