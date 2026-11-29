import { createHash, randomBytes } from "node:crypto";
import {
  type Stats,
  lstatSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  SRS_DIR,
  SRS_G1_CHUNK_POINTS,
  SRS_G1_CHUNK_SHA256,
  SRS_G2_SHA256,
  SRS_GRUMPKIN_POINTS,
  SRS_GRUMPKIN_SHA256,
  SRS_HOSTS,
} from "./config.js";
import { SrsIntegrityError } from "./errors.js";

/** One SRS file as bb reads it from its CRS directory, pinned chunk by chunk. */
export interface SrsFilePin {
  readonly file: string;
  readonly remotePath: string;
  readonly chunkBytes: number;
  readonly chunkSha256: readonly string[];
}

const G1_COMPRESSED_POINT_BYTES = 32;
const GRUMPKIN_POINT_BYTES = 64;
const G2_BYTES = 128;

export const PINNED_SRS: readonly SrsFilePin[] = [
  {
    file: "bn254_g1_compressed.dat",
    remotePath: "g1_compressed.dat",
    chunkBytes: SRS_G1_CHUNK_POINTS * G1_COMPRESSED_POINT_BYTES,
    chunkSha256: SRS_G1_CHUNK_SHA256,
  },
  {
    file: "bn254_g2.dat",
    remotePath: "g2.dat",
    chunkBytes: G2_BYTES,
    chunkSha256: [SRS_G2_SHA256],
  },
  {
    file: "grumpkin_g1_v2.flat.dat",
    remotePath: "grumpkin_g1_v2.dat",
    chunkBytes: SRS_GRUMPKIN_POINTS * GRUMPKIN_POINT_BYTES,
    chunkSha256: [SRS_GRUMPKIN_SHA256],
  },
];

// bb reads an uncompressed bn254_g1.dat ahead of the compressed file and never re-checks it, and both bb and
// bb.js write one after decompressing. Pointing the name at /dev/null keeps the pinned compressed file the
// only G1 source.
const UNCOMPRESSED_G1 = "bn254_g1.dat";
const UNCOMPRESSED_SINK = "/dev/null";

export type SrsFetch = (
  url: string,
  init: { headers: Record<string, string> },
) => Promise<Response>;

function pinnedSize(pin: SrsFilePin): number {
  return pin.chunkBytes * pin.chunkSha256.length;
}

function mismatch(pin: SrsFilePin, bytes: Uint8Array): string | null {
  const size = pinnedSize(pin);
  if (bytes.length !== size) {
    return `size ${bytes.length} B, pinned ${size} B`;
  }
  for (let i = 0; i < pin.chunkSha256.length; i++) {
    const chunk = bytes.subarray(i * pin.chunkBytes, (i + 1) * pin.chunkBytes);
    const got = createHash("sha256").update(chunk).digest("hex");
    if (got !== pin.chunkSha256[i]) {
      return `chunk ${i} (bytes ${i * pin.chunkBytes}+) sha256 ${got}, pinned ${pin.chunkSha256[i]}`;
    }
  }
  return null;
}

async function fetchPinned(
  pin: SrsFilePin,
  hosts: readonly string[],
  fetchFn: SrsFetch,
): Promise<Uint8Array> {
  const size = pinnedSize(pin);
  const failures: string[] = [];
  for (const host of hosts) {
    const url = `${host}/${pin.remotePath}`;
    try {
      const res = await fetchFn(url, {
        headers: { Range: `bytes=0-${size - 1}` },
      });
      if (!res.ok) {
        failures.push(`${url}: HTTP ${res.status}`);
        continue;
      }
      const bytes = new Uint8Array(await res.arrayBuffer());
      const reason = mismatch(pin, bytes);
      if (reason === null) return bytes;
      failures.push(`${url}: ${reason}`);
    } catch (err) {
      failures.push(
        `${url}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  throw new SrsIntegrityError(
    pin.file,
    `no host served the pinned bytes (${failures.join("; ")})`,
  );
}

function readExisting(path: string, pin: SrsFilePin): Uint8Array | null {
  let st: Stats;
  try {
    st = lstatSync(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new SrsIntegrityError(pin.file, `cannot stat ${path}`, err);
  }
  if (!st.isFile()) {
    throw new SrsIntegrityError(pin.file, `${path} is not a regular file`);
  }
  return readFileSync(path);
}

function ensureUncompressedSink(dir: string): void {
  const path = join(dir, UNCOMPRESSED_G1);
  try {
    symlinkSync(UNCOMPRESSED_SINK, path);
    return;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
      throw new SrsIntegrityError(
        UNCOMPRESSED_G1,
        `cannot create ${path}`,
        err,
      );
    }
  }
  const st = lstatSync(path);
  if (!st.isSymbolicLink() || readlinkSync(path) !== UNCOMPRESSED_SINK) {
    throw new SrsIntegrityError(
      UNCOMPRESSED_G1,
      `${path} holds an unpinned uncompressed G1 cache; delete it (the prover re-creates it as a link to ${UNCOMPRESSED_SINK})`,
    );
  }
}

/**
 * Makes `dir` hold exactly the pinned SRS bytes before bb loads anything from it: present files are checked
 * against their pinned SHA-256, absent ones are fetched, checked, and only then written. Returns `dir`.
 */
export async function ensurePinnedSrs(
  dir: string = SRS_DIR,
  pins: readonly SrsFilePin[] = PINNED_SRS,
  fetchFn: SrsFetch = fetch,
  hosts: readonly string[] = SRS_HOSTS,
): Promise<string> {
  mkdirSync(dir, { recursive: true });
  for (const pin of pins) {
    const path = join(dir, pin.file);
    const existing = readExisting(path, pin);
    if (existing !== null) {
      const reason = mismatch(pin, existing);
      if (reason !== null) {
        throw new SrsIntegrityError(
          pin.file,
          `${path} does not match its pin: ${reason}; delete it to re-fetch`,
        );
      }
      continue;
    }
    const bytes = await fetchPinned(pin, hosts, fetchFn);
    const tmp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    writeFileSync(tmp, bytes, { mode: 0o644 });
    renameSync(tmp, path);
  }
  ensureUncompressedSink(dir);
  return dir;
}

/** The environment a native bb process needs so it reads the pinned directory and nothing else. */
export function pinnedSrsEnv(dir: string): NodeJS.ProcessEnv {
  return { ...process.env, CRS_PATH: dir };
}
