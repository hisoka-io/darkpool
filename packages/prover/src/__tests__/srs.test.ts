import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  ensurePinnedSrs,
  PINNED_SRS,
  type SrsFetch,
  type SrsFilePin,
} from "../srs.js";
import { SrsIntegrityError } from "../errors.js";
import { SRS_G1_CHUNK_POINTS, SRS_G1_CHUNKS } from "../config.js";

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

const G1 = Uint8Array.from({ length: 96 }, (_, i) => i);
const G2 = Uint8Array.from({ length: 16 }, (_, i) => 200 - i);
const PINS: SrsFilePin[] = [
  {
    file: "g1.dat",
    remotePath: "g1_remote.dat",
    chunkBytes: 32,
    chunkSha256: [0, 1, 2].map((i) => sha(G1.subarray(i * 32, i * 32 + 32))),
  },
  {
    file: "g2.dat",
    remotePath: "g2_remote.dat",
    chunkBytes: 16,
    chunkSha256: [sha(G2)],
  },
];
const HOSTS = ["https://primary.test", "https://fallback.test"];

function server(
  serve: Record<string, Uint8Array>,
  log: string[] = [],
): SrsFetch {
  return (url) => {
    log.push(url);
    const body = serve[url];
    return Promise.resolve(
      body === undefined
        ? new Response(null, { status: 404 })
        : new Response(body, { status: 206 }),
    );
  };
}

const honest = server({
  "https://primary.test/g1_remote.dat": G1,
  "https://primary.test/g2_remote.dat": G2,
});

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "srs-test-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

async function rejection(p: Promise<unknown>): Promise<SrsIntegrityError> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(SrsIntegrityError);
  return err as SrsIntegrityError;
}

describe("ensurePinnedSrs", () => {
  it("fetches, checks and writes every pinned file, then links the uncompressed cache to /dev/null", async () => {
    await expect(ensurePinnedSrs(dir, PINS, honest, HOSTS)).resolves.toBe(dir);
    expect(readFileSync(join(dir, "g1.dat"))).toEqual(Buffer.from(G1));
    expect(readFileSync(join(dir, "g2.dat"))).toEqual(Buffer.from(G2));
    const sink = join(dir, "bn254_g1.dat");
    expect(lstatSync(sink).isSymbolicLink()).toBe(true);
    expect(readlinkSync(sink)).toBe("/dev/null");
  });

  it("does not fetch again when the pinned files are present", async () => {
    await ensurePinnedSrs(dir, PINS, honest, HOSTS);
    const log: string[] = [];
    await ensurePinnedSrs(dir, PINS, server({}, log), HOSTS);
    expect(log).toEqual([]);
  });

  it("rejects a cached file with one flipped byte and names the chunk", async () => {
    await ensurePinnedSrs(dir, PINS, honest, HOSTS);
    const tampered = Uint8Array.from(G1);
    tampered[70] ^= 0x01;
    writeFileSync(join(dir, "g1.dat"), tampered);
    const err = await rejection(ensurePinnedSrs(dir, PINS, honest, HOSTS));
    expect(err.file).toBe("g1.dat");
    expect(err.message).toContain("chunk 2 (bytes 64+)");
  });

  it("rejects a cached file that is longer than its pin", async () => {
    await ensurePinnedSrs(dir, PINS, honest, HOSTS);
    writeFileSync(join(dir, "g2.dat"), Buffer.concat([G2, Buffer.from([0])]));
    const err = await rejection(ensurePinnedSrs(dir, PINS, honest, HOSTS));
    expect(err.message).toContain("size 17 B, pinned 16 B");
  });

  it("falls back to the next host when the first serves unpinned bytes", async () => {
    const bad = Uint8Array.from(G2);
    bad[0] ^= 0xff;
    const fetchFn = server({
      "https://primary.test/g1_remote.dat": G1,
      "https://primary.test/g2_remote.dat": bad,
      "https://fallback.test/g2_remote.dat": G2,
    });
    await ensurePinnedSrs(dir, PINS, fetchFn, HOSTS);
    expect(readFileSync(join(dir, "g2.dat"))).toEqual(Buffer.from(G2));
  });

  it("writes nothing when no host serves the pinned bytes", async () => {
    const bad = Uint8Array.from(G1);
    bad[5] ^= 0x10;
    const fetchFn = server({
      "https://primary.test/g1_remote.dat": bad,
      "https://fallback.test/g1_remote.dat": bad,
    });
    const err = await rejection(ensurePinnedSrs(dir, PINS, fetchFn, HOSTS));
    expect(err.message).toContain(
      "https://primary.test/g1_remote.dat: chunk 0",
    );
    expect(err.message).toContain(
      "https://fallback.test/g1_remote.dat: chunk 0",
    );
    expect(existsSync(join(dir, "g1.dat"))).toBe(false);
  });

  it("refuses a regular uncompressed cache file it cannot vouch for", async () => {
    writeFileSync(join(dir, "bn254_g1.dat"), new Uint8Array(64));
    const err = await rejection(ensurePinnedSrs(dir, PINS, honest, HOSTS));
    expect(err.file).toBe("bn254_g1.dat");
  });
});

describe("PINNED_SRS", () => {
  it("covers swap_settle's 2^20-point circuit with headroom", () => {
    const g1 = PINNED_SRS.find((p) => p.file === "bn254_g1_compressed.dat");
    expect(g1?.chunkSha256).toHaveLength(SRS_G1_CHUNKS);
    expect(SRS_G1_CHUNK_POINTS * SRS_G1_CHUNKS).toBeGreaterThan(2 ** 20 + 1);
  });
});
