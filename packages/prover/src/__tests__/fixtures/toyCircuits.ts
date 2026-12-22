// A scratch copy of the circom package that holds one toy circuit with fresh test keys, and the toy's own model.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { defaultProverPath } from "../../circom/groth16.js";
import { BLS12_381_R } from "../../circom/witness.js";
import { CIRCUITS_DIR } from "../../config.js";

export const TOY = "toy_hash";
export const TOY_FILES = {
  r1cs: `build/${TOY}/${TOY}.r1cs`,
  wasm: `build/${TOY}/${TOY}_js/${TOY}.wasm`,
  pk: `keys/${TOY}/pk.bin`,
  vk: `keys/${TOY}/vk.bin`,
} as const;
export const TOY_SOURCE = `circuits/${TOY}.circom`;
export const MANIFEST = "keys/manifest.json";

const mod = (x: bigint) => ((x % BLS12_381_R) + BLS12_381_R) % BLS12_381_R;

/** Round constants 1, 2, 3, the x^5 S-box and the circulant 3x3 mix of toy_round.circom; the first two lanes out. */
export function toyWords(
  domain: bigint,
  secret: readonly [bigint, bigint],
): string[] {
  const s = [domain, ...secret].map((x, i) => {
    const y = mod(x + BigInt(i + 1));
    return mod(mod(y * y) * mod(y * y) * y);
  });
  const out = [2n * s[0] + s[1] + s[2], s[0] + 2n * s[1] + s[2]].map(mod);
  return [...out, domain].map((v) => `0x${v.toString(16).padStart(64, "0")}`);
}

export const sha256 = (file: string): string =>
  createHash("sha256").update(readFileSync(file)).digest("hex");

export function setupToyKeys(dir: string): void {
  mkdirSync(join(dir, dirname(TOY_FILES.pk)), { recursive: true });
  execFileSync(
    defaultProverPath(),
    [
      "setup",
      join(dir, TOY_FILES.r1cs),
      join(dir, TOY_FILES.pk),
      join(dir, TOY_FILES.vk),
    ],
    { stdio: "pipe" },
  );
}

interface ToyEntry {
  publicWords: number;
  files: Record<string, { path: string; sha256?: string }>;
}

/** Records the files as they are now, as a setup does. */
export function writeToyManifest(dir: string): void {
  const files = Object.fromEntries(
    Object.entries(TOY_FILES).map(([kind, path]) => [
      kind,
      { path, sha256: sha256(join(dir, path)) },
    ]),
  );
  const entry = { publicWords: 3, files };
  writeFileSync(
    join(dir, MANIFEST),
    JSON.stringify({ circuits: { [TOY]: entry } }),
  );
}

export function editToyEntry(
  dir: string,
  edit: (entry: ToyEntry) => ToyEntry,
): void {
  const file = join(dir, MANIFEST);
  const doc = JSON.parse(readFileSync(file, "utf8")) as {
    circuits: Record<string, ToyEntry>;
  };
  doc.circuits[TOY] = edit(doc.circuits[TOY]);
  writeFileSync(file, JSON.stringify(doc));
}

export function toyCircuitsDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "howl-toy-circuits-"));
  mkdirSync(join(dir, "circuits"));
  writeFileSync(join(dir, TOY_SOURCE), "// source\n");
  for (const path of [TOY_FILES.r1cs, TOY_FILES.wasm]) {
    const from = join(CIRCUITS_DIR, path);
    if (!existsSync(from))
      throw new Error(`${from} is missing: build packages/circuits-circom`);
    mkdirSync(join(dir, dirname(path)), { recursive: true });
    copyFileSync(from, join(dir, path));
  }
  setupToyKeys(dir);
  writeToyManifest(dir);
  return dir;
}
