#!/usr/bin/env node
// Finds or downloads Zcash's Powers of Tau phase-1 files for BLS12-381 in Lagrange form (phase1radix2m<N>: 2^N
// coefficients) and checks each against its pinned sha256. A copy already on disk with the pinned hash is used in
// place; otherwise the file is downloaded into build/phase1 and kept only if its hash matches.
// Usage: node scripts/fetch-phase1.mjs [--phase1-dir dir] N [N...]
// `howl-circom-prover ceremony check-phase1 <file>` checks a file's structure with pairings.
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { PKG } from "./lib.mjs";

export const PHASE1_URL = "https://download.z.cash/downloads/powersoftau";
export const PHASE1_CACHE = path.join(PKG, "build", "phase1");

// 10 to 16: the hashes noir-groth16-bls12-381 scripts/fetch-phase1.sh pins. 1 to 9: recorded at first download for
// this package; each file starts with the same alpha_g1, beta_g1, beta_g2 as the seven above.
export const PHASE1_SHA256 = {
  1: "0cd121e4f5656b3ba00a1f6d997a4f8b0ebb4876d5671c4db77d37cba7afb2e0",
  2: "6e204d12904e505f3102829372a4c9b3ad6751de2e04e89ae01fb6094890d668",
  3: "aff7485842e7bbbc1a9f35d9fc1982bbe4a7e5edd446cd74679ee7f6a00491ee",
  4: "509e64e8dab6634dd487904107ff2f868a476199cde031964f4db0c7f8ce1009",
  5: "5761fb27aae8bc00835e2dac36b2511d086a280bf01f6a43a81ec35ad876fe00",
  6: "02f352b91801bfc98f43caac4fac344e7292e12b1ba3d943b85b08092c24987a",
  7: "b24921fba6c4f442f9bd948254b108c9765028812eeba9da9fa06db32244e25b",
  8: "8abbaf691a73258b03bb38d100e9b822bd6fa0bc845cafdd9e5fa692f7911f76",
  9: "cc7154639f43cdac46ff1b2b17c6fef38815ca12fecb7e1537a36c92dd9ad362",
  10: "efd5963d83ea29d8bb6f5ac8922d40cfcbc18769686fcfeb33b80d27a84749d7",
  11: "a52646f8347f6119aab6c0922e63b609578d0aa436ee2de1a2edb7b18ab45907",
  12: "c412697f608dd56d3cc5871d6962fda30bb032352a4f5d7c100d7ed684614575",
  13: "a20e6c6a9934dc43f7d77121ee6214c7ee564789d1b9736174d881091da11387",
  14: "e48d1e478d6b8a89514abbb2eec4ea760b92d286d85795915ce41d5e5b3952b1",
  15: "90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933",
  16: "fc56a479a6f3d4ef423d649a138f366b922a2f95554d14622f365350f9a92cc0",
};

export const phase1Name = (exp) => `phase1radix2m${exp}`;

/** Exponent of the domain arkworks proves over: the least 2^k holding every constraint, public word and the one wire. */
export function phase1Exponent(nConstraints, nPublic) {
  const rows = nConstraints + nPublic + 1;
  let exp = 1;
  while (2 ** exp < rows) exp++;
  if (PHASE1_SHA256[exp] === undefined) {
    throw new Error(
      `${rows} rows need ${phase1Name(exp)}, which has no pinned sha256 (pinned: 1 to 16)`,
    );
  }
  return exp;
}

export async function sha256Stream(file) {
  const hash = createHash("sha256");
  await pipeline(fs.createReadStream(file), hash);
  return hash.digest("hex");
}

async function download(exp, target) {
  const url = `${PHASE1_URL}/${phase1Name(exp)}`;
  const part = `${target}.part`;
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const res = await fetch(url);
  if (!res.ok || res.body === null)
    throw new Error(`${url}: HTTP ${res.status}`);
  await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(part));
  const got = await sha256Stream(part);
  if (got !== PHASE1_SHA256[exp]) {
    fs.rmSync(part);
    throw new Error(
      `${url}: sha256 ${got}, pinned ${PHASE1_SHA256[exp]}: download refused`,
    );
  }
  fs.renameSync(part, target);
}

/**
 * Path of a phase-1 file whose sha256 equals the pin: from `phase1Dir` when given, else from the cache, else
 * downloaded into the cache. A copy with another hash is never used and never overwritten outside the cache.
 */
export async function ensurePhase1(exp, phase1Dir) {
  const want = PHASE1_SHA256[exp];
  if (want === undefined)
    throw new Error(
      `${phase1Name(exp)} has no pinned sha256 (pinned: 1 to 16)`,
    );
  const name = phase1Name(exp);
  const cached = path.join(PHASE1_CACHE, name);
  const candidates =
    phase1Dir === undefined
      ? [cached]
      : [path.join(path.resolve(phase1Dir), name), cached];
  const mismatches = [];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    const got = await sha256Stream(file);
    if (got === want) return { exp, name, file, sha256: want, from: "disk" };
    mismatches.push(`${file} has sha256 ${got}`);
  }
  if (fs.existsSync(cached)) {
    throw new Error(
      `${name}: ${mismatches.join("; ")}; pinned ${want}. Remove the cached copy to download it again`,
    );
  }
  await download(exp, cached);
  return { exp, name, file: cached, sha256: want, from: "download" };
}

async function main() {
  const argv = process.argv.slice(2);
  let phase1Dir;
  const exps = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--phase1-dir") {
      if (i + 1 >= argv.length) throw new Error("--phase1-dir needs a value");
      phase1Dir = argv[++i];
    } else if (/^\d+$/.test(argv[i])) {
      exps.push(Number(argv[i]));
    } else {
      throw new Error(
        `unknown argument ${argv[i]} (usage: fetch-phase1.mjs [--phase1-dir dir] N [N...])`,
      );
    }
  }
  if (exps.length === 0)
    throw new Error("name at least one exponent, from 1 to 16");
  for (const exp of exps) {
    const p = await ensurePhase1(exp, phase1Dir);
    console.log(
      `${p.name} ok  sha256 ${p.sha256}  ${p.from === "disk" ? "on disk" : "downloaded"}  ${p.file}`,
    );
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(
      `fetch-phase1: ${e instanceof Error ? e.message : String(e)}`,
    );
    process.exit(1);
  });
}
