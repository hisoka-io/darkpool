import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PKG = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

// BLS12-381 scalar field order r (EIP-2537, the r1cs header prime of `circom --prime bls12381`).
export const BLS12_381_R =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

const NAME_RE = /^[a-z][a-z0-9_]*$/;

export function readManifest(file = path.join(PKG, "circuits.json")) {
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!Array.isArray(doc.circuits) || doc.circuits.length === 0)
    throw new Error(`${file}: "circuits" must be a non-empty array`);
  const seen = new Set();
  for (const c of doc.circuits) {
    const where = `${file}: circuit ${JSON.stringify(c.name)}`;
    if (typeof c.name !== "string" || !NAME_RE.test(c.name))
      throw new Error(`${where}: name must match ${NAME_RE}`);
    if (seen.has(c.name)) throw new Error(`${where}: listed twice`);
    seen.add(c.name);
    if (
      typeof c.main !== "string" ||
      !c.main.endsWith(".circom") ||
      !fs.existsSync(path.join(PKG, c.main))
    ) {
      throw new Error(
        `${where}: main ${JSON.stringify(c.main)} is not an existing .circom file under the package`,
      );
    }
    for (const k of ["publicWords", "constraintCeiling"]) {
      if (!Number.isSafeInteger(c[k]) || c[k] < 0)
        throw new Error(`${where}: ${k} must be a non-negative integer`);
    }
    if (c.test !== undefined && typeof c.test !== "boolean")
      throw new Error(`${where}: test must be a boolean`);
    if (c.verifiers !== undefined && typeof c.verifiers !== "string")
      throw new Error(`${where}: verifiers must be a folder path`);
    const keys = Object.keys(c).filter(
      (k) =>
        ![
          "name",
          "main",
          "publicWords",
          "constraintCeiling",
          "test",
          "verifiers",
        ].includes(k),
    );
    if (keys.length)
      throw new Error(`${where}: unknown fields ${keys.join(", ")}`);
  }
  return doc.circuits;
}

export function selectCircuits(circuits, only) {
  if (only === undefined) return circuits;
  const names = only.split(",");
  const unknown = names.filter((n) => !circuits.some((c) => c.name === n));
  if (unknown.length)
    throw new Error(
      `--only names ${unknown.join(", ")} are not in circuits.json`,
    );
  return circuits.filter((c) => names.includes(c.name));
}

/** Parses `--key value` options and `--flag` switches; anything else is an error. */
export function parseArgs(argv, valued, flags) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i].replace(/^--/, "");
    if (argv[i].startsWith("--") && valued.includes(k)) {
      if (i + 1 >= argv.length) throw new Error(`${argv[i]} needs a value`);
      opts[k] = argv[++i];
    } else if (argv[i].startsWith("--") && flags.includes(k)) {
      opts[k] = true;
    } else {
      throw new Error(
        `unknown argument ${argv[i]} (options: ${[...valued, ...flags].map((o) => `--${o}`).join(" ")})`,
      );
    }
  }
  return opts;
}

/**
 * circom 2.2.3 times its passes with the wall clock and panics when the clock steps back meanwhile. That says nothing
 * about the source, so such a run, and no other failure, may be repeated once.
 * @param {string} log
 */
export function clockPanic(log) {
  return log.includes("SystemTimeError(");
}

/**
 * One circom run in the package folder, repeated once after a clock panic.
 * @param {string} circom
 * @param {string[]} args
 */
export function runCircom(circom, args) {
  const run = () =>
    spawnSync(circom, args, {
      cwd: PKG,
      encoding: "utf8",
      maxBuffer: 1 << 26,
    });
  const first = run();
  return clockPanic(first.stderr ?? "") ? run() : first;
}

/** Header of an iden3 .r1cs v1 file. */
export function readR1csHeader(buf) {
  if (buf.length < 12 || buf.toString("latin1", 0, 4) !== "r1cs")
    throw new Error("not an r1cs file (bad magic)");
  if (buf.readUInt32LE(4) !== 1)
    throw new Error(`r1cs version ${buf.readUInt32LE(4)}, expected 1`);
  const nSections = buf.readUInt32LE(8);
  let off = 12;
  for (let s = 0; s < nSections; s++) {
    if (off + 12 > buf.length)
      throw new Error("r1cs truncated in a section header");
    const type = buf.readUInt32LE(off);
    const size = Number(buf.readBigUInt64LE(off + 4));
    const body = off + 12;
    if (body + size > buf.length)
      throw new Error("r1cs truncated in a section body");
    if (type === 1) {
      const n8 = buf.readUInt32LE(body);
      if (size !== 4 + n8 + 28)
        throw new Error(
          `r1cs header section is ${size} bytes, expected ${4 + n8 + 28}`,
        );
      let prime = 0n;
      for (let i = n8 - 1; i >= 0; i--)
        prime = (prime << 8n) | BigInt(buf[body + 4 + i]);
      const p = body + 4 + n8;
      return {
        prime,
        nWires: buf.readUInt32LE(p),
        nPubOut: buf.readUInt32LE(p + 4),
        nPubIn: buf.readUInt32LE(p + 8),
        nPrvIn: buf.readUInt32LE(p + 12),
        nLabels: Number(buf.readBigUInt64LE(p + 16)),
        nConstraints: buf.readUInt32LE(p + 24),
      };
    }
    off = body + size;
  }
  throw new Error("r1cs has no header section");
}

/** What an r1cs header breaks of its circuits.json entry; empty when it keeps all of it. */
export function r1csProblems(c, h) {
  const problems = [];
  if (h.prime !== BLS12_381_R)
    problems.push(
      `r1cs prime is 0x${h.prime.toString(16)}, not the BLS12-381 order`,
    );
  if (h.nConstraints > c.constraintCeiling)
    problems.push(
      `${h.nConstraints} constraints exceed the ceiling ${c.constraintCeiling}`,
    );
  if (h.nPubOut + h.nPubIn !== c.publicWords)
    problems.push(
      `${h.nPubOut + h.nPubIn} public words (${h.nPubOut} outputs + ${h.nPubIn} inputs), the manifest says ${c.publicWords}`,
    );
  return problems;
}

/** Why a verifying key (the prover's vk.json) must not be used for a circuit; empty when it may. */
export function vkProblems(c, vk) {
  const problems = [];
  if (vk.neg_gamma_g2 === vk.neg_delta_g2)
    problems.push("the key's gamma equals delta: a forged proof would verify");
  if (vk.n_public !== c.publicWords)
    problems.push(
      `the key has ${vk.n_public} public words, the manifest says ${c.publicWords}`,
    );
  if (vk.ic.some((p) => /^0+$/.test(p)))
    problems.push(
      "an IC point of the key is the identity: its public word is not bound",
    );
  if (new Set(vk.ic).size !== vk.ic.length)
    problems.push(
      "two IC points of the key are equal: their public words can be swapped",
    );
  return problems;
}

export function sha256File(file) {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

/** toy_hash -> ToyHashVerifier */
export function verifierContractName(name) {
  return `${name
    .split("_")
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("")}Verifier`;
}

/** Paths of the build outputs of one manifest entry. */
export function buildFiles(c, buildDir = path.join(PKG, "build")) {
  const stem = path.basename(c.main, ".circom");
  const dir = path.join(buildDir, c.name);
  return {
    dir,
    r1cs: path.join(dir, `${stem}.r1cs`),
    wasm: path.join(dir, `${stem}_js`, `${stem}.wasm`),
  };
}
