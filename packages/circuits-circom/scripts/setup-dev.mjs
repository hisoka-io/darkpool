#!/usr/bin/env node
// TEST KEYS ONLY: a single-party Groth16 setup per circuit (the prover crate draws the toxic waste from OS randomness),
// so no two runs give the same key. scripts/setup.mjs makes the package's own keys and the contracts' verifiers; this
// one writes only into the two folders it is given.
// Writes <keys>/<name>/{pk.bin,vk.bin,vk.json}, a Solidity verifier with its VK_HASH, and <keys>/manifest.json with the
// sha256 of every r1cs, wasm, pk, vk and verifier. --check recomputes all of it from the files and refuses any
// difference. An existing key is replaced only with --force, and only once the new one is complete.
// Usage: node scripts/setup-dev.mjs --keys dir --out-verifiers dir [--only a,b] [--circuits file] [--build dir]
//        [--check | --force]
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  buildFiles,
  parseArgs,
  PKG,
  r1csProblems,
  readManifest,
  readR1csHeader,
  selectCircuits,
  sha256File,
  verifierContractName,
  vkProblems,
} from "./lib.mjs";

const MANIFEST_FORMAT = "howl-circom-dev-keys-v1";
const TEST_KEY_NOTE =
  "TEST KEYS: single-party development setup, not a ceremony";
const PROVENANCE = /^\/\/ TEST KEY: development setup for circuit (\S+) /m;
// Folders whose keys and verifiers ship: a test circuit never goes there.
const SHIPPED = [
  path.join(PKG, "keys"),
  path.resolve(PKG, "..", "evm-contracts", "contracts"),
];
const prover =
  process.env.HOWL_CIRCOM_PROVER ??
  path.join(PKG, ".tools", "howl-circom-prover");
const cast = process.env.CAST ?? "cast";

function fail(msg) {
  console.error(`setup-dev: ${msg}`);
  process.exit(1);
}

function run(cmd, args, what) {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.error)
    throw new Error(`${what}: cannot run ${cmd}: ${r.error.message}`);
  if (r.status !== 0)
    throw new Error(
      `${what}: ${cmd} ${args[0]} exited ${r.status}: ${(r.stderr || r.stdout).trim()}`,
    );
  return r.stdout.trim();
}

function keccakFile(file) {
  const hex = run(
    cast,
    ["keccak", `0x${fs.readFileSync(file).toString("hex")}`],
    `keccak256 of ${file}`,
  );
  if (!/^0x[0-9a-f]{64}$/.test(hex))
    throw new Error(
      `cast keccak printed ${JSON.stringify(hex)}, not a 32-byte hash`,
    );
  return hex;
}

/** Refuses before any key is touched when a program the setup needs later cannot run. */
function preflight() {
  const r = spawnSync(prover, [], { encoding: "utf8" });
  if (r.error || !r.stderr.includes("howl-circom-prover setup"))
    throw new Error(
      `cannot run the prover at ${prover} (${r.error?.message ?? `exit ${r.status}`}): set HOWL_CIRCOM_PROVER or link it at .tools/howl-circom-prover`,
    );
  run(cast, ["keccak", "0x"], "preflight: foundry's cast (override with CAST)");
}

/** The r1cs header, once it keeps what circuits.json declares. */
function checkedR1cs(c, file) {
  const h = readR1csHeader(fs.readFileSync(file));
  const problems = r1csProblems(c, h);
  if (problems.length)
    throw new Error(`${c.name}: ${rel(file)}: ${problems.join("; ")}`);
  return h;
}

/** The verifier source for vk.bin: the prover crate's contract plus a provenance line and the VK_HASH constant. */
function renderVerifier(c, vkBin, r1csSha) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "howl-setup-dev-"));
  try {
    const vkJson = path.join(tmp, "vk.json");
    const sol = path.join(tmp, "verifier.sol");
    const name = verifierContractName(c.name);
    run(prover, ["export-vk", vkBin, vkJson], `${c.name} export-vk`);
    const problems = vkProblems(c, JSON.parse(fs.readFileSync(vkJson, "utf8")));
    if (problems.length)
      throw new Error(`${c.name}: ${rel(vkBin)}: ${problems.join("; ")}`);
    run(prover, ["verifier", vkJson, name, sol], `${c.name} verifier`);
    const vkHash = keccakFile(vkBin);
    const src = fs.readFileSync(sol, "utf8");
    const pragma = "pragma solidity ^0.8.25;\n";
    const opening = `contract ${name} {\n`;
    if (src.split(pragma).length !== 2 || src.split(opening).length !== 2) {
      throw new Error(
        `${c.name}: the generated verifier does not have exactly one "${pragma.trim()}" and one "${opening.trim()}"`,
      );
    }
    const provenance = `// TEST KEY: development setup for circuit ${c.name} (r1cs sha256 ${r1csSha}); never deploy beyond a test network.\n`;
    const out = src
      .replace(pragma, `${pragma}\n${provenance}`)
      .replace(
        opening,
        `${opening}    uint256 constant VK_HASH = ${vkHash};\n`,
      );
    return { name, source: out, vkHash, vkJson: fs.readFileSync(vkJson) };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function paths(c, o) {
  const b = buildFiles(c, o.buildDir);
  const k = path.join(o.keysDir, c.name);
  return {
    dir: k,
    r1cs: b.r1cs,
    wasm: b.wasm,
    pk: path.join(k, "pk.bin"),
    vk: path.join(k, "vk.bin"),
    vkJson: path.join(k, "vk.json"),
    verifier: path.join(o.verifiersDir, `${verifierContractName(c.name)}.sol`),
  };
}

const rel = (p) => path.relative(PKG, p);
const HASHED = ["r1cs", "wasm", "pk", "vk", "verifier"];

/** Makes the whole key in a scratch folder beside its destination, then moves it into place. */
function setup(c, o) {
  const p = paths(c, o);
  for (const k of ["r1cs", "wasm"]) {
    if (!fs.existsSync(p[k]))
      throw new Error(
        `${c.name}: ${rel(p[k])} is missing; run the build first`,
      );
  }
  const h = checkedR1cs(c, p.r1cs);
  fs.mkdirSync(o.keysDir, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(o.keysDir, `.${c.name}-`));
  let v;
  let seconds;
  try {
    const pk = path.join(tmp, "pk.bin");
    const vk = path.join(tmp, "vk.bin");
    const t0 = process.hrtime.bigint();
    run(prover, ["setup", p.r1cs, pk, vk], `${c.name} setup`);
    seconds = Number(process.hrtime.bigint() - t0) / 1e9;
    v = renderVerifier(c, vk, sha256File(p.r1cs));
    fs.writeFileSync(path.join(tmp, "vk.json"), v.vkJson);
    fs.mkdirSync(o.verifiersDir, { recursive: true });
    fs.rmSync(p.dir, { recursive: true, force: true });
    fs.renameSync(tmp, p.dir);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  fs.writeFileSync(p.verifier, v.source);
  const entry = {
    contract: v.name,
    publicWords: h.nPubOut + h.nPubIn,
    constraints: h.nConstraints,
    vkHash: v.vkHash,
    files: {},
  };
  for (const k of HASHED)
    entry.files[k] = { path: rel(p[k]), sha256: sha256File(p[k]) };
  console.log(
    `${c.name.padEnd(20)} setup ${seconds.toFixed(2)}s  ${v.name}  VK_HASH ${v.vkHash}  -> ${rel(p.verifier)}`,
  );
  return entry;
}

function check(c, entry, o) {
  if (!entry) return [`${c.name}: not in the key manifest`];
  const problems = [];
  const p = paths(c, o);
  for (const k of HASHED) {
    const want = entry.files?.[k];
    if (!want || want.path !== rel(p[k])) {
      problems.push(
        `${c.name}: ${k} recorded at ${want?.path}, expected ${rel(p[k])}`,
      );
      continue;
    }
    if (!fs.existsSync(p[k])) {
      problems.push(`${c.name}: ${want.path} is missing`);
      continue;
    }
    const got = sha256File(p[k]);
    if (got !== want.sha256)
      problems.push(
        `${c.name}: ${want.path} sha256 ${got}, manifest ${want.sha256}`,
      );
  }
  if (![p.vk, p.r1cs, p.verifier].every((f) => fs.existsSync(f)))
    return problems;
  try {
    const h = checkedR1cs(c, p.r1cs);
    const measured = {
      publicWords: h.nPubOut + h.nPubIn,
      constraints: h.nConstraints,
    };
    for (const [k, got] of Object.entries(measured)) {
      if (entry[k] !== got)
        problems.push(
          `${c.name}: the r1cs has ${got} ${k}, the key manifest ${entry[k]}`,
        );
    }
    const v = renderVerifier(c, p.vk, sha256File(p.r1cs));
    if (v.vkHash !== entry.vkHash)
      problems.push(
        `${c.name}: keccak256(vk.bin) ${v.vkHash}, manifest ${entry.vkHash}`,
      );
    if (v.source !== fs.readFileSync(p.verifier, "utf8")) {
      problems.push(
        `${c.name}: ${rel(p.verifier)} differs from the verifier regenerated from vk.bin`,
      );
    }
  } catch (e) {
    problems.push(e instanceof Error ? e.message : String(e));
  }
  return problems;
}

/** Keys and generated verifiers whose circuit circuits.json does not name. */
function orphans(all, manifest, verifiersDir) {
  const known = new Set(all.map((c) => c.name));
  const problems = Object.keys(manifest.circuits)
    .filter((n) => !known.has(n))
    .map((n) => `${n}: in the key manifest, not in circuits.json`);
  const files = fs.existsSync(verifiersDir) ? fs.readdirSync(verifiersDir) : [];
  for (const f of files.filter((x) => x.endsWith("Verifier.sol"))) {
    const file = path.join(verifiersDir, f);
    const name = fs.readFileSync(file, "utf8").match(PROVENANCE)?.[1];
    if (name !== undefined && !known.has(name))
      problems.push(
        `${rel(file)}: generated for ${name}, which circuits.json does not name`,
      );
  }
  return problems;
}

const inside = (dir, parent) => {
  const r = path.relative(parent, dir);
  return r === "" || (!r.startsWith("..") && !path.isAbsolute(r));
};

function main() {
  const opts = parseArgs(
    process.argv.slice(2),
    ["only", "out-verifiers", "keys", "circuits", "build"],
    ["check", "force"],
  );
  for (const k of ["keys", "out-verifiers"])
    if (opts[k] === undefined) throw new Error(`--${k} is required`);
  const o = {
    keysDir: path.resolve(opts.keys),
    verifiersDir: path.resolve(opts["out-verifiers"]),
    buildDir: path.resolve(opts.build ?? path.join(PKG, "build")),
  };
  const manifestFile = path.join(o.keysDir, "manifest.json");
  const all = readManifest(opts.circuits);
  const circuits = selectCircuits(all, opts.only);
  const test = circuits.filter((c) => c.test).map((c) => c.name);
  if (
    test.length &&
    [o.keysDir, o.verifiersDir].some((d) => SHIPPED.some((s) => inside(d, s)))
  )
    throw new Error(
      `${test.join(", ")}: a test circuit gets no key in ${SHIPPED.map(rel).join(" or ")}`,
    );
  const exists = fs.existsSync(manifestFile);
  if (opts.check && !exists)
    throw new Error(`check refused: ${rel(manifestFile)} does not exist`);
  const manifest = exists
    ? JSON.parse(fs.readFileSync(manifestFile, "utf8"))
    : { format: MANIFEST_FORMAT, note: TEST_KEY_NOTE, circuits: {} };
  if (manifest.format !== MANIFEST_FORMAT)
    throw new Error(
      `${manifestFile}: format ${manifest.format}, expected ${MANIFEST_FORMAT}`,
    );
  preflight();

  if (opts.check) {
    const problems = circuits.flatMap((c) =>
      check(c, manifest.circuits[c.name], o),
    );
    if (opts.only === undefined)
      problems.push(...orphans(all, manifest, o.verifiersDir));
    if (problems.length) fail(`check refused:\n  ${problems.join("\n  ")}`);
    console.log(
      `setup-dev --check: ${circuits.length} circuits match ${rel(manifestFile)}`,
    );
    return;
  }
  const kept = circuits.flatMap((c) => {
    const p = paths(c, o);
    return [p.dir, p.verifier].filter((f) => fs.existsSync(f)).map(rel);
  });
  if (kept.length && !opts.force)
    throw new Error(
      `${kept.join(", ")}: already there; a new setup makes a different key, pass --force to replace`,
    );
  for (const c of circuits) {
    manifest.circuits[c.name] = setup(c, o);
    manifest.circuits = Object.fromEntries(
      Object.entries(manifest.circuits).sort(([a], [b]) => a.localeCompare(b)),
    );
    fs.writeFileSync(manifestFile, `${JSON.stringify(manifest, null, 2)}\n`);
  }
}

try {
  main();
} catch (e) {
  fail(e instanceof Error ? e.message : String(e));
}
