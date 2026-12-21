#!/usr/bin/env node
// Compares the statement words of a built circuit with those of the second opinion's Noir circuit, on honest random
// inputs from the second opinion: seeds 1 to <count>. Every word must be equal, in order.
// Usage: node scripts/differential.mjs <circuit|all> <count> [--second-opinion dir] [--build dir] [--circuits file]
// The second opinion is a howl-bls-migration-plan checkout, from --second-opinion or HOWL_SECOND_OPINION. The circuits
// must be built (scripts/build.mjs). HOWL_JOBS inputs run side by side, 6 unless set.
// Exits 0 when every compared circuit agrees, 1 when one does not, 2 when there is nothing to compare with.
import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { createInterface } from "node:readline";
import {
  buildFiles,
  parseArgs,
  PKG,
  readManifest,
  selectCircuits,
} from "./lib.mjs";

const USAGE =
  "usage: differential.mjs <circuit|all> <count> [--second-opinion dir] [--build dir] [--circuits file]";
const NO_SUCH_CIRCUIT = 3;
const KS_WORDS = ["is_account", "slot", "acc_secret", "blind"];
const KS_LEAF = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];
const NOTE = [
  "note_version",
  "asset_id",
  "note_type",
  "conditions_hash",
  "value",
  "owner",
  "psi",
  "parents",
  "c_mint_x",
];
const POINT = ["x", "y"];
/** Circom parts of a vector that the circuit does not take: register hashes its two keys unchecked. */
const NOT_TAKEN = {
  keystore_register: ["spend_key_eighth", "recovery_key_eighth"],
};
const require = createRequire(import.meta.url);

function fail(code, msg) {
  console.error(`differential: ${msg}`);
  process.exit(code);
}

/** A word, an array of words, or a struct flattened in the order the circuits give its fields. */
function signal(v) {
  if (Array.isArray(v)) return v.map(signal);
  if (typeof v !== "object") return BigInt(v);
  const keys = Object.keys(v);
  const order = [POINT, NOTE, KS_LEAF].find(
    (names) =>
      names.length === keys.length && names.every((n) => keys.includes(n)),
  );
  if (!order) throw new Error(`no struct has the fields ${keys.join(", ")}`);
  return order.map((n) => BigInt(v[n]));
}

/** Input signals of the circom circuit from the Noir-shaped inputs and the circom parts of one row. */
function circomInput(name, { prefix, inputs, circom }) {
  const input = {};
  for (const [k, v] of Object.entries(inputs)) {
    if (prefix.includes(k)) input[`${k}_in`] = signal(v);
    else if (k === "keystore") {
      for (const w of KS_WORDS) input[`keystore_${w}`] = signal(v[w]);
      input.keystore_leaf = signal(v.leaf);
      input.keystore_path = signal(v.path);
    } else if (`${k}_bits` in circom)
      input[`${k}_bits`] = signal(circom[`${k}_bits`]);
    else input[k] = signal(circom[k] ?? v);
  }
  for (const [k, v] of Object.entries(circom)) {
    if (k.endsWith("_eighth") && !NOT_TAKEN[name]?.includes(k))
      input[k] = signal(v);
  }
  return input;
}

/** The witness generator of a built circuit, and the names of its statement words. */
async function load(c, buildDir) {
  const { dir, wasm } = buildFiles(c, buildDir);
  if (!fs.existsSync(wasm))
    throw new Error(`${wasm} is missing: run scripts/build.mjs first`);
  const calculator = await require(
    path.join(path.dirname(wasm), "witness_calculator.js"),
  )(fs.readFileSync(wasm));
  const names = [];
  const sym = path.join(dir, `${path.basename(c.main, ".circom")}.sym`);
  for (const line of fs.readFileSync(sym, "utf8").split("\n")) {
    const [, wire, , name] = line.split(",");
    if (Number(wire) >= 1 && Number(wire) <= c.publicWords)
      names[Number(wire) - 1] ??= name;
  }
  return { calculator, names };
}

/** What differs for one row, or nothing. */
async function difference(c, circuit, row) {
  const at = `seed ${row.seed} (${row.owner} owner)`;
  if (row.error) return `${at}: ${row.error}`;
  let witness;
  try {
    witness = await circuit.calculator.calculateWitness(
      circomInput(c.name, row),
      true,
    );
  } catch (e) {
    return `${at}: the circom circuit refuses it: ${String(e.message).trim().split("\n").slice(0, 4).join(" / ")}`;
  }
  const circom = witness.slice(1, 1 + c.publicWords);
  const noir = row.words.map(BigInt);
  const i = circom.findIndex((w, k) => w !== noir[k]);
  if (i >= 0)
    return `${at}, word ${i} ${circuit.names[i]}: circom 0x${circom[i].toString(16)}, Noir ${noir[i] === undefined ? "has no such word" : `0x${noir[i].toString(16)}`}`;
  if (noir.length !== circom.length)
    return `${at}: ${circom.length} circom words, ${noir.length} Noir words`;
}

/** Prints the line of one circuit; true: equal, false: not, null: the second opinion has no such circuit. */
async function compare(c, count, second, buildDir) {
  const circuit = await load(c, buildDir);
  const parent = path.join(PKG, "build", "differential");
  fs.mkdirSync(parent, { recursive: true });
  const scratch = fs.mkdtempSync(path.join(parent, `${c.name}-`));
  let seen = 0;
  let equal = 0;
  let first;
  let code;
  let helper;
  try {
    helper = spawn(
      "python3",
      [
        "-B",
        path.join(PKG, "scripts", "differential_vectors.py"),
        second,
        scratch,
        c.name,
        String(count),
      ],
      { stdio: ["ignore", "pipe", "inherit"] },
    );
    const exited = new Promise((resolve, reject) => {
      helper.on("error", reject);
      helper.on("close", resolve);
    });
    exited.catch(() => {});
    for await (const line of createInterface({ input: helper.stdout })) {
      const why = await difference(c, circuit, JSON.parse(line));
      seen++;
      if (why === undefined) equal++;
      else first ??= why;
    }
    code = await exited;
  } finally {
    helper?.kill();
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  if (code === NO_SUCH_CIRCUIT) {
    console.log(`${c.name}: not compared, the second opinion has no ${c.name}`);
    return null;
  }
  if (code !== 0 || seen !== count)
    first ??= `the second opinion exited ${code} after ${seen} of ${count} inputs`;
  const ok = equal === count && first === undefined;
  console.log(
    `${c.name}: ${equal} of ${count} equal${ok ? `, ${c.publicWords} words each` : `; first: ${first}`}`,
  );
  return ok;
}

async function main() {
  const [name, countText, ...rest] = process.argv.slice(2);
  if (!name || !/^[1-9]\d*$/.test(countText ?? "")) fail(2, USAGE);
  const opts = parseArgs(rest, ["second-opinion", "build", "circuits"], []);
  const dir = opts["second-opinion"] ?? process.env.HOWL_SECOND_OPINION;
  if (!dir)
    fail(
      2,
      "no second opinion: give --second-opinion or HOWL_SECOND_OPINION, the path of a howl-bls-migration-plan checkout",
    );
  const second = path.resolve(dir);
  for (const f of ["scripts/circom_vectors.py", "ext/bin/nbls"]) {
    if (!fs.existsSync(path.join(second, f)))
      fail(2, `no second opinion at ${second}: ${f} is missing`);
  }
  const manifest = readManifest(opts.circuits);
  const circuits =
    name === "all"
      ? manifest.filter((c) => !c.test)
      : selectCircuits(manifest, name);
  const results = [];
  for (const c of circuits)
    results.push(
      await compare(
        c,
        Number(countText),
        second,
        path.resolve(opts.build ?? path.join(PKG, "build")),
      ),
    );
  if (results.includes(false)) process.exit(1);
  if (!results.includes(true)) process.exit(2);
}

main().catch((e) => fail(1, e instanceof Error ? e.message : String(e)));
