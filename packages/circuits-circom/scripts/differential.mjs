#!/usr/bin/env node
// Compares what a built circuit says with what the second opinion's Noir circuit says. <circuit|all> <count>: honest
// random inputs, seeds 1 to <count>; every statement word must be equal, in order. vectors <folder>: every vector of
// the second opinion's circom_vectors.py under the folder, cheaters included; both must refuse it, or both accept it
// with equal words, and as the vector expects. circom refuses when its witness generator fails an assertion.
// Usage: node scripts/differential.mjs <circuit|all> <count> [--second-opinion dir] [--rows dir] [--build dir] [--circuits file]
//        node scripts/differential.mjs vectors <folder> [the same options]
// The second opinion is a howl-bls-migration-plan checkout, from --second-opinion or HOWL_SECOND_OPINION. The circuits
// must be built (scripts/build.mjs). HOWL_JOBS inputs run side by side, 6 unless set. --rows keeps the second opinion's
// answers, so a stopped run goes on where it was; a circuit without a Noir version is compared with the rows found
// there, whoever wrote them.
// Exits 0 when all that was compared agrees, 1 when something does not, 2 when there is nothing to compare with.
import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import {
  buildFiles,
  parseArgs,
  PKG,
  readManifest,
  selectCircuits,
} from "./lib.mjs";

const USAGE =
  "usage: differential.mjs (<circuit|all> <count> | vectors <folder>) [--second-opinion dir] [--rows dir] [--build dir] [--circuits file]";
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
const loaded = {};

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
function circomInput(name, { prefix, inputs }, circom) {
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

/** What the circom circuit says to one row: its statement words, or the assertion that fails. */
async function circomAnswer(c, buildDir, row, parts) {
  const circuit = (loaded[c.name] ??= await load(c, buildDir));
  const input = circomInput(c.name, row, parts);
  try {
    const witness = await circuit.calculator.calculateWitness(input, true);
    return { words: witness.slice(1, 1 + c.publicWords), names: circuit.names };
  } catch (e) {
    delete loaded[c.name];
    if (!String(e.message).includes("Assert Failed")) throw e;
    const said = String(e.message).trim().split("\n").slice(0, 4).join(" / ");
    return { refusal: said };
  }
}

/** What differs between two answers, or nothing. */
function difference(circom, row) {
  if (circom.refusal && row.refusal) return undefined;
  if (circom.refusal)
    return `only circom refuses it: ${circom.refusal}; ${row.by ?? "Noir"} accepts`;
  if (row.refusal)
    return `only ${row.by ?? "Noir"} refuses it: ${row.refusal}; circom accepts`;
  const words = row.words.map(BigInt);
  const i = circom.words.findIndex((w, k) => w !== words[k]);
  if (i >= 0)
    return `word ${i} ${circom.names[i]}: circom 0x${circom.words[i].toString(16)}, ${row.by ?? "Noir"} ${words[i] === undefined ? "has no such word" : `0x${words[i].toString(16)}`}`;
  if (words.length !== circom.words.length)
    return `${circom.words.length} circom words, ${words.length} ${row.by ?? "Noir"} words`;
}

/** What the two answers break of the vector they come from, or nothing. */
function unexpected(circom, row) {
  const refused = circom.refusal !== undefined;
  if (refused !== (row.expect === "refused"))
    return `both ${refused ? "refuse" : "accept"} it, the vector expects ${row.expect ?? "accepted"}`;
  if (!refused && row.public?.some((w, i) => BigInt(w) !== circom.words[i]))
    return "both give the same words, the vector has others";
}

/** The second opinion's rows, from the helper; null when it has no such circuit and no rows are kept for it. */
async function secondOpinion(second, rowsDir, file, args) {
  const rows = path.join(rowsDir, `${file}.jsonl`);
  const parent = path.join(PKG, "build", "differential");
  fs.mkdirSync(parent, { recursive: true });
  const scratch = fs.mkdtempSync(path.join(parent, `${file}-`));
  let helper;
  try {
    helper = spawn(
      "python3",
      [
        "-B",
        path.join(PKG, "scripts", "differential_vectors.py"),
        second,
        scratch,
        rows,
        ...args,
      ],
      { stdio: ["ignore", "ignore", "inherit"] },
    );
    const code = await new Promise((resolve, reject) => {
      helper.on("error", reject);
      helper.on("close", resolve);
    });
    if (code === NO_SUCH_CIRCUIT && !fs.existsSync(rows)) return null;
    if (code !== 0 && code !== NO_SUCH_CIRCUIT)
      throw new Error(`the second opinion exited ${code} on ${file}`);
  } finally {
    helper?.kill();
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  const lines = fs.readFileSync(rows, "utf8").split("\n").filter(Boolean);
  return lines.map((line) => JSON.parse(line));
}

function tally(words) {
  const n = {};
  for (const w of words) n[w] = (n[w] ?? 0) + 1;
  return Object.keys(n)
    .sort()
    .map((w) => `${n[w]} ${w}`)
    .join("; ");
}

/** Prints the line of one circuit; true: equal, false: not, null: nothing to compare it with. */
async function compareSeeds(c, count, kept, buildDir) {
  if (kept === null) {
    console.log(`${c.name}: not compared, the second opinion has no ${c.name}`);
    return null;
  }
  const wanted = new Set(
    Array.from({ length: count }, (_, i) => `seed ${i + 1}`),
  );
  const rows = kept.filter((r) => wanted.delete(r.case));
  let equal = 0;
  let first;
  for (const row of rows) {
    const why = row.refusal
      ? `${row.by ?? "Noir"} refuses an honest input: ${row.refusal}`
      : difference(await circomAnswer(c, buildDir, row, row.circom), row);
    if (why === undefined) equal++;
    else first ??= `${row.case} (${row.kind}), ${why}`;
  }
  if (wanted.size) first ??= `no answer for ${[...wanted][0]}`;
  const ok = equal === count && first === undefined;
  const by = [...new Set(rows.map((r) => r.by ?? "Noir"))].join(", ");
  console.log(
    `${c.name}: ${equal} of ${count} equal${ok ? `, ${c.publicWords} words each` : `; first: ${first}`} | against ${by} | ${tally(rows.map((r) => r.kind))}`,
  );
  return ok;
}

/** Prints every vector the two sides disagree on, then the counts; true: none, null: no vector was compared. */
async function compareVectors(rows, manifest, buildDir) {
  let bad = 0;
  const seen = [];
  for (const row of rows) {
    const c = manifest.find((m) => m.name === row.circuit);
    if (!c) {
      seen.push(`not compared, no circom ${row.circuit}`);
      continue;
    }
    const others = row.circom_alt ? [{ ...row.circom, ...row.circom_alt }] : [];
    let why;
    for (const parts of [row.circom, ...others]) {
      const circom = await circomAnswer(c, buildDir, row, parts);
      const said = difference(circom, row) ?? unexpected(circom, row);
      if (said)
        why ??= `${parts === row.circom ? "" : "other words of the scalars: "}${said}`;
    }
    seen.push(
      why ? "DIFFER" : `both ${row.refusal ? "refuse" : "accept, equal words"}`,
    );
    if (why) {
      bad++;
      console.log(`DIFFERS ${row.case}: ${why}`);
    }
  }
  console.log(`vectors: ${rows.length} | ${tally(seen)}`);
  if (!seen.some((s) => !s.startsWith("not compared"))) return null;
  return bad === 0;
}

async function main() {
  const [name, what, ...rest] = process.argv.slice(2);
  const vectors = name === "vectors";
  if (!what || (!vectors && !/^[1-9]\d*$/.test(what))) fail(2, USAGE);
  const opts = parseArgs(
    rest,
    ["second-opinion", "rows", "build", "circuits"],
    [],
  );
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
  const buildDir = path.resolve(opts.build ?? path.join(PKG, "build"));
  const kept = opts.rows && path.resolve(opts.rows);
  const rowsDir = kept ?? fs.mkdtempSync(path.join(os.tmpdir(), "rows-"));
  fs.mkdirSync(rowsDir, { recursive: true });
  const results = [];
  try {
    if (vectors) {
      const rows = await secondOpinion(second, rowsDir, "vectors", [
        "files",
        path.resolve(what),
      ]);
      results.push(await compareVectors(rows, manifest, buildDir));
    } else {
      const circuits =
        name === "all"
          ? manifest.filter((c) => !c.test)
          : selectCircuits(manifest, name);
      for (const c of circuits) {
        const rows = await secondOpinion(second, rowsDir, c.name, [
          "seeds",
          c.name,
          what,
        ]);
        results.push(await compareSeeds(c, Number(what), rows, buildDir));
      }
    }
  } finally {
    if (!kept) fs.rmSync(rowsDir, { recursive: true, force: true });
  }
  if (results.includes(false)) process.exit(1);
  if (!results.includes(true)) process.exit(2);
}

main().catch((e) => fail(1, e instanceof Error ? e.message : String(e)));
