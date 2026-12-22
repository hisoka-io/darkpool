// SPDX-License-Identifier: Apache-2.0
// Shared witness-test harness: circomkit on the BLS12-381 scalar field, forged witnesses and planted faults.
//
// A forged witness is the honest witness with some signals overwritten by their .sym names. Testers compile at O1,
// where a signal that only renames another has no wire of its own: writing it writes the wire it renames, so any
// alias works. A signal fixed to a constant, or to a linear combination at O2, refuses every other value. A signal
// in no constraint accepts any value.
import { Circomkit, type CircuitSignals, type WitnessTester } from "circomkit";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "vitest";
import { clockPanic } from "../scripts/lib.mjs";

export const PKG = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
export const CIRCUITS = path.join(PKG, "circuits");

/** BLS12-381 scalar field order r. */
export const R =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
/** Jubjub prime subgroup order n (cofactor 8). */
export const N =
  0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

const CIRCOM_VERSION = "2.2.3";
const FAULT_TIMEOUT_MS = 300_000;
const REFUSED = "Constraint doesn't match";

export type Tester = WitnessTester;
/** A field value: bigint, safe integer, or a decimal or 0x string. Negative values count from r ("-1" is r - 1). */
export type Value = bigint | number | string;
export type Forgery = { [symbol: string]: Value };
export type JsonSignal = number | string | JsonSignal[];

export type TesterConfig = {
  /** circom file under the circuits root, without extension, for example "lib/field". */
  file: string;
  template: string;
  params?: (number | bigint)[];
  /** circom optimisation level, 1 unless a test needs the O2 system or the untouched O0 one. */
  opt?: 0 | 1 | 2;
  /** circuits root, P/circuits unless a test compiles a copy. */
  root?: string;
  /** build folder, P/build/circomkit/<file stem> by default. */
  dirBuild?: string;
  /** include folders searched after the circuits root. */
  include?: string[];
};

export type Edit = {
  /** file under the circuits root that receives the edit, for example "lib/field.circom". */
  target: string;
  /** text that occurs exactly once in target when the edit is applied. */
  find: string;
  replace: string;
};

export type Fault = Edit & {
  id: string;
  /** further edits, applied in order after the first. */
  more?: Edit[];
  /** circom file that holds `template`, without extension; target without ".circom" when omitted. */
  file?: string;
  template: string;
  params?: (number | string)[];
  /** an honest input of the real template. */
  input: { [signal: string]: JsonSignal };
  /** .sym names written over the mutant's witness. */
  forged: { [symbol: string]: number | string };
};

export function mod(x: bigint, m: bigint = R): bigint {
  return ((x % m) + m) % m;
}

export function field(v: Value): bigint {
  if (typeof v === "number" && !Number.isSafeInteger(v))
    throw new Error(`${v} is not a safe integer: pass a bigint or a string`);
  return mod(BigInt(v));
}

/** Little-endian bits of x, exactly n of them. */
export function toBits(x: bigint, n: number): bigint[] {
  if (x < 0n || x >> BigInt(n) !== 0n)
    throw new Error(`toBits: ${x} does not fit ${n} bits`);
  return Array.from({ length: n }, (_, i) => (x >> BigInt(i)) & 1n);
}

/** Integer sum of bits[i] * 2^i, not reduced; entries need not be 0 or 1. */
export function fromBits(bits: readonly bigint[]): bigint {
  return bits.reduce((acc, b, i) => acc + (b << BigInt(i)), 0n);
}

let pinnedCircom: string | undefined;

function circomCommand(): string {
  const bin = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");
  if (!fs.existsSync(bin))
    throw new Error(
      `circom not found at ${bin}: set CIRCOM to a circom ${CIRCOM_VERSION} binary or link one at .tools/circom`,
    );
  if (/\s/.test(bin))
    throw new Error(
      `circom path ${JSON.stringify(bin)} holds white space, which the compile command cannot carry`,
    );
  if (pinnedCircom !== bin) {
    const reported = spawnSync(bin, ["--version"], { encoding: "utf8" });
    const version = (reported.stdout ?? "").trim();
    if (
      reported.status !== 0 ||
      version !== `circom compiler ${CIRCOM_VERSION}`
    )
      throw new Error(
        `${bin} reports "${version}", the tests are pinned to circom compiler ${CIRCOM_VERSION}`,
      );
    pinnedCircom = bin;
  }
  // circomkit splits a command that is not an existing path on spaces, which is how the extra flag reaches circom.
  return `${bin} --simplification_substitution`;
}

/** circomkit on the BLS12-381 scalar field, building under P/build/circomkit/<file>. */
export function kit(
  file: string,
  root: string = CIRCUITS,
  dirBuild: string = path.join(PKG, "build", "circomkit", file),
  include: string[] = [],
): Circomkit {
  return new Circomkit({
    prime: "bls12381",
    circomPath: circomCommand(),
    version: CIRCOM_VERSION,
    circuits: {},
    dirCircuits: root,
    dirBuild,
    dirInputs: path.join(dirBuild, "inputs"),
    dirPtau: path.join(dirBuild, "ptau"),
    include: [root, ...include],
    optimization: 1,
    inspect: false,
    logLevel: "silent",
    verbose: false,
  });
}

/** What `compile` makes; it runs once more when the compiler panicked on a clock step, and after no other failure. */
export async function compiled<T>(compile: () => Promise<T>): Promise<T> {
  try {
    return await compile();
  } catch (e) {
    if (!clockPanic(String(e))) throw e;
    return compile();
  }
}

type Label = { label: number; wire: number };
type Linear = { constant: bigint; terms: [label: number, coeff: bigint][] };
type Build = {
  dir: string;
  name: string;
  symbols?: Map<string, Label>;
  wires?: Map<number, number>;
  substitutions?: Map<number, Linear>;
};

const builds = new WeakMap<Tester, Build>();
const testers = new Map<string, Promise<Tester>>();

/**
 * Compiles `template(params)` of `file` as a main component and returns its witness tester. The generated main is
 * named after `name` and a digest of the configuration, and lives under the build folder, never under circuits/.
 */
export function tester(name: string, cfg: TesterConfig): Promise<Tester> {
  if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(name))
    throw new Error(
      `tester name ${JSON.stringify(name)} must match [A-Za-z][A-Za-z0-9_]*`,
    );
  const root = cfg.root ?? CIRCUITS;
  const dirBuild =
    cfg.dirBuild ??
    path.join(PKG, "build", "circomkit", path.basename(cfg.file));
  const params = cfg.params ?? [];
  const opt = cfg.opt ?? 1;
  const include = cfg.include ?? [];
  const digest = createHash("sha256")
    .update(
      JSON.stringify([
        root,
        cfg.file,
        cfg.template,
        params.map(String),
        opt,
        include,
      ]),
    )
    .digest("hex")
    .slice(0, 8);
  const main = `${name}_${digest}`;
  const key = `${dirBuild}\n${main}`;
  let made = testers.get(key);
  if (!made) {
    made = (async () => {
      const t: Tester = await compiled(() =>
        kit(path.basename(cfg.file), root, dirBuild, include).WitnessTester(
          main,
          {
            file: cfg.file,
            template: cfg.template,
            params,
            dir: path.relative(root, path.join(dirBuild, "main")),
            overrides: { optimization: opt },
          },
        ),
      );
      const dir: unknown = Reflect.get(t, "dir");
      if (
        typeof dir !== "string" ||
        !fs.existsSync(path.join(dir, `${main}.sym`))
      ) {
        throw new Error(
          `tester ${main}: no .sym file in the build folder ${String(dir)}`,
        );
      }
      builds.set(t, { dir, name: main });
      return t;
    })();
    testers.set(key, made);
  }
  return made;
}

function buildOf(t: Tester): Build {
  const b = builds.get(t);
  if (!b) throw new Error("this tester was not made by harness.tester()");
  return b;
}

function symbolsOf(b: Build): Map<string, Label> {
  if (!b.symbols) {
    const symbols = new Map<string, Label>();
    const wires = new Map<number, number>();
    for (const line of fs
      .readFileSync(path.join(b.dir, `${b.name}.sym`), "utf8")
      .split("\n")) {
      if (line === "") continue;
      const cut = line.split(",");
      if (cut.length < 4)
        throw new Error(
          `${b.name}.sym: unexpected line ${JSON.stringify(line)}`,
        );
      const label = Number(cut[0]);
      const wire = Number(cut[1]);
      if (!Number.isInteger(label) || !Number.isInteger(wire))
        throw new Error(
          `${b.name}.sym: unexpected line ${JSON.stringify(line)}`,
        );
      symbols.set(cut.slice(3).join(","), { label, wire });
      wires.set(label, wire);
    }
    b.symbols = symbols;
    b.wires = wires;
  }
  return b.symbols;
}

/** Every signal name in the tester's .sym file, to find the signals of an anonymous component. */
export function symbols(t: Tester): string[] {
  return [...symbolsOf(buildOf(t)).keys()];
}

function substitutionsOf(b: Build): Map<number, Linear> {
  if (!b.substitutions) {
    const file = path.join(b.dir, `${b.name}_substitutions.json`);
    if (!fs.existsSync(file))
      throw new Error(
        `${file} is missing: the compiler did not write its substitutions`,
      );
    const doc: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
    if (typeof doc !== "object" || doc === null || Array.isArray(doc))
      throw new Error(`${file}: expected an object`);
    const substitutions = new Map<number, Linear>();
    for (const [label, combo] of Object.entries(doc)) {
      if (typeof combo !== "object" || combo === null)
        throw new Error(`${file}: entry ${label} is not an object`);
      const linear: Linear = { constant: 0n, terms: [] };
      for (const [of, coeff] of Object.entries(combo)) {
        if (typeof coeff !== "string")
          throw new Error(
            `${file}: entry ${label} has a non-string coefficient`,
          );
        if (of === "0") linear.constant = BigInt(coeff);
        else linear.terms.push([Number(of), BigInt(coeff)]);
      }
      substitutions.set(Number(label), linear);
    }
    b.substitutions = substitutions;
  }
  return b.substitutions;
}

/** The wire of a label, or undefined when the compiler gave it none. */
function wireOf(b: Build, label: number): number | undefined {
  symbolsOf(b);
  const wire = b.wires?.get(label);
  if (wire === undefined)
    throw new Error(`${b.name}: label ${label} is not in the .sym file`);
  return wire < 0 ? undefined : wire;
}

function renames(linear: Linear): number | undefined {
  return linear.constant === 0n &&
    linear.terms.length === 1 &&
    linear.terms[0][1] === 1n
    ? linear.terms[0][0]
    : undefined;
}

/**
 * The value of a label under a witness: its wire, else its substitution evaluated the same way, else the value
 * `free` gives it. Undefined when the label, or one it is built from, is in no constraint and was given no value.
 */
function valueOf(
  b: Build,
  label: number,
  witness: readonly bigint[],
  free: ReadonlyMap<number, bigint>,
): bigint | undefined {
  const wire = wireOf(b, label);
  if (wire !== undefined) return witness[wire];
  const linear = substitutionsOf(b).get(label);
  if (!linear) return free.get(label);
  let sum = linear.constant;
  for (const [of, coeff] of linear.terms) {
    const value = valueOf(b, of, witness, free);
    if (value === undefined) return undefined;
    sum += coeff * value;
  }
  return mod(sum);
}

/** The value of every signal the witness determines, by .sym name: those with a wire and those the compiler replaced. */
export function valuesOf(
  t: Tester,
  witness: readonly bigint[],
): Map<string, bigint> {
  const b = buildOf(t);
  const none = new Map<number, bigint>();
  const values = new Map<string, bigint>();
  for (const [name, symbol] of symbolsOf(b)) {
    const value = valueOf(b, symbol.label, witness, none);
    if (value !== undefined) values.set(name, value);
  }
  return values;
}

type Overwrite = {
  witness: bigint[];
  /** values given to labels that sit in no constraint of this build, by label. */
  free: Map<number, bigint>;
  /** forged names this build does not have. */
  unknown: string[];
  /** why the linear part of the system refuses the forgery, when it does. */
  refusal?: string;
};

function overwrite(
  b: Build,
  honest: readonly bigint[],
  forged: ReadonlyMap<string, bigint>,
): Overwrite {
  const symbols = symbolsOf(b);
  const substitutions = substitutionsOf(b);
  const out: Overwrite = {
    witness: honest.slice(),
    free: new Map(),
    unknown: [],
  };
  const written = new Map<number, [string, bigint]>();
  const fixed: [string, number, bigint][] = [];
  for (const [name, value] of forged) {
    const symbol = symbols.get(name);
    if (!symbol) {
      out.unknown.push(name);
      continue;
    }
    let label = symbol.label;
    let wire = wireOf(b, label);
    for (
      let linear = substitutions.get(label);
      wire === undefined && linear;
      linear = substitutions.get(label)
    ) {
      const renamed = renames(linear);
      if (renamed === undefined) break;
      label = renamed;
      wire = wireOf(b, label);
    }
    if (wire === undefined && substitutions.has(label)) {
      fixed.push([name, label, value]);
      continue;
    }
    const before = written.get(label);
    if (before && before[1] !== value)
      out.refusal ??= `${before[0]} and ${name} are one signal and were given two values`;
    written.set(label, [name, value]);
    if (wire === undefined) out.free.set(label, value);
    else out.witness[wire] = value;
  }
  for (const [name, label, value] of fixed) {
    const pinned = valueOf(b, label, out.witness, out.free);
    if (pinned !== undefined && pinned !== value)
      out.refusal ??= `${name} is fixed by a linear constraint to another value`;
  }
  return out;
}

async function satisfied(t: Tester, witness: bigint[]): Promise<boolean> {
  try {
    await t.expectConstraintPass(witness);
    return true;
  } catch (e) {
    if (e instanceof Error && e.message === REFUSED) return false;
    throw e;
  }
}

function forgery(forged: Forgery): Map<string, bigint> {
  return new Map(Object.entries(forged).map(([name, v]) => [name, field(v)]));
}

/** True when the constraints accept the honest witness of `input` with the `forged` signals written over it. */
export async function accepts(
  t: Tester,
  input: CircuitSignals,
  forged: Forgery,
): Promise<boolean> {
  const b = buildOf(t);
  const honest = await t.calculateWitness(input);
  if (!(await satisfied(t, honest)))
    throw new Error(
      `${b.name}: the honest witness does not satisfy the constraints`,
    );
  const o = overwrite(b, honest, forgery(forged));
  if (o.unknown.length)
    throw new Error(
      `${b.name}: no such signal in the .sym file: ${o.unknown.join(", ")}`,
    );
  return o.refusal === undefined && (await satisfied(t, o.witness));
}

/** Computes the honest witness of `input`, writes the `forged` signals over it and expects the constraints to refuse it. */
export async function forge(
  t: Tester,
  input: CircuitSignals,
  forged: Forgery,
): Promise<void> {
  if (await accepts(t, input, forged)) {
    throw new Error(
      `${buildOf(t).name}: the constraints accept the forged witness {${Object.keys(forged).join(", ")}}`,
    );
  }
}

type SignalTree = bigint | SignalTree[];

function jsonSignals(input: { [signal: string]: JsonSignal }): CircuitSignals {
  const walk = (v: JsonSignal): SignalTree =>
    Array.isArray(v) ? v.map(walk) : field(v);
  return Object.fromEntries(
    Object.entries(input).map(([k, v]) => [k, walk(v)]),
  );
}

function treeDigest(root: string): string {
  const h = createHash("sha256");
  const walk = (dir: string): void => {
    for (const e of fs
      .readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile())
        h.update(`${path.relative(root, full)}\n`)
          .update(fs.readFileSync(full))
          .update("\n");
    }
  };
  walk(root);
  return h.digest("hex");
}

/** Copies the circuits root, applies the fault's edits to the copy and returns the copy's folder. */
function mutate(root: string, home: string, fault: Fault): string {
  const edited = new Map<string, string>();
  const edits: Edit[] = [
    { target: fault.target, find: fault.find, replace: fault.replace },
    ...(fault.more ?? []),
  ];
  for (const edit of edits) {
    const source = path.join(root, edit.target);
    if (!edited.has(edit.target) && !fs.existsSync(source))
      throw new Error(
        `fault ${fault.id}: target ${edit.target} is not under ${root}`,
      );
    const text = edited.get(edit.target) ?? fs.readFileSync(source, "utf8");
    const hits = edit.find === "" ? 0 : text.split(edit.find).length - 1;
    if (hits !== 1)
      throw new Error(
        `fault ${fault.id}: "find" matches ${hits} times in ${edit.target}, it must match exactly once`,
      );
    if (edit.find === edit.replace)
      throw new Error(`fault ${fault.id}: "replace" equals "find"`);
    edited.set(
      edit.target,
      text.replace(edit.find, () => edit.replace),
    );
  }
  const digest = createHash("sha256")
    .update(JSON.stringify([treeDigest(root), edits]))
    .digest("hex")
    .slice(0, 12);
  const dir = path.join(home, `${fault.id}-${digest}`);
  if (!fs.existsSync(dir)) {
    const staging = `${dir}.tmp-${randomBytes(4).toString("hex")}`;
    fs.cpSync(root, path.join(staging, "circuits"), { recursive: true });
    for (const [target, text] of edited)
      fs.writeFileSync(path.join(staging, "circuits", target), text);
    try {
      fs.renameSync(staging, dir);
    } catch (e) {
      fs.rmSync(staging, { recursive: true, force: true });
      if (!fs.existsSync(dir)) throw e;
    }
  }
  for (const other of fs.readdirSync(home)) {
    if (
      other.startsWith(`${fault.id}-`) &&
      other !== path.basename(dir) &&
      !other.includes(".tmp-")
    ) {
      fs.rmSync(path.join(home, other), { recursive: true, force: true });
    }
  }
  return dir;
}

export type FaultOptions = {
  /** circuits root that is copied and edited, P/circuits by default. */
  root?: string;
  /** folders of test-only templates a mutant may include, P/test/faults by default. The real template never sees them. */
  include?: string[];
  /** folder name that keeps the mutants of one fault list apart from another's; fault ids are unique per scope. */
  scope?: string;
};

/**
 * Runs one planted fault. The forged witness is the mutant's own witness of `input` with `forged` written over it,
 * so an edit may also change a hint and let the mutant compute the forgery. The mutant must accept it, and the real
 * template must refuse the same values signal by signal (signals only the real template has keep their honest
 * values). Both must hold, or the check the fault removes is not what stops the forgery.
 */
export async function checkFault(
  fault: Fault,
  opts: FaultOptions = {},
): Promise<void> {
  const root = opts.root ?? CIRCUITS;
  const include = opts.include ?? [path.join(PKG, "test", "faults")];
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(fault.id))
    throw new Error(
      `fault id ${JSON.stringify(fault.id)} must match [A-Za-z0-9][A-Za-z0-9_-]*`,
    );
  const file = fault.file ?? fault.target.replace(/\.circom$/, "");
  const stem = path.basename(file);
  const params = (fault.params ?? []).map((p) => BigInt(p));
  const input = jsonSignals(fault.input);
  const forged = forgery(fault.forged);
  const realHome = path.join(PKG, "build", "circomkit", stem);

  const real = await tester("real", {
    file,
    template: fault.template,
    params,
    root,
    dirBuild:
      root === CIRCUITS
        ? realHome
        : path.join(realHome, "roots", treeDigest(root).slice(0, 12)),
  });
  const realBuild = buildOf(real);
  const honest = await real.calculateWitness(input);
  if (!(await satisfied(real, honest)))
    throw new Error(
      `fault ${fault.id}: the real template refuses the honest input`,
    );

  const mutantDir = mutate(
    root,
    path.join(realHome, "mutants", opts.scope ?? "direct"),
    fault,
  );
  const mutant = await tester("mutant", {
    file,
    template: fault.template,
    params,
    root: path.join(mutantDir, "circuits"),
    dirBuild: path.join(mutantDir, "build"),
    include,
  });
  const mutantBuild = buildOf(mutant);
  const m = overwrite(
    mutantBuild,
    await mutant.calculateWitness(input),
    forged,
  );
  const realSymbols = symbolsOf(realBuild);
  const stray = m.unknown.filter((name) => !realSymbols.has(name));
  if (stray.length)
    throw new Error(
      `fault ${fault.id}: no such signal in either .sym file: ${stray.join(", ")}`,
    );
  if (m.refusal !== undefined || !(await satisfied(mutant, m.witness))) {
    throw new Error(
      `fault ${fault.id}: the mutant refuses the forged witness${m.refusal ? ` (${m.refusal})` : ""}, so the forgery breaks more than the removed check`,
    );
  }

  const values = new Map<string, bigint>();
  for (const [name, symbol] of symbolsOf(mutantBuild)) {
    const value = valueOf(mutantBuild, symbol.label, m.witness, m.free);
    if (value !== undefined) values.set(name, value);
  }
  for (const [name, value] of forged) {
    if (!values.has(name)) values.set(name, value);
  }

  const carried = honest.slice();
  const carriedFree = new Map<number, bigint>();
  const realSubstitutions = substitutionsOf(realBuild);
  for (const [name, symbol] of realSymbols) {
    const value = values.get(name);
    if (value === undefined) continue;
    if (symbol.wire >= 0) carried[symbol.wire] = value;
    else if (!realSubstitutions.has(symbol.label))
      carriedFree.set(symbol.label, value);
  }
  let refused = false;
  for (const [name, symbol] of realSymbols) {
    const value = values.get(name);
    if (
      value === undefined ||
      symbol.wire >= 0 ||
      !realSubstitutions.has(symbol.label)
    )
      continue;
    const pinned = valueOf(realBuild, symbol.label, carried, carriedFree);
    if (pinned !== undefined && pinned !== value) {
      refused = true;
      break;
    }
  }
  if (!refused && (await satisfied(real, carried))) {
    throw new Error(
      `fault ${fault.id}: the real template accepts the forged witness, so the forgery does not test the removed check`,
    );
  }
}

const FAULT_KEYS = [
  "id",
  "target",
  "find",
  "replace",
  "more",
  "file",
  "template",
  "params",
  "input",
  "forged",
];
const EDIT_KEYS = ["target", "find", "replace"];

function readFaults(file: string): Fault[] {
  const doc: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!Array.isArray(doc) || doc.length === 0)
    throw new Error(`${file}: expected a non-empty array of faults`);
  const seen = new Set<string>();
  return doc.map((entry: unknown, i): Fault => {
    const where = `${file}: fault ${i}`;
    if (typeof entry !== "object" || entry === null || Array.isArray(entry))
      throw new Error(`${where} is not an object`);
    const e = entry as { [k: string]: unknown };
    const extra = Object.keys(e).filter((k) => !FAULT_KEYS.includes(k));
    if (extra.length)
      throw new Error(`${where}: unknown fields ${extra.join(", ")}`);
    for (const k of ["id", "target", "find", "replace", "template"]) {
      if (typeof e[k] !== "string")
        throw new Error(`${where}: ${k} must be a string`);
    }
    if (e.file !== undefined && typeof e.file !== "string")
      throw new Error(`${where}: file must be a string`);
    if (e.more !== undefined) {
      if (!Array.isArray(e.more))
        throw new Error(`${where}: more must be an array of edits`);
      for (const edit of e.more as unknown[]) {
        const ok =
          typeof edit === "object" &&
          edit !== null &&
          EDIT_KEYS.every(
            (k) => typeof (edit as { [k: string]: unknown })[k] === "string",
          );
        if (
          !ok ||
          Object.keys(edit as object).some((k) => !EDIT_KEYS.includes(k))
        )
          throw new Error(
            `${where}: each entry of more needs exactly ${EDIT_KEYS.join(", ")}`,
          );
      }
    }
    if (e.params !== undefined && !Array.isArray(e.params))
      throw new Error(`${where}: params must be an array`);
    for (const k of ["input", "forged"]) {
      if (typeof e[k] !== "object" || e[k] === null || Array.isArray(e[k]))
        throw new Error(`${where}: ${k} must be an object`);
    }
    const fault = e as unknown as Fault;
    if (seen.has(fault.id))
      throw new Error(`${where}: id ${fault.id} is used twice`);
    seen.add(fault.id);
    return fault;
  });
}

/** Registers one test per fault of P/test/faults/<file>.json (or of `faultsFile`), each run by checkFault. */
export function plantedFaults(
  file: string,
  opts: FaultOptions & { faultsFile?: string } = {},
): void {
  const faults = readFaults(
    opts.faultsFile ?? path.join(PKG, "test", "faults", `${file}.json`),
  );
  describe(`planted faults: ${file}`, () => {
    for (const fault of faults) {
      it(
        fault.id,
        () => checkFault(fault, { ...opts, scope: opts.scope ?? file }),
        FAULT_TIMEOUT_MS,
      );
    }
  });
}

/** Folder of the second-opinion vectors: HOWL_VECTORS, or test/vectors/second_opinion. */
export function vectorsDir(): string {
  return (
    process.env.HOWL_VECTORS ??
    path.join(PKG, "test", "vectors", "second_opinion")
  );
}

export type Json =
  | string
  | number
  | boolean
  | null
  | Json[]
  | { [key: string]: Json };

/**
 * Loads the second-opinion vector of `circuit` for `seed` and `kind` ("key" or "account"): inputs in Noir shape, the
 * circom extras and the expected public words. The folder is HOWL_VECTORS, or test/vectors/second_opinion.
 */
export function vector(
  circuit: string,
  seed: number | string,
  kind: string,
): { [key: string]: Json } {
  const file = path.join(vectorsDir(), circuit, `${kind}-${seed}.json`);
  if (!fs.existsSync(file))
    throw new Error(
      `no vector at ${file}: set HOWL_VECTORS or restore test/vectors/second_opinion`,
    );
  const doc: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
  if (typeof doc !== "object" || doc === null || Array.isArray(doc))
    throw new Error(`${file}: expected an object`);
  return doc as { [key: string]: Json };
}
