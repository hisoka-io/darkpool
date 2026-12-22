// SPDX-License-Identifier: Apache-2.0
// Shared by the rule tests: vector to input conversion, forged inputs and the planted-fault runner.
import fs from "node:fs";
import path from "node:path";
import { expect } from "vitest";
import {
  accepts,
  checkFault,
  CIRCUITS,
  type Edit,
  field,
  type Json,
  type JsonSignal,
  compiled,
  kit,
  PKG,
  symbols,
  type Tester,
  tester,
  vectorsDir,
} from "./harness";

export type Obj = { [key: string]: Json };
export type Signals = { [signal: string]: JsonSignal };
/** A template under test: its file under circuits/, its name and the number of statement words it publishes. */
export type Circuit = { file: string; template: string; words: number };
/** A forged input and the statement words the model predicts for it. */
export type Case = { input: Signals; publicWords?: bigint[] };

export type Planted = {
  id: string;
  target: string;
  find: string;
  /** as long as find, with the same line breaks: an anonymous component's name carries its line and byte offset. */
  replace: string;
  /** text added at the end of target, where it moves no name: a test-only template the edit calls. */
  append?: string;
  /** forged inputs the edited circuits must accept and the real template must refuse. */
  cases?: string[];
  /** wires written over the witness of the honest input. */
  forged?: { [symbol: string]: string };
  /** owner kind of the honest vector the fault runs on, "key" unless given. */
  owner?: string;
};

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
const KS_LEAF = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];

export function obj(v: Json | undefined): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error(
      `expected an object, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v;
}

export function word(v: Json | undefined): number | string {
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v !== "number" && typeof v !== "string")
    throw new Error(`expected a word, got ${JSON.stringify(v)?.slice(0, 60)}`);
  return v;
}

export function words(v: Json | undefined): (number | string)[] {
  if (!Array.isArray(v))
    throw new Error(
      `expected an array, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

const point = (v: Json | undefined): JsonSignal => [
  word(obj(v).x),
  word(obj(v).y),
];
const pick = (v: Json | undefined, names: string[]): JsonSignal =>
  names.map((k) => word(obj(v)[k]));

export const publicOf = (record: Obj): bigint[] =>
  words(record.public).map(field);
export const signals = (
  input: Signals,
): Parameters<Tester["calculateWitness"]>[0] =>
  input as Parameters<Tester["calculateWitness"]>[0];

/** Maps a vector (Noir parameter shape plus the circom words) to RuleDeposit's input signals. */
export function depositInput(record: Obj): Signals {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  const input: Signals = {};
  for (const w of [
    "bound_params_hash",
    "compliance_pubkey_x",
    "compliance_pubkey_y",
  ])
    input[`${w}_in`] = word(noir[w]);
  for (const k of ["is_account", "handle", "owner_tag"])
    input[k] = word(noir[k]);
  for (const k of ["compliance_pk", "ak", "nk_pub"])
    input[`${k}_eighth`] = point(extra[`${k}_eighth`]);
  return {
    ...input,
    note: pick(noir.note, NOTE),
    ak: point(noir.ak),
    nk_pub: point(noir.nk_pub),
    eph_bits: words(extra.eph_bits),
    rule_words: words(noir.rule_words),
  };
}

/** Maps a vector (Noir parameter shape plus the circom words) to RuleWithdraw's input signals. */
export function withdrawInput(record: Obj): Signals {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  const keystore = obj(noir.keystore);
  const input: Signals = {};
  for (const w of [
    "bound_params_hash",
    "time_word",
    "ks_root",
    "hook_root",
    "compliance_pubkey_x",
    "compliance_pubkey_y",
    "recipient",
    "withdraw_value",
  ]) {
    input[`${w}_in`] = word(noir[w]);
  }
  for (const k of ["owner_tag", "old_note_index", "change_blind"])
    input[k] = word(noir[k]);
  for (const k of ["old_note", "change_note"]) input[k] = pick(noir[k], NOTE);
  for (const k of ["nk", "change_eph", "sig_z"])
    input[`${k}_bits`] = words(extra[`${k}_bits`]);
  for (const k of ["compliance_pk", "ak", "c_mint"])
    input[`${k}_eighth`] = point(extra[`${k}_eighth`]);
  for (const k of ["is_account", "slot", "acc_secret", "blind"])
    input[`keystore_${k}`] = word(keystore[k]);
  return {
    ...input,
    keystore_leaf: pick(keystore.leaf, KS_LEAF),
    keystore_path: words(keystore.path),
    old_note_path: words(noir.old_note_path),
    ak: point(noir.ak),
    c_mint: point(noir.c_mint),
    sig_r: point(extra.sig_r),
    rule_words: words(noir.rule_words),
  };
}

/** The second-opinion fault vectors of `circuit`, by their three-digit number. */
export function faultVectors(circuit: string): Map<string, Obj> {
  const dir = path.join(vectorsDir(), "faults");
  const found = new Map<string, Obj>();
  for (const file of fs.readdirSync(dir).sort()) {
    const m = /^(\d{3})-/.exec(file);
    if (m && file.slice(4).startsWith(`${circuit}-`))
      found.set(
        m[1],
        obj(JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"))),
      );
  }
  return found;
}

/** The statement words of `input`: witness wires 1 to `count`, after the constraints accept the whole witness. */
export async function statement(
  t: Tester,
  input: Signals,
  count: number,
): Promise<bigint[]> {
  const witness = await t.calculateWitness(signals(input));
  await t.expectConstraintPass(witness);
  return witness.slice(1, 1 + count).map(field);
}

/**
 * The templates the witness generator names when it stops on a failed constraint, innermost first. One tester keeps
 * the text of its earlier failures, each ending at the main template, so only the last run of names is this failure's.
 */
export async function refusedIn(t: Tester, input: Signals): Promise<string[]> {
  try {
    await t.calculateWitness(signals(input));
  } catch (e) {
    const named = [
      ...String(e).matchAll(/Error in template (\w+?)_\d+ line/g),
    ].map((m) => m[1]);
    if (named.length === 0) throw e;
    let first = named.length - 1;
    while (first > 0 && named[first - 1] !== named[named.length - 1]) first--;
    return named.slice(first);
  }
  throw new Error("the witness generator accepts the forged input");
}

/** Every input signal of `input` under its .sym name. */
function inputWires(input: Signals): { [symbol: string]: bigint } {
  const out: { [symbol: string]: bigint } = {};
  const walk = (name: string, v: JsonSignal): void => {
    if (Array.isArray(v)) v.forEach((x, i) => walk(`${name}[${i}]`, x));
    else out[name] = field(v);
  };
  for (const [name, v] of Object.entries(input)) walk(`main.${name}`, v);
  return out;
}

/** Wire of each signal that has one, from the tester's .sym file. */
export function wires(t: Tester): Map<string, number> {
  const dir: unknown = Reflect.get(t, "dir");
  if (typeof dir !== "string")
    throw new Error("the tester has no build folder");
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".sym"));
  if (files.length !== 1)
    throw new Error(`expected one .sym file in ${dir}, found ${files.length}`);
  const found = new Map<string, number>();
  for (const line of fs
    .readFileSync(path.join(dir, files[0]), "utf8")
    .split("\n")) {
    if (line === "") continue;
    const [, wire, , ...name] = line.split(",");
    if (Number(wire) > 0) found.set(name.join(","), Number(wire));
  }
  return found;
}

const count = (text: string, part: string): number =>
  text.split(part).length - 1;

/** The target file with the fault's edit, and the edit that adds `append` after its last lines for checkFault. */
function edited(fault: Planted): { text: string; more: Edit[] } {
  const source = fs.readFileSync(path.join(CIRCUITS, fault.target), "utf8");
  if (count(source, fault.find) !== 1)
    throw new Error(
      `fault ${fault.id}: "find" must match exactly once in ${fault.target}`,
    );
  const text = source.replace(fault.find, () => fault.replace);
  if (fault.append === undefined) return { text, more: [] };
  let tail = 1;
  while (tail < text.length && count(text, text.slice(-tail)) !== 1) tail++;
  const last = text.slice(-tail);
  return {
    text: text + fault.append,
    more: [{ target: fault.target, find: last, replace: last + fault.append }],
  };
}

/**
 * The template compiled from a copy of circuits/ that carries the fault's edit. The harness does not keep this
 * tester, so a caller that drops it frees its memory.
 */
function mutant(circuit: Circuit, fault: Planted): Promise<Tester> {
  const home = path.join(
    PKG,
    "build",
    "circomkit",
    path.basename(circuit.file),
    "forged",
    `${circuit.template}-${fault.id}`,
  );
  const root = path.join(home, "circuits");
  const dirBuild = path.join(home, "build");
  fs.rmSync(home, { recursive: true, force: true });
  fs.cpSync(CIRCUITS, root, { recursive: true });
  fs.writeFileSync(path.join(root, fault.target), edited(fault).text);
  return compiled(() =>
    kit(path.basename(circuit.file), root, dirBuild).WitnessTester("forged", {
      file: circuit.file,
      template: circuit.template,
      dir: path.relative(root, path.join(dirBuild, "main")),
    }),
  );
}

/**
 * Runs one planted fault on `honest`, an input the real template accepts.
 *
 * A wire fault goes to checkFault: the forged wires over the edited circuits' witness of `honest`.
 *
 * A case fault has the edited circuits compute the witness of each forged input: their constraints must accept it and
 * its statement words must be the ones the model predicts. The forged inputs and every wire of that witness are then
 * written over the real template's witness of `honest`, name by name, and its constraints must refuse them. The edits
 * used here only drop or loosen equalities: every renaming the edited circuits make, the real template makes too, so
 * their wires, written by name, set every wire the two share. A signal only the real template has keeps its value.
 */
export async function runPlanted(
  circuit: Circuit,
  fault: Planted,
  honest: Signals,
  caseOf: (name: string) => Case,
): Promise<void> {
  const breaks = (s: string): number[] =>
    [...s.matchAll(/\n/g)].map((m) => m.index ?? -1);
  if (
    fault.replace.length !== fault.find.length ||
    breaks(fault.replace).join() !== breaks(fault.find).join()
  ) {
    throw new Error(
      `fault ${fault.id}: "replace" must be as long as "find" and break lines at the same places`,
    );
  }
  if ((fault.cases === undefined) === (fault.forged === undefined))
    throw new Error(`fault ${fault.id}: give either cases or forged`);
  if (fault.forged !== undefined) {
    const { id, target, find, replace } = fault;
    await checkFault({
      id,
      target,
      find,
      replace,
      more: edited(fault).more,
      file: circuit.file,
      template: circuit.template,
      input: honest,
      forged: fault.forged,
    });
    return;
  }
  const real = await tester("real", {
    file: circuit.file,
    template: circuit.template,
  });
  const known = new Set(symbols(real));
  const relaxed = await mutant(circuit, fault);
  const names = wires(relaxed);
  for (const name of fault.cases ?? []) {
    const forgedCase = caseOf(name);
    const witness = await relaxed.calculateWitness(signals(forgedCase.input));
    await relaxed.expectConstraintPass(witness);
    if (forgedCase.publicWords)
      expect(
        witness.slice(1, 1 + circuit.words).map(field),
        `${fault.id}: ${name}`,
      ).toEqual(forgedCase.publicWords);
    const carried: { [symbol: string]: bigint } = {};
    for (const [symbol, value] of Object.entries(
      inputWires(forgedCase.input),
    )) {
      if (!known.has(symbol))
        throw new Error(
          `fault ${fault.id}: the real template has no input ${symbol}`,
        );
      carried[symbol] = value;
    }
    for (const [symbol, wire] of names) {
      if (known.has(symbol)) carried[symbol] = witness[wire];
    }
    if (await accepts(real, signals(honest), carried)) {
      throw new Error(
        `fault ${fault.id}: the real template accepts the forged witness of ${name}, so it does not test the removed check`,
      );
    }
  }
}
