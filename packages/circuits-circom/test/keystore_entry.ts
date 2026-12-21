// SPDX-License-Identifier: Apache-2.0
// Shared by the keystore_register and keystore_rotate tests: second-opinion vectors as circuit inputs, the prover's view
// of a witness, and planted faults whose forged witness is a whole second input (a case) as well as those whose mutant
// computes the forgery from the honest input.
import fs from "node:fs";
import path from "node:path";
import { expect } from "vitest";
import {
  checkFault,
  CIRCUITS,
  type Edit,
  field,
  type Json,
  type JsonSignal,
  PKG,
  type Tester,
  tester,
  vectorsDir,
} from "./harness";
import { type Signals } from "./model/keystore_entry";

export type Obj = { [key: string]: Json };

export type Circuit = {
  /** entry file under circuits/, without extension. */
  file: string;
  template: string;
  /** statement words, the first wires of the witness. */
  words: number;
};

export type Planted = Edit & {
  id: string;
  /** the rule of the statement that the edit removes. */
  check: string;
  more?: Edit[];
  /** forged inputs the mutant must accept and the real circuit must refuse. */
  cases?: string[];
  /** forged inputs the mutant must still refuse, because another check stops them. */
  refuses?: string[];
  /** pattern of the signals only the real circuit has, when the edit swaps or drops a component; none are expected otherwise. */
  stale?: string;
  /** the edit changes what is proved instead of dropping a check, so no honest input is a witness of both circuits and nothing is carried. */
  rewrite?: boolean;
  /** wires written over the mutant's own witness of the honest input, for an edit that lets the mutant compute the forgery. */
  forged?: { [symbol: string]: string };
};

export type Case = {
  input: Signals;
  /** the honest input the forged one departs from; it agrees with it on every signal only the real circuit has. */
  honest: Signals;
  /** the statement words a circuit without the removed check publishes. */
  publicWords: bigint[];
  /** the component of the entry template in which the witness generator stops, or the entry template for one of its own checks. */
  refusedIn: string;
  /** the innermost template it stops in, when that is not `refusedIn` itself. */
  deepest?: string;
  /** the statement of the entry template it stops at. */
  refusedAt: string;
};

const PLANTED_KEYS = [
  "id",
  "check",
  "target",
  "find",
  "replace",
  "more",
  "cases",
  "refuses",
  "stale",
  "rewrite",
  "forged",
];

export function obj(v: Json | undefined): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error(
      `expected an object, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v;
}

export function word(v: Json | undefined): bigint {
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v !== "number" && typeof v !== "string")
    throw new Error(`expected a word, got ${JSON.stringify(v)?.slice(0, 60)}`);
  return field(v);
}

export function words(v: Json | undefined): bigint[] {
  if (!Array.isArray(v))
    throw new Error(
      `expected an array, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

export const point = (v: Json | undefined): [bigint, bigint] => [
  word(obj(v).x),
  word(obj(v).y),
];

/** The second-opinion fault vectors of one circuit, in file order. */
export function faultVectors(circuit: string): { file: string; record: Obj }[] {
  const dir = path.join(vectorsDir(), "faults");
  return fs
    .readdirSync(dir)
    .filter((f) => new RegExp(`^\\d{3}-${circuit}-`).test(f))
    .sort()
    .map((file) => ({
      file,
      record: obj(JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"))),
    }));
}

const signals = (input: Signals): Parameters<Tester["calculateWitness"]>[0] =>
  input as Parameters<Tester["calculateWitness"]>[0];

/** The statement words the prover reads from an accepted witness: wires 1 to `count`. */
export async function statement(
  t: Tester,
  input: Signals,
  count: number,
): Promise<bigint[]> {
  const witness = await t.calculateWitness(signals(input));
  await t.expectConstraintPass(witness);
  return witness.slice(1, 1 + count);
}

type Stop = { template: string; line: number };

/**
 * Where the witness generator stops on a failed constraint, innermost template first, ending in the entry template.
 * The generator keeps the text of earlier failures, so only the frames after the previous entry-template frame count.
 */
export async function refusal(
  c: Circuit,
  t: Tester,
  input: Signals,
): Promise<Stop[]> {
  try {
    await t.calculateWitness(signals(input));
  } catch (e) {
    const stops = [
      ...String(e).matchAll(/Error in template (\w+?)_\d+ line: (\d+)/g),
    ].map((m) => ({ template: m[1], line: Number(m[2]) }));
    if (stops.length === 0 || stops[stops.length - 1].template !== c.template)
      throw e;
    const before = stops
      .slice(0, -1)
      .map((s) => s.template)
      .lastIndexOf(c.template);
    return stops.slice(before + 1);
  }
  throw new Error("the witness generator accepts the forged input");
}

function lineOf(c: Circuit, root: string, statementText: string): number {
  const text = fs.readFileSync(path.join(root, `${c.file}.circom`), "utf8");
  const cut = text.split(statementText);
  if (cut.length !== 2)
    throw new Error(
      `${JSON.stringify(statementText)} occurs ${cut.length - 1} times in ${c.file}.circom, expected once`,
    );
  return cut[0].split("\n").length;
}

/** Expects the witness generator of `t` to stop in the component, and at the statement, the case names. */
export async function expectRefusal(
  c: Circuit,
  t: Tester,
  k: Case,
  root: string = CIRCUITS,
): Promise<void> {
  const stops = await refusal(c, t, k.input);
  expect(stops[stops.length - 1]).toEqual({
    template: c.template,
    line: lineOf(c, root, k.refusedAt),
  });
  expect(stops.length > 1 ? stops[stops.length - 2].template : c.template).toBe(
    k.refusedIn,
  );
  expect(stops[0].template).toBe(k.deepest ?? k.refusedIn);
}

/** One wire index per .sym name of a tester's build; -1 for a signal the compiler replaced. */
function wires(t: Tester): Map<string, number> {
  const dir: unknown = Reflect.get(t, "dir");
  if (typeof dir !== "string")
    throw new Error("the tester has no build folder");
  const file = fs.readdirSync(dir).find((f) => f.endsWith(".sym"));
  if (!file) throw new Error(`no .sym file in ${dir}`);
  const out = new Map<string, number>();
  for (const line of fs
    .readFileSync(path.join(dir, file), "utf8")
    .split("\n")) {
    if (line === "") continue;
    const [, wire, , ...name] = line.split(",");
    out.set(name.join(","), Number(wire));
  }
  return out;
}

/** The statement words sit on wires 1 to n in the order given. */
export function expectWordOrder(t: Tester, names: readonly string[]): void {
  const at = wires(t);
  expect(names.map((w) => at.get(`main.${w}`))).toEqual(
    names.map((_, i) => i + 1),
  );
}

/** Reads test/faults/<name>.json: every fault names cases, or wires, and keeps what a case fault must keep. */
export function loadFaults(name: string): Planted[] {
  const file = path.join(PKG, "test", "faults", `${name}.json`);
  const doc: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!Array.isArray(doc) || doc.length === 0)
    throw new Error(`${file}: expected a non-empty array of faults`);
  const faults = doc as Planted[];
  for (const f of faults) {
    const extra = Object.keys(f).filter((k) => !PLANTED_KEYS.includes(k));
    if (extra.length)
      throw new Error(
        `${file}: fault ${f.id}: unknown fields ${extra.join(", ")}`,
      );
    const byCase = (f.cases?.length ?? 0) > 0;
    if (byCase === (f.forged !== undefined))
      throw new Error(`${file}: fault ${f.id}: give either cases or forged`);
    if (
      !byCase &&
      (f.refuses !== undefined ||
        f.stale !== undefined ||
        f.rewrite !== undefined)
    ) {
      throw new Error(
        `${file}: fault ${f.id}: refuses, stale and rewrite need cases`,
      );
    }
    if (
      faults.some(
        (g) => g !== f && (g.id === f.id || g.id.startsWith(`${f.id}-`)),
      )
    ) {
      throw new Error(
        `${file}: fault id ${f.id} equals or begins another id, and mutant folders are told apart by that prefix`,
      );
    }
  }
  return faults;
}

const edits = (f: Planted): Edit[] => [
  { target: f.target, find: f.find, replace: f.replace },
  ...(f.more ?? []),
];

/**
 * Copies circuits/ and applies the fault. For a case fault every edit must leave each later byte where it was (same
 * length and line breaks, or text added at the very end of a file): the names of anonymous components carry their
 * line and byte offset, and a carried witness is matched to the real circuit by name.
 */
function mutantRoot(c: Circuit, fault: Planted): string {
  const home = path.join(PKG, "build", "circomkit", c.file, "cases", fault.id);
  const root = path.join(home, "circuits");
  fs.rmSync(home, { recursive: true, force: true });
  fs.cpSync(CIRCUITS, root, { recursive: true });
  for (const edit of edits(fault)) {
    const target = path.join(root, edit.target);
    const text = fs.readFileSync(target, "utf8");
    if (text.split(edit.find).length !== 2)
      throw new Error(
        `fault ${fault.id}: "find" must match exactly once in ${edit.target}`,
      );
    const appended =
      edit.replace.startsWith(edit.find) && text.endsWith(edit.find);
    const breaks = (s: string): number[] =>
      [...s].flatMap((ch, i) => (ch === "\n" ? [i] : []));
    const inPlace =
      edit.replace.length === edit.find.length &&
      breaks(edit.replace).join() === breaks(edit.find).join();
    if (!appended && !inPlace)
      throw new Error(
        `fault ${fault.id}: the edit of ${edit.target} moves the text after it`,
      );
    fs.writeFileSync(
      target,
      text.replace(edit.find, () => edit.replace),
    );
  }
  return root;
}

const mutants = new Map<string, Promise<{ root: string; t: Tester }>>();

function mutantOf(
  c: Circuit,
  fault: Planted,
): Promise<{ root: string; t: Tester }> {
  const key = `${c.file}\n${fault.id}`;
  let made = mutants.get(key);
  if (!made) {
    made = (async () => {
      const root = mutantRoot(c, fault);
      return {
        root,
        t: await tester("forged", {
          file: c.file,
          template: c.template,
          root,
          dirBuild: path.join(path.dirname(root), "build"),
        }),
      };
    })();
    mutants.set(key, made);
  }
  return made;
}

function json(input: Signals): { [signal: string]: JsonSignal } {
  return Object.fromEntries(
    Object.entries(input).map(([k, v]) => [
      k,
      Array.isArray(v) ? v.map(String) : String(v),
    ]),
  );
}

/**
 * One forged input against one planted fault. The real witness generator stops where the case says. The edited
 * circuit computes a witness that publishes the predicted words; every wire of it is then written over the edited
 * circuit's witness of the honest input, where the constraints must accept it, and carried by name into the real
 * circuit, where they must refuse it. Only the signals the fault declares stale may keep their honest values there.
 */
export async function checkCase(
  c: Circuit,
  real: Tester,
  fault: Planted,
  k: Case,
): Promise<void> {
  await expectRefusal(c, real, k);
  const mutant = (await mutantOf(c, fault)).t;
  const witness = await mutant.calculateWitness(signals(k.input));
  expect(witness.slice(1, 1 + c.words)).toEqual(k.publicWords);
  const forged: { [symbol: string]: string } = {};
  const named = new Set<number>();
  const mutantWires = wires(mutant);
  for (const [name, wire] of mutantWires) {
    if (wire <= 0 || named.has(wire)) continue;
    named.add(wire);
    forged[name] = witness[wire].toString();
  }
  expect(named.size).toBe(witness.length - 1);
  const stale = fault.stale === undefined ? undefined : new RegExp(fault.stale);
  const realOnly = [...wires(real)]
    .filter(([name, wire]) => wire > 0 && !mutantWires.has(name))
    .map(([name]) => name);
  expect(realOnly.filter((name) => !stale?.test(name))).toEqual([]);
  if (stale) expect(realOnly.length).toBeGreaterThan(0);
  const { id, target, find, replace, more } = fault;
  await checkFault(
    {
      id,
      target,
      find,
      replace,
      more,
      file: c.file,
      template: c.template,
      input: json(k.honest),
      forged,
    },
    { scope: c.file },
  );
}

/**
 * One forged input against an edit that changes what is proved: the real witness generator stops where the case
 * says, and the edited circuit accepts the input and publishes the predicted words.
 */
export async function checkRewrite(
  c: Circuit,
  real: Tester,
  fault: Planted,
  k: Case,
): Promise<void> {
  await expectRefusal(c, real, k);
  const mutant = (await mutantOf(c, fault)).t;
  expect(await statement(mutant, k.input, c.words)).toEqual(k.publicWords);
}

/** A forged input the edited circuit must still refuse, where the case says: another check is what stops it there. */
export async function checkStillRefused(
  c: Circuit,
  fault: Planted,
  k: Case,
): Promise<void> {
  const mutant = await mutantOf(c, fault);
  await expectRefusal(c, mutant.t, k, mutant.root);
}

/** A fault whose mutant computes the forgery from the honest input, with `forged` written over its witness. */
export async function checkWires(
  c: Circuit,
  fault: Planted,
  honest: Signals,
): Promise<void> {
  const { id, target, find, replace, more } = fault;
  await checkFault(
    {
      id,
      target,
      find,
      replace,
      more,
      file: c.file,
      template: c.template,
      input: json(honest),
      forged: fault.forged ?? {},
    },
    { scope: c.file },
  );
}
