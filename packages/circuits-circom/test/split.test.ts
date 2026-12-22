// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/split.json";
import {
  accepts,
  checkFault,
  CIRCUITS,
  type Edit,
  field,
  forge,
  type Json,
  type JsonSignal,
  PKG,
  type Tester,
  tester,
  vector,
} from "./harness";

const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const LONG = 600_000;
const WORDS = [
  "bound_params_hash",
  "time_word",
  "ks_root",
  "hook_root",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
  "nullifier",
  "root",
  "out_1_leaf",
  "out_1_eph_x",
  ...[0, 1, 2, 3, 4].map((i) => `out_1_ct[${i}]`),
  "out_2_leaf",
  "out_2_eph_x",
  ...[0, 1, 2, 3, 4].map((i) => `out_2_ct[${i}]`),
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
const KS_LEAF = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];

type Obj = { [key: string]: Json };
type Signals = { [signal: string]: JsonSignal };
/** Edits keep the length of the text they replace: names of anonymous components carry a byte offset. */
type Planted = Edit & {
  id: string;
  more?: Edit[];
  /** a case of vectors/split.json, or the number of a second-opinion fault vector. */
  case?: string;
  /** the template whose constraint stops the real witness generator on that case. */
  stops?: string;
  /** wires written over the witness of the honest account vector. */
  forged?: { [symbol: string]: string };
};

function obj(v: Json | undefined): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error(
      `expected an object, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v;
}

function word(v: Json | undefined): number | string {
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v !== "number" && typeof v !== "string")
    throw new Error(`expected a word, got ${JSON.stringify(v)?.slice(0, 60)}`);
  return v;
}

function words(v: Json | undefined): (number | string)[] {
  if (!Array.isArray(v))
    throw new Error(
      `expected an array, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

/** Maps a vector (Noir parameter shape plus the circom words) to Split's input signals. */
function splitInput(record: Obj): Signals {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  const keystore = obj(noir.keystore);
  const point = (v: Json | undefined): JsonSignal => [
    word(obj(v).x),
    word(obj(v).y),
  ];
  const pick = (v: Json | undefined, names: string[]): JsonSignal =>
    names.map((k) => word(obj(v)[k]));
  const input: Signals = {};
  for (const w of WORDS.slice(0, 6)) input[`${w}_in`] = word(noir[w]);
  for (const k of ["owner_tag", "index_in", "blind_1", "blind_2"])
    input[k] = word(noir[k]);
  for (const k of ["note_in", "note_out_1", "note_out_2"])
    input[k] = pick(noir[k], NOTE);
  for (const k of ["nk", "eph_1", "eph_2", "sig_z"])
    input[`${k}_bits`] = words(extra[`${k}_bits`]);
  for (const k of ["compliance_pk", "ak", "c_mint"])
    input[`${k}_eighth`] = point(extra[`${k}_eighth`]);
  for (const k of ["is_account", "slot", "acc_secret", "blind"])
    input[`keystore_${k}`] = word(keystore[k]);
  return {
    ...input,
    keystore_leaf: pick(keystore.leaf, KS_LEAF),
    keystore_path: words(keystore.path),
    path_in: words(noir.path_in),
    ak: point(noir.ak),
    c_mint: point(noir.c_mint),
    sig_r: point(extra.sig_r),
  };
}

const publicOf = (record: Obj): bigint[] => words(record.public).map(field);
const signals = (input: Signals): Parameters<Tester["calculateWitness"]>[0] =>
  input as Parameters<Tester["calculateWitness"]>[0];

const FORGED = obj(
  JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "vectors", "split.json"), "utf8"),
  ),
);
const FAULT_DIR = path.join(
  process.env.HOWL_VECTORS ??
    path.join(PKG, "test", "vectors", "second_opinion"),
  "faults",
);
const FAULT_FILES = fs
  .readdirSync(FAULT_DIR)
  .filter((f) => /^\d{3}-split-/.test(f))
  .sort();
const faultVector = (file: string): Obj =>
  obj(JSON.parse(fs.readFileSync(path.join(FAULT_DIR, file), "utf8")));

function caseRecord(name: string): Obj {
  if (!/^\d{3}$/.test(name)) return obj(obj(FORGED.cases)[name]);
  const file = FAULT_FILES.find((f) => f.startsWith(`${name}-`));
  if (!file) throw new Error(`no split fault vector ${name} in ${FAULT_DIR}`);
  return faultVector(file);
}

/** The public words the prover reads: witness wires 1 to 22. */
async function statement(t: Tester, record: Obj): Promise<bigint[]> {
  const witness = await t.calculateWitness(signals(splitInput(record)));
  await t.expectConstraintPass(witness);
  return witness.slice(1, 1 + WORDS.length).map(field);
}

const reported = new WeakMap<Tester, number>();

/**
 * The templates named by the witness generator when it stops on a failed constraint, innermost first. One generator
 * appends each failure to the text of the earlier ones, so only the new names count.
 */
async function refusedIn(t: Tester, record: Obj): Promise<string[]> {
  try {
    await t.calculateWitness(signals(splitInput(record)));
  } catch (e) {
    const names = [...String(e).matchAll(/Error in template (\w+?)_\d+/g)].map(
      (m) => m[1],
    );
    const before = reported.get(t) ?? 0;
    reported.set(t, names.length);
    return names.slice(before);
  }
  throw new Error(
    `${String(record.fault)}: the witness generator accepts the forged input`,
  );
}

function symbols(t: Tester): Map<string, number> {
  const dir: unknown = Reflect.get(t, "dir");
  if (typeof dir !== "string")
    throw new Error("the tester has no build folder");
  const file = fs.readdirSync(dir).find((f) => f.endsWith(".sym"));
  if (!file) throw new Error(`no .sym file in ${dir}`);
  const wires = new Map<string, number>();
  for (const line of fs
    .readFileSync(path.join(dir, file), "utf8")
    .split("\n")) {
    if (line === "") continue;
    const [, wire, , ...name] = line.split(",");
    wires.set(name.join(","), Number(wire));
  }
  return wires;
}

/** Every wire of the witness the edited circuits compute for `record`, one name per wire. */
async function mutantWitness(
  fault: Planted,
  record: Obj,
): Promise<{ [symbol: string]: string }> {
  const home = path.join(
    PKG,
    "build",
    "circomkit",
    "split",
    "forged",
    `${fault.id}-${process.pid}`,
  );
  const root = path.join(home, "circuits");
  fs.rmSync(home, { recursive: true, force: true });
  fs.cpSync(CIRCUITS, root, { recursive: true });
  for (const edit of [fault, ...(fault.more ?? [])]) {
    const target = path.join(root, edit.target);
    const text = fs.readFileSync(target, "utf8");
    if (text.split(edit.find).length !== 2)
      throw new Error(
        `fault ${fault.id}: "find" must match exactly once in ${edit.target}`,
      );
    fs.writeFileSync(
      target,
      text.replace(edit.find, () => edit.replace),
    );
  }
  const t = await tester("forged", {
    file: "split",
    template: "Split",
    root,
    dirBuild: path.join(home, "build"),
  });
  expect(await statement(t, record)).toEqual(publicOf(record));
  const witness = await t.calculateWitness(signals(splitInput(record)));
  const out: { [symbol: string]: string } = {};
  const seen = new Set<number>();
  for (const [name, wire] of symbols(t)) {
    if (wire > 0 && !seen.has(wire)) out[name] = witness[wire].toString();
    seen.add(wire);
  }
  fs.rmSync(home, { recursive: true, force: true });
  return out;
}

describe("Split", () => {
  let real: Tester;
  const account = vector("split", SEEDS[0], "account");

  beforeAll(async () => {
    real = await tester("split", { file: "split", template: "Split" });
  }, LONG);

  it("publishes the 22 statement words in order as the first wires", () => {
    const wires = symbols(real);
    expect(WORDS.map((w) => wires.get(`main.${w}`))).toEqual(
      WORDS.map((_, i) => i + 1),
    );
  });

  for (const kind of ["key", "account"]) {
    for (const seed of SEEDS) {
      it(
        `accepts the ${kind} vector ${seed} and returns its public words`,
        async () => {
          const record = vector("split", seed, kind);
          expect(await statement(real, record)).toEqual(publicOf(record));
        },
        LONG,
      );
    }
  }

  it(
    "gives the same public words for the second word of nk, both ephemeral scalars and sig_z",
    async () => {
      const record = obj(FORGED.aliased);
      expect(await statement(real, record)).toEqual(publicOf(record));
      const again = {
        ...record,
        circom: { ...obj(record.circom), ...obj(record.circom_alt) },
      };
      expect(splitInput(again)).not.toEqual(splitInput(record));
      expect(await statement(real, again)).toEqual(publicOf(record));
    },
    LONG,
  );

  it(
    "pins every public word but hook_root, which no constraint reads",
    async () => {
      const input = signals(splitInput(account));
      const honest = publicOf(account);
      for (const [i, name] of WORDS.entries()) {
        const forged = { [`main.${name}`]: honest[i] + 1n };
        if (name === "hook_root")
          expect(await accepts(real, input, forged)).toBe(true);
        else await forge(real, input, forged);
      }
    },
    LONG,
  );

  const REFUSED_IN: { [vector: string]: string[] } = {
    "024": ["Conservation"],
    "025": ["SubgroupPoint", "InputKey"],
    "027": ["SubgroupPoint"],
    "028": ["SubgroupPoint"],
    "029": ["Authorize"],
    "030": ["LeanRoot", "OpenInput"],
    "048": ["Conservation"],
  };
  for (const file of FAULT_FILES) {
    const record = faultVector(file);
    it(
      `fault vector ${file}: ${String(record.expect)}`,
      async () => {
        if (record.expect === "accepted") {
          expect(await statement(real, record)).toEqual(publicOf(record));
          return;
        }
        expect(await refusedIn(real, record)).toEqual([
          ...REFUSED_IN[file.slice(0, 3)],
          "Split",
        ]);
      },
      LONG,
    );
  }

  it("proves another root for a wrong sibling and the same nullifier for nk + n", async () => {
    const honest = publicOf(vector("split", SEEDS[0], "key"));
    const sibling = publicOf(caseRecord("031"));
    expect(sibling[7]).not.toBe(honest[7]);
    expect(sibling.filter((_, i) => i !== 7)).toEqual(
      honest.filter((_, i) => i !== 7),
    );
    expect(publicOf(caseRecord("026"))).toEqual(honest);
  });
});

describe("planted faults: split", () => {
  const faults: Planted[] = JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "faults", "split.json"), "utf8"),
  );
  const account = vector("split", SEEDS[0], "account");
  // hook_root is free, so it can carry the nullifier to the mutant that takes one from the prover.
  const honest = {
    ...splitInput(account),
    hook_root_in: publicOf(account)[6].toString(),
  };

  it("covers every forged case", () => {
    const used = new Set(faults.map((f) => f.case));
    expect(Object.keys(obj(FORGED.cases)).filter((c) => !used.has(c))).toEqual(
      [],
    );
  });

  for (const fault of faults) {
    it(
      fault.id,
      async () => {
        if (fault.find.length !== fault.replace.length)
          throw new Error(
            `fault ${fault.id}: "replace" must be as long as "find"`,
          );
        if ((fault.case === undefined) === (fault.forged === undefined))
          throw new Error(`fault ${fault.id}: give either case or forged`);
        let forged = fault.forged ?? {};
        if (fault.case !== undefined) {
          const record = caseRecord(fault.case);
          const real = await tester("split", {
            file: "split",
            template: "Split",
          });
          expect((await refusedIn(real, record))[0]).toBe(fault.stops);
          forged = await mutantWitness(fault, record);
        }
        const { id, target, find, replace, more } = fault;
        await checkFault({
          id,
          target,
          find,
          replace,
          more,
          file: "split",
          template: "Split",
          input: honest,
          forged,
        });
      },
      LONG,
    );
  }
});

describe("constraint budget at O2", () => {
  for (const b of budgets.templates) {
    it(
      `${b.template} costs ${b.nonlinear + b.linear}, at most ${b.ceiling}`,
      async () => {
        const t = await tester("budget", {
          file: "split",
          template: b.template,
          opt: 2,
        });
        expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
        expect(b.nonlinear + b.linear).toBeLessThanOrEqual(b.ceiling);
      },
      LONG,
    );
  }
});
