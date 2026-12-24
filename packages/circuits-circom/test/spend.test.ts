// SPDX-License-Identifier: Apache-2.0
// spend.circom against the second opinion: vectors/spend.json (scripts/gen_spend_vectors.py) holds accepted inputs
// with the outputs the Python model predicts and forged inputs, each naming the one rule it breaks. A forged input is
// refused at the line of that rule, and accepted, with the outputs the model predicts, by every planted fault it names
// (faults/spend_inputs.json): there the whole witness is recomputed from the forged input, which is what a cheater
// does. faults/spend.json holds the faults a few overwritten signals can show, run by the harness.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import budgets from "./budgets/spend.json";
import {
  CIRCUITS,
  forge,
  type Json,
  mod,
  N,
  PKG,
  plantedFaults,
  R,
  type Tester,
  tester,
  toBits,
  vector,
} from "./harness";

const FILE = "lib/spend";
const FIXTURE = path.join(PKG, "test", "fixtures", "spend", "circuits");
const BUILD = path.join(PKG, "build", "circomkit", "spend");
const PLANTED = path.join(BUILD, "planted");
const FAULT_TIMEOUT_MS = 300_000;
const TWO_32 = 1n << 32n;
const TWO_64 = 1n << 64n;
const TWO_128 = 1n << 128n;
const WORD_BITS = 252;
const OFFSET = (1n << 251n) + 1n;
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const KINDS = ["key", "account"];

type Template =
  | "TimeWord"
  | "Authorize"
  | "SelfOwner"
  | "InputKey"
  | "OpenInput"
  | "Conservation"
  | "SpendCore";
type Signals = { [name: string]: bigint | bigint[] };
type Words = { [name: string]: string | string[] };
type Outputs = {
  owner: string;
  nk_x: string;
  account_id: string;
  now: string;
  root_time: string;
  shared_x: string | null;
  nullifier: string | null;
  root: string;
  self_owner: string;
};
type Case = {
  label: string;
  input?: Words;
  base?: string;
  set?: Words;
  expect: Outputs;
};
type StoredForgery = {
  name: string;
  template: Template;
  base: string;
  rule: string;
  plants: string[];
  set: { [name: string]: string | (string | number)[] };
  planted: Partial<Outputs> | null;
};
type Vectors = {
  zero_word: string;
  aliases: { base: string; nk_word: string; other_word: string }[];
  cases: Case[];
  forgeries: StoredForgery[];
  self_owners: { [name: string]: string }[];
};
type Edit = { target: string; find: string; replace: string };
type Plant = {
  id: string;
  target?: string;
  find?: string;
  replace?: string;
  from?: string;
  honest?: string;
};
/** A forged input ready to run: where the real template stops, the faults that let it through, what they return. */
type Forged = {
  name: string;
  template: Template;
  params: number[];
  input: Signals;
  rule: string;
  plants: string[];
  planted?: Signals;
  honest: { input: Signals; expect: Signals };
};

const vectors: Vectors = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "vectors", "spend.json"), "utf8"),
);
const plants: Plant[] = JSON.parse(
  fs.readFileSync(
    path.join(PKG, "test", "faults", "spend_inputs.json"),
    "utf8",
  ),
);
const CASES = new Map(vectors.cases.map((c) => [c.label, c]));
const SOURCE = fs
  .readFileSync(path.join(CIRCUITS, `${FILE}.circom`), "utf8")
  .split("\n");

function lineOf(text: string): number {
  const hits = SOURCE.flatMap((line, i) =>
    line.includes(text) ? [i + 1] : [],
  );
  if (hits.length !== 1)
    throw new Error(
      `${FILE}.circom: ${JSON.stringify(text)} is on ${hits.length} lines, expected one`,
    );
  return hits[0];
}

/** Per rule of the statement: the template of spend.circom that enforces it and the line where a witness stops. */
const CHECK: { [rule: string]: { template: Template; line: number } } = {
  "ak-subgroup": {
    template: "Authorize",
    line: lineOf("ak_sub <== SubgroupPoint()(ak, ak_eighth);"),
  },
  "nk-bits": {
    template: "Authorize",
    line: lineOf("nk_u <== ScalarBits()(nk_bits);"),
  },
  "nk-identity": {
    template: "Authorize",
    line: lineOf("NotIdentity()(nk_pub);"),
  },
  "is-account-bool": {
    template: "Authorize",
    line: lineOf("Bool()(keystore_is_account);"),
  },
  "slot-range": {
    template: "Authorize",
    line: lineOf("signal slot_bit[20] <== Bits(20)(keystore_slot);"),
  },
  "owner-tag-zero": {
    template: "Authorize",
    line: lineOf("owner <== AddressOwnerHash()("),
  },
  "time-range": {
    template: "Authorize",
    line: lineOf("(now, root_time) <== TimeWord()(time_word);"),
  },
  "eta-range": {
    template: "Authorize",
    line: lineOf("signal live <== KsLiveSpendCommit()(keystore_leaf, now);"),
  },
  "leaf-account": {
    template: "Authorize",
    line: lineOf(
      "keystore_is_account * (keystore_leaf[0] - account_id) === 0;",
    ),
  },
  "leaf-key": {
    template: "Authorize",
    line: lineOf("keystore_is_account * (key_commit - live) === 0;"),
  },
  "keystore-root": {
    template: "Authorize",
    line: lineOf("keystore_is_account * (root - ks_root) === 0;"),
  },
  "c-mint-subgroup": {
    template: "InputKey",
    line: lineOf("ScalarMul()(nk_u, SubgroupPoint()(c_mint, c_mint_eighth));"),
  },
  "note-version": {
    template: "OpenInput",
    line: lineOf("note[0] === noteVersion();"),
  },
  "note-owner": { template: "OpenInput", line: lineOf("note[5] === owner;") },
  "note-rule": { template: "OpenInput", line: lineOf("note[3] === rule;") },
  "note-c-mint": {
    template: "OpenInput",
    line: lineOf("note[8] === c_mint_x;"),
  },
  "value-range": {
    template: "OpenInput",
    line: lineOf("Range(128)(note[4]);"),
  },
  "index-range": {
    template: "OpenInput",
    line: lineOf("root <== LeanRoot(32)(leaf, index, path);"),
  },
  "empty-level-bit": {
    template: "OpenInput",
    line: lineOf("root <== LeanRoot(32)(leaf, index, path);"),
  },
  "time-bits": {
    template: "TimeWord",
    line: lineOf("signal bit[128] <== Bits(128)(time_word);"),
  },
  conservation: {
    template: "Conservation",
    line: lineOf("total_in === total_out;"),
  },
};

const big = (w: string | number): bigint => BigInt(w);

/** One signal of an input or output set that holds a single word. */
function one(signals: Signals, name: string): bigint {
  const v = signals[name];
  if (typeof v !== "bigint") throw new Error(`${name} is not one word`);
  return v;
}

/** One signal of an input or output set that holds a list of words. */
function many(signals: Signals, name: string): bigint[] {
  const v = signals[name];
  if (!Array.isArray(v)) throw new Error(`${name} is not a list of words`);
  return v;
}

/** A point a stored forgery writes over `name`. */
function pointOf(f: StoredForgery, name: string): bigint[] {
  const v = f.set[name];
  if (!Array.isArray(v) || v.length !== 2)
    throw new Error(`${f.name}: ${name} is not a point`);
  return v.map(big);
}

function word(words: Words, name: string): bigint {
  const v = words[name];
  if (typeof v !== "string") throw new Error(`${name} is not one word`);
  return BigInt(v);
}

function list(words: Words, name: string): bigint[] {
  const v = words[name];
  if (!Array.isArray(v)) throw new Error(`${name} is not a list of words`);
  return v.map(big);
}

/** The input words of a stored case, with its base case underneath when it is stored as a difference. */
function wordsOf(label: string): Words {
  const c = CASES.get(label);
  if (!c)
    throw new Error(`no case ${JSON.stringify(label)} in vectors/spend.json`);
  if (c.input) return c.input;
  if (c.base === undefined || !c.set)
    throw new Error(
      `case ${JSON.stringify(label)} has neither an input nor a base`,
    );
  return { ...wordsOf(c.base), ...c.set };
}

function expectOf(label: string): Outputs {
  const c = CASES.get(label);
  if (!c)
    throw new Error(`no case ${JSON.stringify(label)} in vectors/spend.json`);
  return c.expect;
}

const AUTHORIZE_WORDS = [
  "owner_tag",
  "keystore_is_account",
  "keystore_slot",
  "keystore_acc_secret",
  "keystore_blind",
  "ks_root",
  "time_word",
];
const AUTHORIZE_LISTS = ["ak", "ak_eighth", "keystore_leaf", "keystore_path"];

function authorizeIn(w: Words, bit?: [number, bigint]): Signals {
  const nkBits = toBits(word(w, "nk_word"), WORD_BITS);
  if (bit) nkBits[bit[0]] = bit[1];
  const out: Signals = { nk_bits: nkBits };
  for (const name of AUTHORIZE_WORDS) out[name] = word(w, name);
  for (const name of AUTHORIZE_LISTS) out[name] = list(w, name);
  return out;
}

const keyIn = (w: Words): Signals => ({
  nk_u: toBits(word(w, "nk_word"), WORD_BITS),
  c_mint: list(w, "c_mint"),
  c_mint_eighth: list(w, "c_mint_eighth"),
});

/** OpenInput's inputs as an entry circuit wires them: the owner of Authorize, the shared secret of InputKey. */
function openIn(w: Words, from: Outputs): Signals {
  if (from.shared_x === null) throw new Error("this case has no shared secret");
  return {
    note: list(w, "note"),
    owner: big(from.owner),
    shared_x: big(from.shared_x),
    c_mint_x: list(w, "c_mint")[0],
    index: word(w, "index"),
    path: list(w, "path"),
    rule: word(w, "rule"),
  };
}

const coreIn = (w: Words, bit?: [number, bigint]): Signals => ({
  ...authorizeIn(w, bit),
  c_mint: list(w, "c_mint"),
  c_mint_eighth: list(w, "c_mint_eighth"),
  note: list(w, "note"),
  index: word(w, "index"),
  path: list(w, "path"),
  rule: word(w, "rule"),
  blind: word(w, "blind"),
});

function inputOf(template: Template, label: string): Signals {
  const w = wordsOf(label);
  if (template === "Authorize") return authorizeIn(w);
  if (template === "InputKey") return keyIn(w);
  if (template === "OpenInput") return openIn(w, expectOf(label));
  if (template === "SpendCore") return coreIn(w);
  throw new Error(`no stored inputs for ${template}`);
}

const AUTHORIZE_OUT = [
  "owner",
  "nk_x",
  "account_id",
  "now",
  "root_time",
] as const;
const CORE_OUT = [
  ...AUTHORIZE_OUT,
  "shared_x",
  "nullifier",
  "root",
  "self_owner",
] as const;

/** The outputs of `template` among the predicted words; a word the model could not predict is left out. */
function outputsOf(template: Template, o: Partial<Outputs>): Signals {
  const names: readonly (keyof Outputs)[] =
    template === "Authorize"
      ? AUTHORIZE_OUT
      : template === "InputKey"
        ? ["shared_x"]
        : template === "OpenInput"
          ? ["nullifier", "root"]
          : CORE_OUT;
  const out: Signals = {};
  for (const name of names) {
    const v = o[name];
    if (typeof v === "string") out[name] = BigInt(v);
  }
  return out;
}

function honestOf(
  template: Template,
  label: string,
): { input: Signals; expect: Signals } {
  const expect = outputsOf(template, expectOf(label));
  if (template === "Authorize") {
    const w = wordsOf(label);
    return {
      input: inputOf(template, label),
      expect: {
        ...expect,
        nk_u: toBits(word(w, "nk_word"), WORD_BITS),
        ak_sub: list(w, "ak"),
      },
    };
  }
  return { input: inputOf(template, label), expect };
}

function forgedOf(f: StoredForgery): Forged {
  const base = wordsOf(f.base);
  const set: Words = {};
  let bit: [number, bigint] | undefined;
  for (const [name, v] of Object.entries(f.set)) {
    if (name === "nk_bit") {
      if (!Array.isArray(v) || v.length !== 2)
        throw new Error(`${f.name}: nk_bit is [index, value]`);
      bit = [Number(v[0]), BigInt(v[1])];
    } else {
      set[name] = Array.isArray(v) ? v.map(String) : v;
    }
  }
  let input: Signals;
  if (f.template === "OpenInput") {
    input = openIn(base, expectOf(f.base));
    for (const name of Object.keys(set)) {
      if (!(name in input))
        throw new Error(`${f.name}: OpenInput has no input ${name}`);
      input[name] = Array.isArray(set[name])
        ? list(set, name)
        : word(set, name);
    }
  } else if (f.template === "Authorize") {
    input = authorizeIn({ ...base, ...set }, bit);
  } else if (f.template === "InputKey") {
    input = keyIn({ ...base, ...set });
  } else {
    input = coreIn({ ...base, ...set }, bit);
  }
  const planted = f.planted ? outputsOf(f.template, f.planted) : undefined;
  return {
    name: f.name,
    template: f.template,
    params: [],
    input,
    rule: f.rule.split("+")[0],
    plants: f.plants,
    planted,
    honest: honestOf(f.template, f.base),
  };
}

const TIME = word(wordsOf("key-20261221"), "time_word");
const FORGED: Forged[] = [
  ...vectors.forgeries.map(forgedOf),
  {
    name: "TimeWord: 2^128",
    template: "TimeWord",
    params: [],
    input: { time_word: TWO_128 },
    rule: "time-bits",
    plants: ["time-range"],
    planted: { now: 0n, root_time: 0n },
    honest: {
      input: { time_word: TIME },
      expect: { now: TIME % TWO_64, root_time: TIME >> 64n },
    },
  },
  {
    name: "TimeWord: 2^128 more than an honest word",
    template: "TimeWord",
    params: [],
    input: { time_word: TWO_128 + TIME },
    rule: "time-bits",
    plants: ["time-range"],
    planted: { now: TIME % TWO_64, root_time: TIME >> 64n },
    honest: {
      input: { time_word: TIME },
      expect: { now: TIME % TWO_64, root_time: TIME >> 64n },
    },
  },
  {
    name: "Conservation: one more out than in",
    template: "Conservation",
    params: [1, 2],
    input: { ins: [1000n], outs: [700n, 300n], public_out: 1n },
    rule: "conservation",
    plants: ["conservation"],
    honest: {
      input: { ins: [1000n], outs: [700n, 300n], public_out: 0n },
      expect: {},
    },
  },
  {
    name: "Conservation: a sum that only matches mod r",
    template: "Conservation",
    params: [2, 1],
    input: { ins: [5n, 7n], outs: [13n], public_out: R - 2n },
    rule: "conservation",
    plants: ["conservation"],
    honest: {
      input: { ins: [5n, 7n], outs: [10n], public_out: 2n },
      expect: {},
    },
  },
];

const testerOf = (
  template: Template,
  params: number[] = [],
): Promise<Tester> =>
  template === "SpendCore"
    ? tester("spend_core", {
        file: "spend_core",
        template,
        root: FIXTURE,
        include: [CIRCUITS],
        dirBuild: BUILD,
      })
    : tester(template, { file: FILE, template, params });

/** Expects the witness generator to stop at `line` of `template`; its message grows over calls, so only the end counts. */
async function refusedAt(
  t: Tester,
  input: Signals,
  rule: string,
  outer?: Template,
): Promise<void> {
  const { template, line } = CHECK[rule];
  const tail =
    outer && outer !== template
      ? `Error in template ${outer}_\\d+ line: \\d+\\n`
      : "";
  expect(await t.expectFail(input)).toMatch(
    new RegExp(
      `Assert Failed\\.[^]*Error in template ${template}_\\d+ line: ${line}\\n${tail}$`,
    ),
  );
}

const refused = async (f: Forged): Promise<void> =>
  refusedAt(await testerOf(f.template, f.params), f.input, f.rule, f.template);

function member(doc: Json, key: string | number): Json {
  if (typeof doc !== "object" || doc === null)
    throw new Error(`the vector has no field ${key}`);
  const v = Array.isArray(doc) ? doc[Number(key)] : doc[String(key)];
  if (v === undefined) throw new Error(`the vector has no field ${key}`);
  return v;
}

function at(doc: Json, ...keys: (string | number)[]): Json {
  return keys.reduce(member, doc);
}

function wordAt(doc: Json, ...keys: (string | number)[]): bigint {
  const v = at(doc, ...keys);
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v !== "string" && typeof v !== "number")
    throw new Error(`the vector's ${keys.join(".")} is not a word`);
  return BigInt(v);
}

function wordsAt(doc: Json, ...keys: (string | number)[]): bigint[] {
  const v = at(doc, ...keys);
  if (!Array.isArray(v))
    throw new Error(`the vector's ${keys.join(".")} is not a list`);
  return v.map((_, i) => wordAt(v, i));
}

const pointAt = (doc: Json, ...keys: (string | number)[]): bigint[] => [
  wordAt(doc, ...keys, "x"),
  wordAt(doc, ...keys, "y"),
];
const NOTE_FIELDS = [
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
const LEAF_FIELDS = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];

/** The spend half of a second-opinion withdraw vector as SpendCore takes it, and the words it must return. */
function fromVector(
  v: Json,
  nkBits?: bigint[],
): { input: Signals; expect: Signals } {
  const input: Signals = {
    ak: pointAt(v, "inputs", "ak"),
    ak_eighth: pointAt(v, "circom", "ak_eighth"),
    nk_bits: nkBits ?? wordsAt(v, "circom", "nk_bits"),
    owner_tag: wordAt(v, "inputs", "owner_tag"),
    keystore_is_account: wordAt(v, "inputs", "keystore", "is_account"),
    keystore_slot: wordAt(v, "inputs", "keystore", "slot"),
    keystore_acc_secret: wordAt(v, "inputs", "keystore", "acc_secret"),
    keystore_blind: wordAt(v, "inputs", "keystore", "blind"),
    keystore_leaf: LEAF_FIELDS.map((k) =>
      wordAt(v, "inputs", "keystore", "leaf", k),
    ),
    keystore_path: wordsAt(v, "inputs", "keystore", "path"),
    ks_root: wordAt(v, "inputs", "ks_root"),
    time_word: wordAt(v, "inputs", "time_word"),
    c_mint: pointAt(v, "inputs", "c_mint"),
    c_mint_eighth: pointAt(v, "circom", "c_mint_eighth"),
    note: NOTE_FIELDS.map((k) => wordAt(v, "inputs", "old_note", k)),
    index: wordAt(v, "inputs", "old_note_index"),
    path: wordsAt(v, "inputs", "old_note_path"),
    rule: wordAt(v, "inputs", "old_note", "conditions_hash"),
    blind: wordAt(v, "inputs", "change_blind"),
  };
  const expect: Signals = {
    owner: wordAt(v, "inputs", "old_note", "owner"),
    nullifier: wordAt(v, "public", 8),
    root: wordAt(v, "public", 9),
    self_owner: wordAt(v, "inputs", "change_note", "owner"),
  };
  return { input, expect };
}

/** What the spend core does with each of the second opinion's forged withdraws: the rule that stops it, or null. */
const CORE_VERDICT: [RegExp, string | null][] = [
  [/^one more than the note holds$/, null],
  [/^C_mint plus a point of order 8$/, "c-mint-subgroup"],
  [/^same nullifier key as another scalar \(nk \+ n\)$/, null],
  [/^compliance key (with a part|plus a point) of order \d/, "c-mint-subgroup"],
  [/^account spend under a wrong keystore root$/, "keystore-root"],
  [/^the same leaf at index 4 \+ 2\^32$/, "index-range"],
  [/^one wrong sibling in the path$/, null],
  [/^change_eph = n \(0 mod n\)$/, null],
  [/^nk = n \(0 mod n\)$/, "nk-identity"],
  [/^AK plus a point of order \d, signature ground$/, "ak-subgroup"],
  [/^nk, change_eph and sig_z as u and as u \+ n$/, null],
];

function withdrawFaults(): { name: string; doc: Json }[] {
  const dir = path.join(
    process.env.HOWL_VECTORS ??
      path.join(PKG, "test", "vectors", "second_opinion"),
    "faults",
  );
  return fs
    .readdirSync(dir)
    .filter((name) => /^\d+-withdraw-.*\.json$/.test(name))
    .sort()
    .map((name) => {
      const stem = name.slice(0, -".json".length);
      const cut = stem.lastIndexOf("-");
      return {
        name: stem,
        doc: vector("faults", stem.slice(cut + 1), stem.slice(0, cut)),
      };
    });
}

describe("vectors/spend.json", () => {
  it("covers both owner kinds, the edge words and every rule", () => {
    expect(vectors.cases.length).toBeGreaterThanOrEqual(39);
    for (const seed of SEEDS)
      for (const kind of KINDS) expect(CASES.has(`${kind}-${seed}`)).toBe(true);
    expect(big(vectors.zero_word)).toBe(N - OFFSET);
    expect(
      vectors.aliases.map((a) => big(a.other_word) - big(a.nk_word)),
    ).toEqual(vectors.aliases.map(() => N));
    expect(vectors.aliases.map((a) => big(a.nk_word))).toContain(0n);
    expect(vectors.aliases.map((a) => big(a.other_word))).toContain(
      (1n << BigInt(WORD_BITS)) - 1n,
    );
    const rules = new Set(vectors.forgeries.flatMap((f) => f.rule.split("+")));
    expect([...rules].sort()).toEqual(
      Object.keys(CHECK)
        .filter((r) => r !== "time-bits" && r !== "conservation")
        .sort(),
    );
  });
});

describe("TimeWord", () => {
  const words = [
    0n,
    1n,
    TWO_64 - 1n,
    TWO_64,
    TWO_64 + 1n,
    TIME,
    TWO_128 - TWO_64,
    TWO_128 - 1n,
  ];

  it("splits a word below 2^128 into its two halves", async () => {
    const t = await testerOf("TimeWord");
    for (const w of words)
      await t.expectPass(
        { time_word: w },
        { now: w % TWO_64, root_time: w >> 64n },
      );
  });

  it("refuses a word of 2^128 or more", async () => {
    const t = await testerOf("TimeWord");
    for (const w of [TWO_128, TWO_128 + TIME, 1n << 129n, 1n << 254n, R - 1n])
      await refusedAt(t, { time_word: w }, "time-bits");
  });

  it("refuses a forged half, a forged word and a bit that is not 0 or 1", async () => {
    const t = await testerOf("TimeWord");
    const input = { time_word: TIME };
    await forge(t, input, { "main.now": (TIME % TWO_64) + 1n });
    await forge(t, input, { "main.root_time": (TIME >> 64n) + 1n });
    await forge(t, input, {
      "main.now": (TIME % TWO_64) + TWO_64,
      "main.root_time": (TIME >> 64n) - 1n,
    });
    await forge(t, input, { "main.time_word": TIME + TWO_128 });
    await forge(t, input, { "main.time_word": R - 1n });
    for (const i of [0, 63, 64, 127]) {
      await forge(t, input, { [`main.bit[${i}]`]: 2n });
      await forge(t, input, { [`main.bit[${i}]`]: R - 1n });
    }
  });
});

describe("Authorize accepts", () => {
  it("every case of the second opinion with its owner, nullifier key x, account, times and checked key", async () => {
    const t = await testerOf("Authorize");
    for (const c of vectors.cases) {
      const h = honestOf("Authorize", c.label);
      await t.expectPass(h.input, h.expect);
    }
  });

  it("both words of one nullifier scalar, with equal outputs but for the word itself", async () => {
    const t = await testerOf("Authorize");
    for (const a of vectors.aliases) {
      const h = honestOf("Authorize", a.base);
      const other = toBits(big(a.other_word), WORD_BITS);
      expect(mod(OFFSET + big(a.other_word), N)).toBe(
        mod(OFFSET + big(a.nk_word), N),
      );
      await t.expectPass(
        { ...h.input, nk_bits: other },
        { ...h.expect, nk_u: other },
      );
    }
  });

  it("a key owner whatever its keystore words hold inside their ranges", async () => {
    const plain = expectOf("key-20261221");
    for (const label of [
      "key owner, junk keystore",
      "key owner, keystore words at their range ends",
    ]) {
      const junk = expectOf(label);
      expect([junk.owner, junk.nk_x]).toEqual([plain.owner, plain.nk_x]);
      expect(wordsOf(label).keystore_leaf).not.toEqual(
        wordsOf("key-20261221").keystore_leaf,
      );
    }
  });
});

describe("Authorize, InputKey, OpenInput and SpendCore refuse", () => {
  for (const f of FORGED.filter(
    (x) => x.template !== "TimeWord" && x.template !== "Conservation",
  )) {
    it(`${f.template}: ${f.name} (${f.rule})`, () => refused(f));
  }
});

describe("Authorize forged witnesses", () => {
  const key = honestOf("Authorize", "key-20261221");
  const account = honestOf("Authorize", "account-20261221");

  it("an is_account of 2 or r - 1, and a key owner made an account", async () => {
    const t = await testerOf("Authorize");
    await forge(t, account.input, { "main.keystore_is_account": 2n });
    await forge(t, account.input, { "main.keystore_is_account": R - 1n });
    await forge(t, account.input, { "main.keystore_is_account": 0n });
    await forge(t, key.input, { "main.keystore_is_account": 1n });
  });

  it("a slot, pending eta or time word moved out of its range", async () => {
    const t = await testerOf("Authorize");
    const w = wordsOf("account-20261221");
    await forge(t, account.input, {
      "main.keystore_slot": word(w, "keystore_slot") + (1n << 20n),
    });
    await forge(t, account.input, { "main.keystore_slot": R - 1n });
    await forge(t, account.input, { "main.keystore_leaf[5]": TWO_64 });
    await forge(t, account.input, { "main.keystore_leaf[5]": R - 1n });
    await forge(t, account.input, {
      "main.time_word": word(w, "time_word") + TWO_128,
    });
    await forge(t, key.input, { "main.time_word": R - 1n });
  });

  it("six bad points written over ak, with the eighth a prover could offer", async () => {
    const t = await testerOf("Authorize");
    const bad = vectors.forgeries.filter(
      (f) => f.template === "Authorize" && f.name.startsWith("ak "),
    );
    expect(bad.length).toBe(9);
    for (const f of bad) {
      const [p, e] = [pointOf(f, "ak"), pointOf(f, "ak_eighth")];
      await forge(t, key.input, {
        "main.ak[0]": p[0],
        "main.ak[1]": p[1],
        "main.ak_eighth[0]": e[0],
        "main.ak_eighth[1]": e[1],
      });
      await forge(t, key.input, { "main.ak[0]": p[0], "main.ak[1]": p[1] });
    }
    await forge(t, key.input, {
      "main.ak_eighth[0]": 1n,
      "main.ak_eighth[1]": 0n,
    });
  });

  it("a nullifier key bit of 2 or r - 1, or flipped", async () => {
    const t = await testerOf("Authorize");
    const bits = many(key.input, "nk_bits");
    for (const i of [0, 1, 2, 126, 249, 250, 251]) {
      await forge(t, key.input, { [`main.nk_bits[${i}]`]: 2n });
      await forge(t, key.input, { [`main.nk_bits[${i}]`]: R - 1n });
      await forge(t, key.input, { [`main.nk_bits[${i}]`]: 1n - bits[i] });
    }
  });

  it("every output, the keystore root and each word of the account's leaf", async () => {
    const t = await testerOf("Authorize");
    for (const name of [
      ...AUTHORIZE_OUT,
      "nk_u[0]",
      "nk_u[251]",
      "ak_sub[0]",
      "ak_sub[1]",
    ]) {
      for (const h of [key, account]) {
        const honest = name.startsWith("nk_u")
          ? 1n
          : name.startsWith("ak_sub")
            ? many(h.input, "ak")[Number(name[7])]
            : one(h.expect, name);
        await forge(t, h.input, { [`main.${name}`]: mod(honest + 1n) });
      }
    }
    await forge(t, account.input, {
      "main.ks_root": mod(one(account.input, "ks_root") + 1n),
    });
    for (let i = 0; i < 6; i++)
      await forge(t, account.input, { [`main.keystore_leaf[${i}]`]: 9n });
    await forge(t, account.input, { "main.keystore_acc_secret": 9n });
    await forge(t, account.input, { "main.keystore_blind": 9n });
    await forge(t, account.input, { "main.owner_tag": 0n });
    await forge(t, key.input, { "main.owner_tag": 0n });
  });
});

describe("SelfOwner", () => {
  it("keeps a key owner's own owner and gives an account owner the owner under each blind", async () => {
    const t = await testerOf("SelfOwner");
    expect(vectors.self_owners.length).toBe(8);
    expect(
      vectors.self_owners.filter(
        (s) => s.is_account === "0x1" && s.out === s.owner,
      ).length,
    ).toBe(1);
    for (const s of vectors.self_owners) {
      const input = {
        is_account: big(s.is_account),
        owner: big(s.owner),
        account_id: big(s.account_id),
        blind: big(s.blind),
        nk_x: big(s.nk_x),
        owner_tag: big(s.owner_tag),
      };
      await t.expectPass(input, { out: big(s.out) });
      await forge(t, input, { "main.out": mod(big(s.out) + 1n) });
      if (s.is_account === "0x0" || s.out !== s.owner)
        await forge(t, input, { "main.is_account": 1n - big(s.is_account) });
      if (s.is_account === "0x1")
        for (const name of ["account_id", "blind", "nk_x", "owner_tag"])
          await forge(t, input, { [`main.${name}`]: 9n });
    }
  });
});

describe("InputKey", () => {
  it("returns the x of the nullifier secret for every key and compliance key of the second opinion", async () => {
    const t = await testerOf("InputKey");
    for (const c of vectors.cases.filter(
      (x) => x.input || (x.set && "nk_word" in x.set),
    )) {
      const h = honestOf("InputKey", c.label);
      await t.expectPass(h.input, h.expect);
    }
  });

  it("returns the same x for both words of one scalar", async () => {
    const t = await testerOf("InputKey");
    for (const a of vectors.aliases) {
      const h = honestOf("InputKey", a.base);
      await t.expectPass(
        { ...h.input, nk_u: toBits(big(a.other_word), WORD_BITS) },
        h.expect,
      );
    }
  });

  it("returns the identity's x for the zero scalar, which Authorize refuses before it gets here", async () => {
    const h = honestOf("InputKey", "key-20261221");
    await (
      await testerOf("InputKey")
    ).expectPass(
      { ...h.input, nk_u: toBits(big(vectors.zero_word), WORD_BITS) },
      { shared_x: 1n },
    );
  });

  it("refuses six bad points written over c_mint, a forged product and a forged scalar bit", async () => {
    const t = await testerOf("InputKey");
    const h = honestOf("InputKey", "key-20261221");
    const bad = vectors.forgeries.filter((f) => f.template === "InputKey");
    expect(bad.length).toBe(9);
    for (const f of bad) {
      const [p, e] = [pointOf(f, "c_mint"), pointOf(f, "c_mint_eighth")];
      await forge(t, h.input, {
        "main.c_mint[0]": p[0],
        "main.c_mint[1]": p[1],
        "main.c_mint_eighth[0]": e[0],
        "main.c_mint_eighth[1]": e[1],
      });
      await forge(t, h.input, {
        "main.c_mint[0]": p[0],
        "main.c_mint[1]": p[1],
      });
    }
    await forge(t, h.input, {
      "main.shared_x": mod(one(h.expect, "shared_x") + 1n),
    });
    for (const i of [0, 1, 2, 251])
      await forge(t, h.input, {
        [`main.nk_u[${i}]`]: 1n - many(h.input, "nk_u")[i],
      });
  });
});

describe("OpenInput", () => {
  it("returns the nullifier and the root of every case of the second opinion", async () => {
    const t = await testerOf("OpenInput");
    for (const c of vectors.cases) {
      const h = honestOf("OpenInput", c.label);
      await t.expectPass(h.input, h.expect);
    }
  });

  it("holds the edge cases: values 0 and 2^128 - 1, index 0 on an empty path, index 2^32 - 1, a rule, unchecked words", () => {
    const w = (label: string): Words => wordsOf(label);
    expect(list(w("value 0"), "note")[4]).toBe(0n);
    expect(list(w("value 2^128 - 1"), "note")[4]).toBe(TWO_128 - 1n);
    expect([
      word(w("index 0, empty path"), "index"),
      ...list(w("index 0, empty path"), "path"),
    ]).toEqual(Array(33).fill(0n));
    expect(word(w("index 2^32 - 1"), "index")).toBe(TWO_32 - 1n);
    expect(word(w("note under its rule"), "rule")).toBe(
      list(w("note under its rule"), "note")[3],
    );
    expect(word(w("note under its rule"), "rule")).not.toBe(0n);
    const loose = list(w("unchecked note words"), "note");
    expect([loose[1], loose[2], loose[7]]).toEqual([R - 1n, 5n, R - 1n]);
  });

  it("refuses a forged output and a forged word of the note, the owner, the rule, the key, the index or the path", async () => {
    const t = await testerOf("OpenInput");
    const h = honestOf("OpenInput", "key-20261221");
    await forge(t, h.input, {
      "main.nullifier": mod(one(h.expect, "nullifier") + 1n),
    });
    await forge(t, h.input, { "main.root": mod(one(h.expect, "root") + 1n) });
    for (let i = 0; i < 9; i++)
      await forge(t, h.input, { [`main.note[${i}]`]: 9n });
    await forge(t, h.input, {
      "main.note[4]": many(h.input, "note")[4] + TWO_128,
    });
    await forge(t, h.input, { "main.note[4]": R - 1n });
    for (const name of ["owner", "rule", "c_mint_x", "shared_x"])
      await forge(t, h.input, { [`main.${name}`]: 9n });
    await forge(t, h.input, { "main.index": one(h.input, "index") + TWO_32 });
    await forge(t, h.input, { "main.index": one(h.input, "index") + 1n });
    await forge(t, h.input, { "main.index": R - 1n });
    for (const i of [0, 2, 31])
      await forge(t, h.input, { [`main.path[${i}]`]: 9n });
  });
});

describe("Conservation", () => {
  const shapes: [number, number, bigint[], bigint[], bigint][] = [
    [1, 1, [1000n], [750n], 250n],
    [1, 1, [0n], [0n], 0n],
    [1, 1, [TWO_128 - 1n], [0n], TWO_128 - 1n],
    [1, 2, [600n], [250n, 350n], 0n],
    [1, 2, [TWO_128 - 1n], [TWO_128 - 1n, 0n], 0n],
    [2, 1, [600n, 400n], [1000n], 0n],
    [1, 3, [1000n], [400n, 599n, 1n], 0n],
  ];

  it("accepts sums that match over the integers", async () => {
    for (const [nin, nout, ins, outs, publicOut] of shapes) {
      await (
        await testerOf("Conservation", [nin, nout])
      ).expectPass({ ins, outs, public_out: publicOut });
    }
  });

  it("refuses one more or one less on either side, and a forged term", async () => {
    for (const [nin, nout, ins, outs, publicOut] of shapes) {
      const t = await testerOf("Conservation", [nin, nout]);
      const input = { ins, outs, public_out: publicOut };
      await refusedAt(
        t,
        { ...input, public_out: publicOut + 1n },
        "conservation",
      );
      await refusedAt(
        t,
        { ...input, ins: [ins[0] + 1n, ...ins.slice(1)] },
        "conservation",
      );
      await refusedAt(
        t,
        { ...input, outs: [mod(outs[0] - 1n), ...outs.slice(1)] },
        "conservation",
      );
      await forge(t, input, { "main.public_out": publicOut + 1n });
      await forge(t, input, { "main.ins[0]": ins[0] + 1n });
      await forge(t, input, {
        [`main.outs[${nout - 1}]`]: outs[nout - 1] + 1n,
      });
    }
  });
});

describe("SpendCore: the templates wired as an entry circuit wires them", () => {
  it("returns every predicted word of every case", async () => {
    const t = await testerOf("SpendCore");
    for (const c of vectors.cases) {
      const h = honestOf("SpendCore", c.label);
      await t.expectPass(h.input, h.expect);
    }
  });

  it("gives one nullifier for both words of one nullifier scalar", async () => {
    const t = await testerOf("SpendCore");
    for (const a of vectors.aliases) {
      const h = honestOf("SpendCore", a.base);
      await t.expectPass(
        { ...h.input, nk_bits: toBits(big(a.other_word), WORD_BITS) },
        h.expect,
      );
    }
  });

  it("returns the nullifier and root of the second opinion's withdraw vectors, plain and under a rule", async () => {
    const t = await testerOf("SpendCore");
    for (const circuit of ["withdraw", "rule_withdraw"]) {
      for (const seed of SEEDS) {
        for (const kind of KINDS) {
          const v = fromVector(vector(circuit, seed, kind));
          expect(v.input.rule === 0n).toBe(circuit === "withdraw");
          await t.expectPass(v.input, v.expect);
        }
      }
    }
  });

  it("treats each forged withdraw of the second opinion as the statement says", async () => {
    const t = await testerOf("SpendCore");
    const faults = withdrawFaults();
    expect(faults.length).toBeGreaterThanOrEqual(17);
    const seen = new Set<number>();
    for (const { name, doc } of faults) {
      const text = at(doc, "fault");
      if (typeof text !== "string") throw new Error(`${name}: no fault text`);
      const rows = CORE_VERDICT.flatMap(([pattern], i) =>
        pattern.test(text) ? [i] : [],
      );
      if (rows.length !== 1)
        throw new Error(
          `${name}: ${JSON.stringify(text)} matches ${rows.length} verdict rows, expected one`,
        );
      seen.add(rows[0]);
      const rule = CORE_VERDICT[rows[0]][1];
      const v = fromVector(doc);
      if (rule === null) {
        await t.expectPass(v.input, v.expect);
      } else {
        expect(at(doc, "expect")).toBe("refused");
        await refusedAt(t, v.input, rule, "SpendCore");
      }
      if (
        typeof doc === "object" &&
        doc !== null &&
        !Array.isArray(doc) &&
        "circom_alt" in doc
      ) {
        const other = wordsAt(doc, "circom_alt", "nk_bits");
        expect(other).not.toEqual(v.input.nk_bits);
        await t.expectPass(fromVector(doc, other).input, v.expect);
      }
    }
    expect(seen.size).toBe(CORE_VERDICT.length);
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template}(${b.params.join(", ")}) is ${b.nonlinear} + ${b.linear}`, async () => {
      const t = await tester("count", {
        file: FILE,
        template: b.template,
        params: b.params.map(Number),
        opt: 2,
      });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }
});

plantedFaults("spend");

function editsOf(p: Plant): Edit[] {
  if (p.from === undefined) {
    if (
      p.target === undefined ||
      p.find === undefined ||
      p.replace === undefined
    )
      throw new Error(`plant ${p.id}: needs target, find and replace, or from`);
    return [{ target: p.target, find: p.find, replace: p.replace }];
  }
  const [file, id] = p.from.split("/");
  const faults: (Edit & { id: string; more?: Edit[] })[] = JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "faults", `${file}.json`), "utf8"),
  );
  const fault = faults.find((f) => f.id === id);
  if (!fault)
    throw new Error(`plant ${p.id}: faults/${file}.json has no fault ${id}`);
  return [
    { target: fault.target, find: fault.find, replace: fault.replace },
    ...(fault.more ?? []),
  ];
}

const copies = new Map<string, string>();

/** Copies the circuits, applies the plant's edits to the copy and returns the copy's folder. */
function plant(p: Plant): string {
  const made = copies.get(p.id);
  if (made) return made;
  const dir = path.join(PLANTED, p.id);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.cpSync(CIRCUITS, path.join(dir, "circuits"), { recursive: true });
  for (const edit of editsOf(p)) {
    const file = path.join(dir, "circuits", edit.target);
    const text = fs.readFileSync(file, "utf8");
    const hits = edit.find === "" ? 0 : text.split(edit.find).length - 1;
    if (hits !== 1)
      throw new Error(
        `plant ${p.id}: "find" matches ${hits} times in ${edit.target}, it must match exactly once`,
      );
    fs.writeFileSync(
      file,
      text.replace(edit.find, () => edit.replace),
    );
  }
  copies.set(p.id, dir);
  return dir;
}

function plantedTester(
  p: Plant,
  template: Template,
  params: number[],
): Promise<Tester> {
  const dir = plant(p);
  const root = path.join(dir, "circuits");
  const dirBuild = path.join(dir, "build");
  return template === "SpendCore"
    ? tester("planted", {
        file: "spend_core",
        template,
        root: FIXTURE,
        include: [root],
        dirBuild,
      })
    : tester("planted", { file: FILE, template, params, root, dirBuild });
}

describe("planted faults with a forged input: spend", () => {
  it("names a fault for every forged input and a forged input for every fault", () => {
    const named = new Set(FORGED.flatMap((f) => f.plants));
    expect([...named].sort()).toEqual(plants.map((p) => p.id).sort());
    expect(new Set(plants.map((p) => p.id)).size).toBe(plants.length);
  });

  for (const p of plants) {
    it(
      p.id,
      async () => {
        const forged = FORGED.filter((f) => f.plants.includes(p.id));
        expect(forged.length).toBeGreaterThan(0);
        for (const f of forged) {
          await refused(f);
          const mutant = await plantedTester(p, f.template, f.params);
          if (f.planted) await mutant.expectPass(f.input, f.planted);
          else
            await mutant.expectConstraintPass(
              await mutant.calculateWitness(f.input),
            );
          const honest =
            p.honest === undefined ||
            f.template === "TimeWord" ||
            f.template === "Conservation"
              ? f.honest
              : honestOf(f.template, p.honest);
          await mutant.expectPass(honest.input, honest.expect);
        }
      },
      FAULT_TIMEOUT_MS,
    );
  }
});
