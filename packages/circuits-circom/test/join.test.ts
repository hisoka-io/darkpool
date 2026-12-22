// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/join.json";
import {
  accepts,
  CIRCUITS,
  forge,
  type Forgery,
  type Json,
  kit,
  PKG,
  R,
  type Tester,
  tester,
  vector,
} from "./harness";

const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const KINDS = ["key", "account"];
const LONG = 600_000;
const CEILING = 39_635;
const PREFIX = [
  "bound_params_hash",
  "time_word",
  "ks_root",
  "hook_root",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
];
const WORDS = [
  ...PREFIX,
  "nullifier_a",
  "nullifier_b",
  "root",
  "out_leaf",
  "out_eph_x",
  ...[0, 1, 2, 3, 4].map((i) => `out_ct[${i}]`),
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
const KEYSTORE = ["is_account", "slot", "acc_secret", "blind", "leaf", "path"];
const KS_LEAF = [
  "account_id",
  "version",
  "spend_commit",
  "recovery_commit",
  "pending_commit",
  "pending_eta",
];
const NOIR = [
  ...PREFIX,
  "ak",
  "nk",
  "owner_tag",
  "keystore",
  "c_mint",
  "note_a",
  "index_a",
  "path_a",
  "note_b",
  "blind_b",
  "index_b",
  "path_b",
  "sig_r",
  "sig_z",
  "note_out",
  "eph_out",
  "blind_out",
];
const EXTRAS = [
  "nk_bits",
  "eph_out_bits",
  "compliance_pk_eighth",
  "c_mint_eighth",
  "ak_eighth",
  "sig_r",
  "sig_z",
  "sig_z_bits",
];

type Obj = { [key: string]: Json };
type Signals = { [signal: string]: bigint | bigint[] };
type Frame = { template: string; line: number };
type Edit = { target: string; find: string; replace: string };
type Planted = Edit & {
  id: string;
  /** further edits, applied in order after the first. */
  more?: Edit[];
  /** forged inputs: "<case>:<kind>" of vectors/join.json, "vector:<fault>" or "rule:<fault>" of the second opinion, "derived:<name>". */
  cases?: string[];
  /** templates the real witness generator stops in on every case, outermost last, as far inward as the library keeps stable. */
  stops?: string;
  /** text of join.circom on whose line the Join frame stops; the last line of "find" when omitted. */
  at?: string;
  /** statement word every case moves away from its honest value. */
  moves?: string;
  /** statement words written over the witness of the honest account vector. */
  forged?: { [symbol: string]: string };
};

function obj(v: Json | undefined, keys?: string[]): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error(
      `expected an object, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  if (
    keys &&
    JSON.stringify(Object.keys(v).sort()) !== JSON.stringify([...keys].sort())
  ) {
    throw new Error(
      `expected the keys ${keys.join(", ")}, got ${Object.keys(v).join(", ")}`,
    );
  }
  return v;
}

function word(v: Json | undefined): bigint {
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v !== "number" && typeof v !== "string")
    throw new Error(`expected a word, got ${JSON.stringify(v)?.slice(0, 60)}`);
  const x = BigInt(v);
  if (x < 0n || x >= R) throw new Error(`${v} is not a word below r`);
  return x;
}

function words(v: Json | undefined, length?: number): bigint[] {
  if (!Array.isArray(v) || (length !== undefined && v.length !== length))
    throw new Error(
      `expected ${length ?? "some"} words, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

const point = (v: Json | undefined): bigint[] =>
  ["x", "y"].map((k) => word(obj(v, ["x", "y"])[k]));
const pick = (v: Json | undefined, names: string[]): bigint[] =>
  names.map((k) => word(obj(v, names)[k]));

/** Maps a vector (Noir parameter shape plus the circom words) to Join's input signals; the signature is the circom one. */
function joinInput(record: Obj): Signals {
  const noir = obj(record.inputs, NOIR);
  const extra = obj(record.circom, EXTRAS);
  const keystore = obj(noir.keystore, KEYSTORE);
  const input: Signals = {};
  for (const w of PREFIX) input[`${w}_in`] = word(noir[w]);
  for (const k of ["owner_tag", "index_a", "blind_b", "index_b", "blind_out"])
    input[k] = word(noir[k]);
  for (const k of ["note_a", "note_b", "note_out"])
    input[k] = pick(noir[k], NOTE);
  for (const k of ["path_a", "path_b"]) input[k] = words(noir[k], 32);
  for (const k of ["nk", "eph_out", "sig_z"])
    input[`${k}_bits`] = words(extra[`${k}_bits`], 252);
  for (const k of ["compliance_pk", "ak", "c_mint"])
    input[`${k}_eighth`] = point(extra[`${k}_eighth`]);
  for (const k of ["is_account", "slot", "acc_secret", "blind"])
    input[`keystore_${k}`] = word(keystore[k]);
  input.keystore_leaf = pick(keystore.leaf, KS_LEAF);
  input.keystore_path = words(keystore.path, 20);
  input.ak = point(noir.ak);
  input.c_mint = point(noir.c_mint);
  input.sig_r = point(extra.sig_r);
  return input;
}

const publicOf = (record: Obj): bigint[] => words(record.public, WORDS.length);
const honestOf = (record: Obj): Obj =>
  vector("join", Number(record.seed), String(record.owner));

/** The statement words the prover reads from an accepted witness: wires 1 to 16. */
async function statement(t: Tester, record: Obj): Promise<bigint[]> {
  const witness = await t.calculateWitness(joinInput(record));
  await t.expectConstraintPass(witness);
  return witness.slice(1, 1 + WORDS.length);
}

/**
 * Where the witness generator stops on a failed constraint, innermost template first. The generator appends every
 * failure of its lifetime to one message, so only the frames after the previous outermost frame belong to this call.
 */
async function refusal(t: Tester, record: Obj): Promise<Frame[]> {
  const input = joinInput(record);
  let message = "";
  try {
    await t.calculateWitness(input);
  } catch (e) {
    message = String(e);
  }
  if (message === "")
    throw new Error("the witness generator accepts the forged input");
  const frames = [
    ...message.matchAll(/Error in template (\w+?)_\d+ line: (\d+)/g),
  ].map((m) => ({ template: m[1], line: Number(m[2]) }));
  if (!message.includes("Assert Failed") || frames.at(-1)?.template !== "Join")
    throw new Error(
      `the witness generator failed outside a constraint: ${message.slice(0, 200)}`,
    );
  const earlier = frames
    .slice(0, -1)
    .map((f) => f.template)
    .lastIndexOf("Join");
  return frames.slice(earlier + 1);
}

/** Expects the stack to end with the templates of `stops` and its Join frame to sit on the line of `at`. */
function expectStopped(
  frames: Frame[],
  stops: string,
  at: string,
  why: string,
): void {
  const want = stops.split(" ");
  expect(frames.map((f) => f.template).slice(-want.length), why).toEqual(want);
  if (stops === "Join") expect(frames.length, why).toBe(1);
  expect(frames.at(-1), why).toEqual({ template: "Join", line: lineOf(at) });
}

function symbols(t: Tester): Map<string, number> {
  const file = path.join(
    String(Reflect.get(t, "dir")),
    `${String(Reflect.get(t, "name"))}.sym`,
  );
  const wires = new Map<string, number>();
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    if (line === "") continue;
    const [, wire, , ...name] = line.split(",");
    wires.set(name.join(","), Number(wire));
  }
  return wires;
}

/** A whole witness as .sym names: the input signals of `input`, then every wire of `witness` that `only` also names. */
function named(
  input: Signals,
  wires: Map<string, number>,
  witness: bigint[],
  only: Map<string, number>,
): Forgery {
  const forged: Forgery = {};
  for (const [signal, value] of Object.entries(input)) {
    if (Array.isArray(value))
      value.forEach((v, i) => (forged[`main.${signal}[${i}]`] = v));
    else forged[`main.${signal}`] = value;
  }
  for (const [symbol, wire] of wires) {
    if (wire > 0 && only.has(symbol)) forged[symbol] = witness[wire];
  }
  return forged;
}

const SOURCE = fs.readFileSync(path.join(CIRCUITS, "join.circom"), "utf8");
const lineOf = (text: string): number => {
  if (SOURCE.split(text).length !== 2)
    throw new Error(
      `${JSON.stringify(text)} must occur exactly once in join.circom`,
    );
  return SOURCE.slice(0, SOURCE.indexOf(text) + text.trimEnd().length).split(
    "\n",
  ).length;
};

const JOIN = obj(
  JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "vectors", "join.json"), "utf8"),
  ),
  ["circuit", "source", "cases", "aliased"],
);
const CASES = obj(JOIN.cases);
const SECOND_OPINION =
  process.env.HOWL_VECTORS ??
  path.join(PKG, "test", "vectors", "second_opinion");

/** The join records of one folder of the second opinion: faults, rules (one check refuses each) or edges. */
function secondOpinion(folder: string): Obj[] {
  const dir = path.join(SECOND_OPINION, folder);
  return fs
    .readdirSync(dir)
    .sort()
    .map((f) => obj(JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"))))
    .filter((record) => record.circuit === "join");
}

const FAULT_VECTORS = secondOpinion("faults");
const RULE_VECTORS = secondOpinion("rules");
const EDGE_VECTORS = secondOpinion("edges");

function caseRecord(name: string): Obj {
  const [folder, fault] = name.split(/:(.*)/s);
  if (folder === "vector" || folder === "rule") {
    const hits = (folder === "rule" ? RULE_VECTORS : FAULT_VECTORS).filter(
      (record) => record.fault === fault,
    );
    if (hits.length !== 1)
      throw new Error(
        `${hits.length} second-opinion join records are named ${JSON.stringify(name)}`,
      );
    return hits[0];
  }
  if (name === "derived:bad-signature") {
    const record = vector("join", SEEDS[0], "account");
    const extra = obj(record.circom);
    const bits = words(extra.sig_z_bits, 252).map(Number);
    return {
      ...record,
      circom: { ...extra, sig_z_bits: [1 - bits[0], ...bits.slice(1)] },
    };
  }
  return obj(CASES[name]);
}

/** A copy of join.circom and the library with the fault's edits applied, kept until one of those files changes. */
function mutantRoot(fault: Planted): string {
  const files = new Map<string, string>([["join.circom", SOURCE]]);
  const walk = (rel: string): void => {
    for (const e of fs
      .readdirSync(path.join(CIRCUITS, rel), { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (e.isDirectory()) walk(path.join(rel, e.name));
      else if (e.isFile())
        files.set(
          path.join(rel, e.name),
          fs.readFileSync(path.join(CIRCUITS, rel, e.name), "utf8"),
        );
    }
  };
  walk("lib");
  for (const edit of [
    { target: fault.target, find: fault.find, replace: fault.replace },
    ...(fault.more ?? []),
  ]) {
    const text = files.get(edit.target);
    if (text === undefined)
      throw new Error(
        `fault ${fault.id}: ${edit.target} is not join.circom or a library file`,
      );
    const hits = edit.find === "" ? 0 : text.split(edit.find).length - 1;
    if (hits !== 1)
      throw new Error(
        `fault ${fault.id}: "find" matches ${hits} times in ${edit.target}, it must match exactly once`,
      );
    if (edit.find === edit.replace)
      throw new Error(`fault ${fault.id}: "replace" equals "find"`);
    files.set(
      edit.target,
      text.replace(edit.find, () => edit.replace),
    );
  }
  const digest = createHash("sha256")
    .update(JSON.stringify([...files]))
    .digest("hex")
    .slice(0, 12);
  const home = path.join(PKG, "build", "circomkit", "join", "planted");
  const dir = path.join(home, `${fault.id}-${digest}`);
  if (!fs.existsSync(dir)) {
    const staging = `${dir}.tmp-${randomBytes(4).toString("hex")}`;
    for (const [rel, text] of files) {
      fs.mkdirSync(path.dirname(path.join(staging, "circuits", rel)), {
        recursive: true,
      });
      fs.writeFileSync(path.join(staging, "circuits", rel), text);
    }
    try {
      fs.renameSync(staging, dir);
    } catch (e) {
      fs.rmSync(staging, { recursive: true, force: true });
      if (!fs.existsSync(dir)) throw e;
    }
  }
  for (const other of fs.readdirSync(home)) {
    if (
      new RegExp(`^${fault.id}-[0-9a-f]{12}$`).test(other) &&
      other !== path.basename(dir)
    )
      fs.rmSync(path.join(home, other), { recursive: true, force: true });
  }
  return path.join(dir, "circuits");
}

/** The edited Join as a witness tester of its own, not kept by the harness, so one mutant is in memory at a time. */
function mutantOf(fault: Planted): Promise<Tester> {
  const root = mutantRoot(fault);
  const dirBuild = path.join(path.dirname(root), "build");
  return kit("join", root, dirBuild).WitnessTester("mutant", {
    file: "join",
    template: "Join",
    params: [],
    dir: path.relative(root, path.join(dirBuild, "main")),
    overrides: { optimization: 1 },
  });
}

describe("Join", () => {
  let real: Tester;
  const account = vector("join", SEEDS[0], "account");

  beforeAll(async () => {
    real = await tester("real", { file: "join", template: "Join" });
  }, LONG);

  it("publishes the 16 statement words in order as the first wires", () => {
    const wires = symbols(real);
    expect(WORDS.map((w) => wires.get(`main.${w}`))).toEqual(
      WORDS.map((_, i) => i + 1),
    );
  });

  for (const kind of KINDS) {
    for (const seed of SEEDS) {
      it(
        `accepts the ${kind} vector ${seed} and returns its public words`,
        async () => {
          const record = vector("join", seed, kind);
          expect(await statement(real, record)).toEqual(publicOf(record));
        },
        LONG,
      );
    }
  }

  for (const [name, record] of Object.entries(CASES).filter(
    ([, r]) => obj(r).expect === "accepted",
  )) {
    it(
      `accepts the edge case ${name} and returns its public words`,
      async () => {
        expect(await statement(real, obj(record))).toEqual(
          publicOf(obj(record)),
        );
      },
      LONG,
    );
  }

  it("accepts the largest gap, index 0 with index 2^32 - 1, and packs both into parents", () => {
    const noir = obj(obj(CASES["far-apart:key"]).inputs);
    expect([word(noir.index_a), word(noir.index_b)]).toEqual([
      0n,
      2n ** 32n - 1n,
    ]);
    expect(word(obj(noir.note_out).parents)).toBe((2n ** 32n - 1n) * 2n ** 32n);
  });

  it(
    "refuses output values that sum to 2^128, in the range check of the minted note",
    async () => {
      const record = obj(CASES["overflow:key"]);
      expect(word(obj(obj(record.inputs).note_out).value)).toBe(2n ** 128n);
      const stopped = (await refusal(real, record)).map((f) => f.template);
      expect(stopped).toContain("Range");
      expect(stopped.slice(-2)).toEqual(["MintSelf", "Join"]);
    },
    LONG,
  );

  it(
    "gives the same public words for the second word of nk, eph_out and sig_z",
    async () => {
      const record = obj(JOIN.aliased);
      expect(await statement(real, record)).toEqual(publicOf(record));
      const again = {
        ...record,
        circom: {
          ...obj(record.circom),
          ...obj(record.circom_alt, ["nk_bits", "eph_out_bits", "sig_z_bits"]),
        },
      };
      for (const k of ["nk_bits", "eph_out_bits", "sig_z_bits"])
        expect(joinInput(again)[k]).not.toEqual(joinInput(record)[k]);
      expect(await statement(real, again)).toEqual(publicOf(record));
    },
    LONG,
  );

  it(
    "pins every public word of an account spend but hook_root, which no constraint reads",
    async () => {
      const honest = await real.calculateWitness(joinInput(account));
      await real.expectConstraintPass(honest);
      for (const [i, name] of WORDS.entries()) {
        const forged = honest.slice();
        forged[i + 1] = (honest[i + 1] + 1n) % R;
        if (name === "hook_root") await real.expectConstraintPass(forged);
        else await real.expectConstraintFail(forged);
      }
    },
    LONG,
  );

  it(
    "refuses a forged word between two of its components",
    async () => {
      const input = joinInput(account);
      const wires = symbols(real);
      for (const name of [
        "main.shared_x",
        "main.owner_b",
        "main.owner_out",
        "main.message",
      ]) {
        expect(wires.has(name), name).toBe(true);
        await forge(real, input, { [name]: 5n });
      }
    },
    LONG,
  );

  it(
    "carries a whole accepted witness by name over another one without a false refusal",
    async () => {
      const other = obj(CASES["rotated-key:account"]);
      const wires = symbols(real);
      const witness = await real.calculateWitness(joinInput(other));
      expect(witness.slice(1, 1 + WORDS.length)).not.toEqual(publicOf(account));
      expect(
        await accepts(
          real,
          joinInput(account),
          named(joinInput(other), wires, witness, wires),
        ),
      ).toBe(true);
    },
    LONG,
  );

  it(
    "leaves ks_root of a key owner to the pool: no constraint reads it when is_account is 0",
    async () => {
      const honest = await real.calculateWitness(
        joinInput(vector("join", SEEDS[0], "key")),
      );
      const forged = honest.slice();
      forged[WORDS.indexOf("ks_root") + 1] =
        honest[WORDS.indexOf("ks_root") + 1] + 1n;
      await real.expectConstraintPass(forged);
    },
    LONG,
  );

  const STOPS: { [fault: string]: [stops: string, at: string] } = {
    "one more than the note holds": [
      "Conservation Join",
      "Conservation(2, 1)(",
    ],
    "C_mint plus a point of order 8": [
      "SubgroupPoint InputKey Join",
      "InputKey()(",
    ],
    "compliance key with a part of order 8, nk": [
      "SubgroupPoint Join",
      "compliance_pk.eighth <== compliance_pk_eighth;",
    ],
    "compliance key with a part of order 8, nk + n": [
      "SubgroupPoint Join",
      "compliance_pk.eighth <== compliance_pk_eighth;",
    ],
    "account spend under a wrong keystore root": [
      "Authorize Join",
      "spender.time_word <== time_word_in;",
    ],
    "one note used as both inputs": ["Range Join", "Range(64)("],
    "first input from another tree": ["Join", "open_b.root === open_a.root;"],
    "only the statement's compliance key has a part of order 8": [
      "SubgroupPoint Join",
      "compliance_pk.eighth <== compliance_pk_eighth;",
    ],
  };
  const EDGES = [
    "eph_out word 0",
    "eph_out word 2^252 - 1 - n",
    "nk word 0",
    "nk word 2^252 - 1 - n",
  ];

  it("finds the second-opinion fault, rule and edge vectors of join", () => {
    const faults = [...FAULT_VECTORS, ...RULE_VECTORS].map((record) =>
      String(record.fault),
    );
    for (const fault of [
      ...Object.keys(STOPS),
      "same nullifier key as another scalar (nk + n)",
    ])
      expect(faults).toContain(fault);
    const edges = EDGE_VECTORS.map((record) => String(record.edge));
    for (const edge of EDGES) expect(edges).toContain(edge);
  });

  for (const record of EDGE_VECTORS) {
    it(
      `edge vector "${String(record.edge)}": accepted, and so is its second word`,
      async () => {
        expect(record.expect).toBe("accepted");
        expect(await statement(real, record)).toEqual(publicOf(record));
        const alt = obj(record.circom_alt);
        expect(Object.keys(alt).length).toBeGreaterThan(0);
        const again = { ...record, circom: { ...obj(record.circom), ...alt } };
        for (const k of Object.keys(alt))
          expect(joinInput(again)[k]).not.toEqual(joinInput(record)[k]);
        expect(await statement(real, again)).toEqual(publicOf(record));
      },
      LONG,
    );
  }

  for (const record of [...FAULT_VECTORS, ...RULE_VECTORS]) {
    it(
      `fault vector "${String(record.fault)}": ${String(record.expect)}`,
      async () => {
        if (record.expect === "accepted") {
          expect(await statement(real, record)).toEqual(publicOf(record));
          expect(publicOf(record)).toEqual(publicOf(honestOf(record)));
          return;
        }
        expect(record.expect).toBe("refused");
        const frames = await refusal(real, record);
        const known = STOPS[String(record.fault)];
        if (known)
          expectStopped(frames, known[0], known[1], String(record.fault));
      },
      LONG,
    );
  }
});

describe("planted faults: join", () => {
  const faults: Planted[] = JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "faults", "join.json"), "utf8"),
  );
  let real: Tester;
  let names: Map<string, number>;

  beforeAll(async () => {
    real = await tester("real", { file: "join", template: "Join" });
    names = symbols(real);
  }, LONG);

  it("uses every forged case once or more, and each fault names cases or words", () => {
    const used = new Set(faults.flatMap((f) => f.cases ?? []));
    const forged = Object.keys(CASES).filter(
      (name) =>
        obj(CASES[name]).expect === "refused" && name !== "overflow:key",
    );
    expect(forged.filter((name) => !used.has(name))).toEqual([]);
    for (const f of faults)
      expect((f.cases === undefined) !== (f.forged === undefined), f.id).toBe(
        true,
      );
    expect(new Set(faults.map((f) => f.id)).size).toBe(faults.length);
  });

  for (const fault of faults) {
    it(
      fault.id,
      async () => {
        const mutant = await mutantOf(fault);
        if (fault.forged !== undefined) {
          const input = joinInput(vector("join", SEEDS[0], "account"));
          const slots = Object.entries(fault.forged).map(
            ([name, value]): [number, bigint] => {
              const at = WORDS.indexOf(name.replace(/^main\./, ""));
              if (at < 0 || names.get(name) !== at + 1)
                throw new Error(
                  `fault ${fault.id}: ${name} is not a statement word`,
                );
              return [at + 1, BigInt(value)];
            },
          );
          const loose = await mutant.calculateWitness(input);
          const strict = await real.calculateWitness(input);
          expect(loose.slice(1, 1 + WORDS.length)).toEqual(
            strict.slice(1, 1 + WORDS.length),
          );
          for (const [wire, value] of slots) {
            expect(strict[wire]).not.toBe(value);
            loose[wire] = value;
            strict[wire] = value;
          }
          await mutant.expectConstraintPass(loose);
          await real.expectConstraintFail(strict);
          return;
        }
        const wires = symbols(mutant);
        for (const name of fault.cases ?? []) {
          const record = caseRecord(name);
          const honest = honestOf(record);
          const plain = await mutant.calculateWitness(joinInput(honest));
          expect(
            await accepts(
              real,
              joinInput(honest),
              named(joinInput(honest), wires, plain, names),
            ),
            `${name}: honest`,
          ).toBe(true);
          expectStopped(
            await refusal(real, record),
            fault.stops ?? "",
            fault.at ?? fault.find,
            name,
          );

          const witness = await mutant.calculateWitness(joinInput(record));
          await mutant.expectConstraintPass(witness);
          const got = witness.slice(1, 1 + WORDS.length);
          expect(got, name).toEqual(publicOf(record));
          if (fault.moves !== undefined) {
            const at = WORDS.indexOf(fault.moves);
            expect(at, fault.moves).toBeGreaterThanOrEqual(0);
            expect(got[at], name).not.toBe(publicOf(honest)[at]);
          }

          await forge(
            real,
            joinInput(honest),
            named(joinInput(record), wires, witness, names),
          );
        }
      },
      LONG,
    );
  }
});

describe("constraint budget of main/join.circom at O2", () => {
  it(
    "has 16 public outputs, no public input, and the recorded count under the ceiling",
    () => {
      const circom = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");
      const out = path.join(PKG, "build", "join-count");
      fs.mkdirSync(out, { recursive: true });
      const run = spawnSync(
        circom,
        [
          "circuits/main/join.circom",
          "--prime",
          "bls12381",
          "--O2",
          "--r1cs",
          "-l",
          "circuits",
          "-o",
          out,
        ],
        {
          cwd: PKG,
          encoding: "utf8",
          maxBuffer: 1 << 26,
        },
      );
      const log = `${run.stdout ?? ""}${run.stderr ?? ""}`;
      expect(run.status, log.slice(-600)).toBe(0);
      const count = (label: string): number => {
        const m = log.match(new RegExp(`^${label}: (\\d+)`, "m"));
        if (!m) throw new Error(`circom printed no "${label}" line`);
        return Number(m[1]);
      };
      const [budget] = budgets.templates;
      expect(budget.template).toBe("Join");
      expect(budget.ceiling).toBe(CEILING);
      expect([
        count("non-linear constraints"),
        count("linear constraints"),
      ]).toEqual([budget.nonlinear, budget.linear]);
      expect(budget.nonlinear + budget.linear).toBeLessThanOrEqual(CEILING);
      expect([count("public outputs"), count("public inputs")]).toEqual([
        WORDS.length,
        0,
      ]);
    },
    LONG,
  );
});
