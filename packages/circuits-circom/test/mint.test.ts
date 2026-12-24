// SPDX-License-Identifier: Apache-2.0
// The mint templates take the compliance key with the subgroup tag, which a main component cannot declare, so every
// tester here compiles a main of test/fixtures/mint/circuits/mint_main.circom from a copy of circuits/lib.
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  accepts,
  CIRCUITS,
  field,
  forge,
  type Forgery,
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
import { NOTE_VERSION } from "./model/note";

type Hex = string;
type Word = Hex | number;
type Template =
  | "MintSelf"
  | "MintSelfUnderRule"
  | "MintPartial"
  | "MintPayment0"
  | "MintPayment2";
type Inputs = { [signal: string]: Word | Word[] };
type Outputs = {
  leaf?: Hex;
  core?: Hex;
  eph_x: Hex;
  tag?: Hex;
  cek_wrap?: Hex;
  ct: Hex[];
};
type Case = {
  name: string;
  template: Template;
  eph_word: Hex;
  inputs: Inputs;
  outputs: Outputs;
  alias_of?: string;
};
type Refused = {
  name: string;
  template: Template;
  fault: string | null;
  eph_word: Hex;
  inputs: Inputs;
  outputs?: Outputs;
};
type Vectors = {
  faults: string[];
  core_state: Hex[][];
  cases: Case[];
  refused: Refused[];
};
type Planted = {
  id: string;
  target: string;
  find: string;
  replace: string;
  templates: Template[];
};
type Budget = {
  template: string;
  params: string[];
  nonlinear: number;
  linear: number;
};
type Signals = { [signal: string]: bigint | bigint[] };
type Forged = { name: string; bad: Signals; want?: Signals };
type Obj = { [key: string]: Json };

const LONG = 600_000;
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const KINDS = ["key", "account"];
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
const MAINS: {
  [T in Template]: { main: string; lib: string; params: number[] };
} = {
  MintSelf: { main: "MintSelfMain", lib: "MintSelf", params: [] },
  MintSelfUnderRule: {
    main: "MintSelfUnderRuleMain",
    lib: "MintSelfUnderRule",
    params: [],
  },
  MintPartial: { main: "MintPartialMain", lib: "MintPartial", params: [] },
  MintPayment0: { main: "MintPaymentMain", lib: "MintPayment", params: [0] },
  MintPayment2: { main: "MintPaymentMain", lib: "MintPayment", params: [2] },
};
const TEMPLATES: Template[] = [
  "MintSelf",
  "MintSelfUnderRule",
  "MintPartial",
  "MintPayment0",
  "MintPayment2",
];
const SCALAR_OFFSET = (1n << 251n) + 1n;

const V: Vectors = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "vectors", "mint.json"), "utf8"),
);
const FAULTS: Planted[] = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "faults", "mint.json"), "utf8"),
);
const BUDGETS: { opt: string; templates: Budget[] } = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "budgets", "mint.json"), "utf8"),
);
const SOURCE = fs.readFileSync(
  path.join(CIRCUITS, "lib", "mint.circom"),
  "utf8",
);
const MAIN_FILE = path.join(
  PKG,
  "test",
  "fixtures",
  "mint",
  "circuits",
  "mint_main.circom",
);
const ROOTS = path.join(PKG, "build", "circomkit", "mint", "roots");
const FAULT_VECTORS = path.join(
  process.env.HOWL_VECTORS ??
    path.join(PKG, "test", "vectors", "second_opinion"),
  "faults",
);

const roots = new Map<string, string>();

/** A folder with circuits/ (a copy of circuits/lib and the test mains, the fault's edit applied when one is given) and room for build/. */
function root(fault?: Planted): string {
  const key = fault?.id ?? "real";
  const made = roots.get(key);
  if (made) return made;
  const files = new Map<string, Buffer>([
    ["mint_main.circom", fs.readFileSync(MAIN_FILE)],
  ]);
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile())
        files.set(path.relative(CIRCUITS, full), fs.readFileSync(full));
    }
  };
  walk(path.join(CIRCUITS, "lib"));
  if (fault) {
    const text = files.get(fault.target)?.toString("utf8");
    if (text === undefined)
      throw new Error(
        `fault ${fault.id}: target ${fault.target} is not among the copied files`,
      );
    if (fault.find === "" || text.split(fault.find).length !== 2)
      throw new Error(
        `fault ${fault.id}: "find" must match exactly once in ${fault.target}`,
      );
    if (fault.find === fault.replace)
      throw new Error(`fault ${fault.id}: "replace" equals "find"`);
    files.set(
      fault.target,
      Buffer.from(text.replace(fault.find, () => fault.replace)),
    );
  }
  const sorted = [...files].sort(([a], [b]) => (a < b ? -1 : 1));
  const hash = createHash("sha256");
  for (const [name, body] of sorted)
    hash.update(`${name}\n`).update(body).update("\n");
  const dir = path.join(ROOTS, `${key}-${hash.digest("hex").slice(0, 12)}`);
  if (!fs.existsSync(dir)) {
    const staging = `${dir}.tmp-${randomBytes(4).toString("hex")}`;
    for (const [name, body] of sorted) {
      const to = path.join(staging, "circuits", name);
      fs.mkdirSync(path.dirname(to), { recursive: true });
      fs.writeFileSync(to, body);
    }
    try {
      fs.renameSync(staging, dir);
    } catch (e) {
      fs.rmSync(staging, { recursive: true, force: true });
      if (!fs.existsSync(dir)) throw e;
    }
  }
  for (const other of fs.readdirSync(ROOTS)) {
    if (
      other.startsWith(`${key}-`) &&
      other !== path.basename(dir) &&
      !other.includes(".tmp-")
    )
      fs.rmSync(path.join(ROOTS, other), { recursive: true, force: true });
  }
  roots.set(key, dir);
  return dir;
}

/** The tester of a main template of mint_main.circom: the real library, or the copy that carries `fault`. */
function mainOf(
  template: string,
  params: number[],
  fault?: Planted,
  opt: 1 | 2 = 1,
): Promise<Tester> {
  const dir = root(fault);
  return tester(fault ? "mutant" : "real", {
    file: "mint_main",
    template,
    params,
    opt,
    root: path.join(dir, "circuits"),
    dirBuild: path.join(dir, "build"),
  });
}

const main = (t: Template, fault?: Planted): Promise<Tester> =>
  mainOf(MAINS[t].main, MAINS[t].params, fault);

function signals(c: { eph_word: Hex; inputs: Inputs }): Signals {
  const out: Signals = { eph_bits: toBits(BigInt(c.eph_word), 252) };
  for (const [name, v] of Object.entries(c.inputs))
    out[name] = Array.isArray(v) ? v.map((w) => field(w)) : field(v);
  return out;
}

function outputs(o: Outputs): Signals {
  const out: Signals = {};
  for (const name of ["leaf", "core", "eph_x", "tag", "cek_wrap"] as const) {
    const v = o[name];
    if (v !== undefined) out[name] = field(v);
  }
  out.ct = o.ct.map((w) => field(w));
  return out;
}

function words(v: bigint | bigint[] | undefined): bigint[] {
  if (!Array.isArray(v)) throw new Error("expected an array signal");
  return v;
}

function baseOf(t: Template): Case {
  const base = V.cases.find((c) => c.name === `base: ${t}`);
  if (!base || base.template !== t)
    throw new Error(`vectors/mint.json has no base case for ${t}`);
  return base;
}

const symbolTables = new WeakMap<Tester, Map<string, number>>();

/** .sym name -> witness position of a tester's build, -1 for a signal the compiler replaced. */
function symbols(t: Tester): Map<string, number> {
  const known = symbolTables.get(t);
  if (known) return known;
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
  symbolTables.set(t, wires);
  return wires;
}

/**
 * The witness the mutant computes for `bad`, as values for the real build: every wire under each name the real build
 * also has, and every input word, since the mutant drops an input its edit no longer reads.
 */
async function carried(
  mutant: Tester,
  real: Tester,
  bad: Signals,
): Promise<Forgery> {
  const witness = await mutant.calculateWitness(bad);
  const known = symbols(real);
  const forged: Forgery = {};
  for (const [name, wire] of symbols(mutant)) {
    if (wire > 0 && known.has(name)) forged[name] = witness[wire];
  }
  for (const [name, value] of Object.entries(bad)) {
    const entries: [string, bigint][] = Array.isArray(value)
      ? value.map((w, i) => [`main.${name}[${i}]`, w])
      : [[`main.${name}`, value]];
    for (const [symbol, w] of entries) {
      if (!known.has(symbol))
        throw new Error(`the real build has no input ${symbol}`);
      forged[symbol] = w;
    }
  }
  return forged;
}

/** A base input with one ephemeral bit that is not 0 or 1, and the psi that the cek of those bits hashes to. */
async function nonBooleanBits(t: Template): Promise<Forged[]> {
  const probe = await mainOf("MintPsiProbe", []);
  const base = signals(baseOf(t));
  const out: Forged[] = [];
  for (const [bit, value] of [
    [100, 2n],
    [0, R - 1n],
    [251, 2n],
  ] as const) {
    const eph_bits = words(base.eph_bits).slice();
    eph_bits[bit] = value;
    const { psi } = await probe.compute(
      { eph_bits, k: base.k, k_eighth: base.k_eighth },
      ["psi"],
    );
    if (typeof psi !== "bigint") throw new Error("the probe returned no psi");
    const note = words(base.note).slice();
    note[6] = psi;
    out.push({
      name: `eph_bits[${bit}] = ${value}`,
      bad: { ...base, eph_bits, note },
    });
  }
  return out;
}

/** A base payment whose payee_is_account is not 0 or 1, owned by what the one-permutation owner hash gives for that flag. */
async function nonBooleanFlag(t: Template): Promise<Forged[]> {
  const dir = root();
  const hash = await tester("real", {
    file: "lib/note",
    template: "AddressOwnerHash",
    root: path.join(dir, "circuits"),
    dirBuild: path.join(dir, "build"),
  });
  const base = signals(baseOf(t));
  const out: Forged[] = [];
  for (const flag of [2n, R - 1n]) {
    const { owner } = await hash.compute(
      {
        is_account: flag,
        ak_x: words(base.payee_ak)[0],
        handle: base.payee_handle,
        nk_x: base.payee_nk_x,
        owner_tag: base.payee_owner_tag,
      },
      ["owner"],
    );
    if (typeof owner !== "bigint")
      throw new Error("the owner hash returned no owner");
    const note = words(base.note).slice();
    note[5] = owner;
    out.push({
      name: `payee_is_account = ${flag}`,
      bad: { ...base, payee_is_account: flag, note },
    });
  }
  return out;
}

async function forgeries(fault: Planted, t: Template): Promise<Forged[]> {
  if (fault.id === "mint-eph-bits") return nonBooleanBits(t);
  const hits: Forged[] = V.refused
    .filter((r) => r.fault === fault.id && r.template === t)
    .map((r) => ({
      name: r.name,
      bad: signals(r),
      want: r.outputs && outputs(r.outputs),
    }));
  if (fault.id === "payment-address-check")
    hits.push(...(await nonBooleanFlag(t)));
  return hits;
}

function obj(v: Json | undefined): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error(
      `expected an object, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v;
}

function word(v: Json | undefined): bigint {
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v !== "number" && typeof v !== "string")
    throw new Error(`expected a word, got ${JSON.stringify(v)?.slice(0, 60)}`);
  return field(v);
}

function wordList(v: Json | undefined): bigint[] {
  if (!Array.isArray(v))
    throw new Error(
      `expected an array, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

const pointOf = (v: Json | undefined): bigint[] => [
  word(obj(v).x),
  word(obj(v).y),
];
const noteOf = (v: Json | undefined): bigint[] =>
  NOTE.map((k) => word(obj(v)[k]));

/** What every mint of an entry vector takes: the statement's compliance key, one note and its ephemeral word. */
function mintInput(record: Obj, note: string, eph: string): Signals {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  return {
    note: noteOf(noir[note]),
    eph_bits: wordList(extra[`${eph}_bits`]),
    k: [word(noir.compliance_pubkey_x), word(noir.compliance_pubkey_y)],
    k_eighth: pointOf(extra.compliance_pk_eighth),
  };
}

const selfInput = (
  record: Obj,
  note: string,
  eph: string,
  nkX: bigint,
): Signals => ({ ...mintInput(record, note, eph), nk_x: nkX });

function paymentInput(record: Obj, memo: boolean): Signals {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  return {
    ...mintInput(record, "payment_note", "payment_eph"),
    payee_is_account: word(noir.payee_is_account),
    payee_ak: pointOf(noir.payee_ak),
    payee_ak_eighth: pointOf(extra.payee_ak_eighth),
    payee_handle: word(noir.payee_handle),
    payee_nk_x: word(noir.payee_nk_x),
    payee_owner_tag: word(noir.payee_owner_tag),
    payee_view: pointOf(noir.payee_view),
    payee_view_eighth: pointOf(extra.payee_view_eighth),
    memo: memo ? wordList(noir.memo) : [],
  };
}

const nkX = (record: Obj): bigint => word(obj(obj(record.inputs).nk_pub).x);
const faultVectors = (pattern: RegExp): Obj[] =>
  fs
    .readdirSync(FAULT_VECTORS)
    .filter((f) => pattern.test(f))
    .sort()
    .map((f) =>
      obj(JSON.parse(fs.readFileSync(path.join(FAULT_VECTORS, f), "utf8"))),
    );

beforeAll(async () => {
  for (const t of TEMPLATES) await main(t);
}, LONG);

describe("mint templates against the second opinion's model", () => {
  for (const c of V.cases) {
    it(`${c.template}: ${c.name}`, async () => {
      await (await main(c.template)).expectPass(signals(c), outputs(c.outputs));
    });
  }

  it("covers the edge values of the ephemeral word, the value and the note type", () => {
    const scalars = V.cases.map((c) =>
      mod(SCALAR_OFFSET + BigInt(c.eph_word), N),
    );
    const ephWords = V.cases.map((c) => BigInt(c.eph_word));
    expect(ephWords).toContain(0n);
    expect(ephWords).toContain((1n << 252n) - 1n);
    expect(scalars).toContain(1n);
    expect(scalars).toContain(N - 1n);
    expect(scalars).not.toContain(0n);
    const notes = V.cases.map((c) => words(signals(c).note));
    for (const value of [0n, 1n, (1n << 128n) - 1n])
      expect(notes.some((n) => n[4] === value)).toBe(true);
    for (const t of TEMPLATES)
      expect(
        V.cases.some(
          (c) => c.template === t && words(signals(c).note)[2] === 1n,
        ),
      ).toBe(true);
    expect(
      notes.some((n) => n[1] === R - 1n && n[5] === R - 1n && n[7] === R - 1n),
    ).toBe(true);
    expect(
      V.cases.some(
        (c) =>
          c.template === "MintPayment2" && signals(c).payee_is_account === 1n,
      ),
    ).toBe(true);
  });

  it("returns the same words for both words of one scalar", () => {
    const aliases = V.cases.filter((c) => c.alias_of !== undefined);
    expect(new Set(aliases.map((c) => c.template))).toEqual(
      new Set(["MintSelf", "MintPartial", "MintPayment0", "MintPayment2"]),
    );
    for (const a of aliases) {
      const base = V.cases.find((c) => c.name === a.alias_of);
      if (!base) throw new Error(`no case named ${a.alias_of}`);
      const gap = BigInt(a.eph_word) - BigInt(base.eph_word);
      expect(gap === N || gap === -N).toBe(true);
      expect(a.inputs).toEqual(base.inputs);
      expect(a.outputs).toEqual(base.outputs);
    }
  });

  it("gives a payment without memo the first five ciphertext words of the same payment with one", () => {
    const withMemo = baseOf("MintPayment2");
    const bare = baseOf("MintPayment0");
    expect({ ...withMemo.inputs, memo: [] }).toEqual(bare.inputs);
    expect(withMemo.outputs.ct.slice(0, 5)).toEqual(bare.outputs.ct);
    expect({ ...withMemo.outputs, ct: [] }).toEqual({
      ...bare.outputs,
      ct: [],
    });
  });
});

describe("mint templates on the second opinion's entry vectors", () => {
  for (const kind of KINDS) {
    for (const seed of SEEDS) {
      it(`deposit, rule deposit and posting notes, ${kind} owner, seed ${seed}`, async () => {
        const deposit = vector("deposit", seed, kind);
        let pub = wordList(deposit.public);
        await (
          await main("MintSelf")
        ).expectPass(selfInput(deposit, "note", "eph", nkX(deposit)), {
          leaf: pub[3],
          eph_x: pub[4],
          ct: pub.slice(7, 12),
        });

        const ruled = vector("rule_deposit", seed, kind);
        pub = wordList(ruled.public);
        const input = selfInput(ruled, "note", "eph", nkX(ruled));
        expect(words(input.note)[3]).not.toBe(0n);
        await (
          await main("MintSelfUnderRule")
        ).expectPass(
          { ...input, rule: words(input.note)[3] },
          { leaf: pub[3], eph_x: pub[4], ct: pub.slice(7, 12) },
        );

        const posting = vector("posting", seed, kind);
        pub = wordList(posting.public);
        await (
          await main("MintPartial")
        ).expectPass(selfInput(posting, "note", "eph", nkX(posting)), {
          core: pub[3],
          eph_x: pub[4],
          ct: pub.slice(5, 10),
        });
      });

      it(`transfer payment and change notes, ${kind} owner, seed ${seed}`, async () => {
        const transfer = vector("transfer", seed, kind);
        const pub = wordList(transfer.public);
        expect(pub.length).toBe(26);
        const paid = {
          leaf: pub[8],
          eph_x: pub[9],
          tag: pub[10],
          cek_wrap: pub[11],
        };
        await (
          await main("MintPayment2")
        ).expectPass(paymentInput(transfer, true), {
          ...paid,
          ct: pub.slice(12, 19),
        });
        await (
          await main("MintPayment0")
        ).expectPass(paymentInput(transfer, false), {
          ...paid,
          ct: pub.slice(12, 17),
        });
        const change = selfInput(
          transfer,
          "change_note",
          "change_eph",
          nkX(vector("deposit", seed, kind)),
        );
        await (
          await main("MintSelf")
        ).expectPass(change, {
          leaf: pub[19],
          eph_x: pub[20],
          ct: pub.slice(21, 26),
        });
      });
    }
  }

  it("refuses the second opinion's forged mints", async () => {
    const zero = faultVectors(/^\d{3}-deposit-eph-n-0-mod-n\.json$/);
    const payee = faultVectors(
      /^\d{3}-transfer-payee-(ak|view-key)-plus-a-point-of-order-\d\.json$/,
    );
    const partial = faultVectors(
      /^\d{3}-posting-a-value-in-the-partial-note\.json$/,
    );
    expect([zero.length, payee.length, partial.length]).toEqual([1, 6, 1]);
    for (const record of [...zero, ...payee, ...partial])
      expect(record.expect).toBe("refused");
    for (const record of zero)
      await (
        await main("MintSelf")
      ).expectFail(selfInput(record, "note", "eph", nkX(record)));
    for (const record of payee)
      await (await main("MintPayment2")).expectFail(paymentInput(record, true));
    for (const record of partial)
      await (
        await main("MintPartial")
      ).expectFail(selfInput(record, "note", "eph", nkX(record)));
  });
});

describe("mint templates refuse every broken check", () => {
  for (const r of V.refused) {
    it(r.name, async () => {
      await (await main(r.template)).expectFail(signals(r));
    });
  }

  for (const t of TEMPLATES) {
    it(`${t}: an ephemeral bit that is 2 or r - 1`, async () => {
      const base = signals(baseOf(t));
      for (const bit of [0, 1, 2, 125, 250, 251]) {
        for (const value of [2n, R - 1n]) {
          const eph_bits = words(base.eph_bits).slice();
          eph_bits[bit] = value;
          await (await main(t)).expectFail({ ...base, eph_bits });
        }
      }
    });

    it(`${t}: every returned word is pinned`, async () => {
      const base = baseOf(t);
      const real = await main(t);
      for (const [name, value] of Object.entries(outputs(base.outputs))) {
        if (Array.isArray(value)) {
          for (const [i, w] of value.entries())
            await forge(real, signals(base), {
              [`main.${name}[${i}]`]: w + 1n,
            });
        } else {
          await forge(real, signals(base), { [`main.${name}`]: value + 1n });
        }
      }
    });
  }

  it(
    "MintLeaf without a rule refuses a rule word from its caller",
    async () => {
      const base = baseOf("MintSelf");
      const leaf = await mainOf("MintLeafRuleMain", []);
      await leaf.expectPass(
        { ...signals(base), rule: 0n },
        outputs(base.outputs),
      );
      for (const rule of [1n, 7n, R - 1n])
        await leaf.expectFail({ ...signals(base), rule });
    },
    LONG,
  );

  it("mint.circom holds no hint and sets no tag: it only takes k tagged", () => {
    expect(SOURCE).not.toContain("<--");
    expect(SOURCE.split("{subgroup}").length).toBe(
      SOURCE.split("signal input {subgroup} k[2];").length,
    );
    expect(SOURCE.split("signal input {subgroup} k[2];").length - 1).toBe(6);
  });
});

describe("MintCore", () => {
  const plain = (c: Case): bigint[] | undefined => {
    const note = c.inputs.note;
    if (!Array.isArray(note)) throw new Error(`${c.name}: no note`);
    const words = note.map((w) => field(w));
    return words[0] === NOTE_VERSION && words[2] <= 1n && words[3] === 0n
      ? words
      : undefined;
  };
  const cores = async (note: bigint[]): Promise<bigint[]> => {
    const out: bigint[] = [];
    for (const [file, template] of [
      ["lib/mint", "MintCore"],
      ["lib/note", "NoteCore"],
    ]) {
      const t = await tester("core", { file, template });
      const witness = await t.calculateWitness({ note });
      await t.expectConstraintPass(witness);
      out.push(witness[1]);
    }
    return out;
  };

  it("holds eight constants, the model's two states after the block [note_version, note_type, 0]", () => {
    const text = fs.readFileSync(
      path.join(CIRCUITS, "lib", "gen", "mint_core_const.circom"),
      "utf8",
    );
    const rows = [...text.matchAll(/^ {8}\[(.+)\],?$/gm)].map((m) =>
      m[1].split(", ").map(BigInt),
    );
    expect(text.match(/0x[0-9a-f]+/g)?.length).toBe(8);
    expect(V.core_state.length).toBe(2);
    expect(rows).toEqual(V.core_state.map((row) => row.map(BigInt)));
    expect(rows[0]).not.toEqual(rows[1]);
  });

  it(
    "returns NoteCore's word for every note the vectors mint without a rule, of both types",
    async () => {
      const notes = V.cases.flatMap((c) => plain(c) ?? []);
      const seen = new Set<string>();
      const types = new Set<bigint>();
      for (const c of V.cases) {
        const note = plain(c);
        if (!note || seen.has(note.join())) continue;
        seen.add(note.join());
        types.add(note[2]);
        const [mint, format] = await cores(note);
        expect(mint, c.name).toBe(format);
      }
      expect(notes.length).toBeGreaterThan(0);
      expect(seen.size).toBeGreaterThan(20);
      expect([...types].sort()).toEqual([0n, 1n]);
    },
    LONG,
  );

  it(
    "leaves NoteCore's word for another version, type or rule, which MintChecks refuses",
    async () => {
      const base = V.cases.flatMap((c) => plain(c) ?? []).slice(0, 9);
      for (const [at, value] of [
        [0, NOTE_VERSION - 1n],
        [0, NOTE_VERSION + 1n],
        [2, 2n],
        [3, 1n],
      ] as const) {
        const note = base.map((w, i) => (i === at ? value : w));
        const [mint, format] = await cores(note);
        expect(mint, `note word ${at}`).not.toBe(format);
      }
    },
    LONG,
  );
});

plantedFaults("mint_core");

describe("planted faults: mint", () => {
  it("names one fault for every check a refused vector breaks", () => {
    const ids = FAULTS.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect([...ids].sort()).toEqual([...V.faults, "mint-eph-bits"].sort());
    for (const fault of FAULTS) {
      expect(fault.templates.length).toBeGreaterThan(0);
      for (const t of fault.templates) {
        if (fault.id !== "mint-eph-bits")
          expect(
            V.refused.some((r) => r.fault === fault.id && r.template === t),
          ).toBe(true);
      }
    }
  });

  for (const fault of FAULTS) {
    for (const t of fault.templates) {
      it(
        `${fault.id} on ${t}`,
        async () => {
          const real = await main(t);
          const mutant = await main(t, fault);
          const base = baseOf(t);
          const honest = signals(base);
          await mutant.expectPass(honest, outputs(base.outputs));
          expect(
            await accepts(real, honest, await carried(mutant, real, honest)),
          ).toBe(true);
          const forged = await forgeries(fault, t);
          expect(forged.length).toBeGreaterThan(0);
          for (const f of forged) {
            await real.expectFail(f.bad);
            await mutant.expectPass(f.bad, f.want);
            await forge(real, honest, await carried(mutant, real, f.bad));
          }
        },
        LONG,
      );
    }
  }
});

describe("constraint counts at O2", () => {
  it(
    "equal test/budgets/mint.json once the key check of the test main is taken off",
    async () => {
      expect(BUDGETS.opt).toBe("O2");
      expect(BUDGETS.templates.length).toBe(TEMPLATES.length);
      const key = await (
        await mainOf("MintKeyMain", [], undefined, 2)
      ).getConstraintCount();
      for (const t of TEMPLATES) {
        const { main: name, lib, params } = MAINS[t];
        const line = BUDGETS.templates.find(
          (b) => b.template === lib && b.params.join() === params.join(),
        );
        if (!line)
          throw new Error(
            `test/budgets/mint.json has no line for ${lib}(${params.join()})`,
          );
        const count = await (
          await mainOf(name, params, undefined, 2)
        ).getConstraintCount();
        expect(count - key).toBe(line.nonlinear + line.linear);
      }
    },
    LONG,
  );
});
