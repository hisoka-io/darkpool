// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/posting.json";
import {
  accepts,
  CIRCUITS,
  forge,
  type Json,
  mod,
  N,
  PKG,
  R,
  type Tester,
  tester,
  toBits,
  vector,
} from "./harness";
import { runCircom } from "../scripts/lib.mjs";
import { point, VECTORS } from "./model/jubjub";
import { NOTE_VERSION } from "./model/note";
import {
  add,
  G,
  mul,
  OFFSET,
  permute,
  type Point,
  sponge,
  WORD_LIMIT,
} from "./model/schnorr";

const BUILD = path.join(PKG, "build", "circomkit", "posting");
const POSTING = { file: "posting", template: "Posting" };
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const KINDS = ["key", "account"];

const TAG_CORE = 0xa9d4f7b128b7a98an;
const TAG_OWNER = 0x665812e0bacdba9an;
const TAG_OWNER_ACCOUNT = 0x1872ffb67dc742d1n;
const TAG_PSI = 0x210fd2280b370d7en;
const TAG_ENC_CORE = 0xde4becf84a2bbd78n;
const PAYMENT_PARENTS = 1n << 64n;
const ORDER_2: Point = [R - 1n, 0n];
const COMPLIANCE_SECRET = 987654321n;
const EIGHTH = inverseMod(8n, N);

const VERSION = 0;
const ASSET = 1;
const TYPE = 2;
const CONDITIONS = 3;
const VALUE = 4;
const OWNER = 5;
const PSI = 6;
const PARENTS = 7;
const C_MINT_X = 8;

type Input = {
  bound_params_hash_in: bigint;
  compliance_pubkey_x_in: bigint;
  compliance_pubkey_y_in: bigint;
  compliance_pk_eighth: bigint[];
  note: bigint[];
  is_account: bigint;
  ak: bigint[];
  ak_eighth: bigint[];
  handle: bigint;
  nk_pub: bigint[];
  nk_pub_eighth: bigint[];
  owner_tag: bigint;
  eph_bits: bigint[];
};

type PlantedFault = {
  id: string;
  target: string;
  find: string;
  /** as long as find where an anonymous component follows: its name carries a byte offset. */
  replace: string;
  /** text added at the end of target. */
  append?: string;
};

function inverseMod(x: bigint, m: bigint): bigint {
  let [a, b, u, v] = [mod(x, m), m, 1n, 0n];
  while (b !== 0n) [a, b, u, v] = [b, a % b, v, u - (a / b) * v];
  if (a !== 1n) throw new RangeError(`${x} has no inverse modulo ${m}`);
  return mod(u, m);
}

function at(v: Json, key: string): Json {
  if (typeof v !== "object" || v === null || Array.isArray(v) || !(key in v))
    throw new Error(`vector field ${key} is missing`);
  return v[key];
}

function word(v: Json): bigint {
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v !== "string" && typeof v !== "number")
    throw new Error(`expected a field word, found ${JSON.stringify(v)}`);
  return BigInt(v);
}

function words(v: Json): bigint[] {
  if (!Array.isArray(v))
    throw new Error(`expected a list of words, found ${JSON.stringify(v)}`);
  return v.map(word);
}

const pointOf = (v: Json): bigint[] => [word(at(v, "x")), word(at(v, "y"))];
const asPoint = (p: readonly bigint[]): Point => [p[0], p[1]];

function fromVector(v: Json): { input: Input; publicWords: bigint[] } {
  const inputs = at(v, "inputs");
  const extras = at(v, "circom");
  const note = at(inputs, "note");
  const noteWords = [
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
  return {
    input: {
      bound_params_hash_in: word(at(inputs, "bound_params_hash")),
      compliance_pubkey_x_in: word(at(inputs, "compliance_pubkey_x")),
      compliance_pubkey_y_in: word(at(inputs, "compliance_pubkey_y")),
      compliance_pk_eighth: pointOf(at(extras, "compliance_pk_eighth")),
      note: noteWords.map((k) => word(at(note, k))),
      is_account: word(at(inputs, "is_account")),
      ak: pointOf(at(inputs, "ak")),
      ak_eighth: pointOf(at(extras, "ak_eighth")),
      handle: word(at(inputs, "handle")),
      nk_pub: pointOf(at(inputs, "nk_pub")),
      nk_pub_eighth: pointOf(at(extras, "nk_pub_eighth")),
      owner_tag: word(at(inputs, "owner_tag")),
      eph_bits: words(at(extras, "eph_bits")),
    },
    publicWords: words(at(v, "public")),
  };
}

function vectorFaults(): { name: string; doc: Json }[] {
  const dir =
    process.env.HOWL_VECTORS ??
    path.join(PKG, "test", "vectors", "second_opinion");
  return fs
    .readdirSync(path.join(dir, "faults"))
    .filter((f) => /^\d+-posting-/.test(f))
    .sort()
    .map((name) => ({
      name,
      doc: JSON.parse(
        fs.readFileSync(path.join(dir, "faults", name), "utf8"),
      ) as Json,
    }));
}

/** The integer a scalar word multiplies by: outside the prime-order subgroup the two words of one scalar differ. */
const multiplier = (u: bigint): bigint => OFFSET + u;
const wordOf = (bits: readonly bigint[]): bigint =>
  bits.reduce((acc, b, i) => acc + (b << BigInt(i)), 0n);
const keyOwner = (akX: bigint, nkX: bigint, tag: bigint): bigint =>
  sponge(TAG_OWNER, [akX, nkX, tag]);
const accountOwner = (handle: bigint, nkX: bigint, tag: bigint): bigint =>
  sponge(TAG_OWNER_ACCOUNT, [handle, nkX, tag]);
const psiOf = (k: Point, u: bigint): bigint =>
  sponge(TAG_PSI, [mul(multiplier(u), k)[0]]);

function keystream(
  tag: bigint,
  cek: bigint,
  seed: bigint,
  count: number,
): bigint[] {
  const out: bigint[] = [];
  let state = [cek, seed, 0n, tag];
  for (let i = 0; i < count; i++) {
    if (i % 3 === 0) state = permute(state);
    out.push(state[i % 3]);
  }
  return out;
}

/** The ten public words of an honest input, computed from the statement and not from the circuit. */
function statement(input: Input): bigint[] {
  const { note } = input;
  const k = asPoint([
    input.compliance_pubkey_x_in,
    input.compliance_pubkey_y_in,
  ]);
  const s = multiplier(wordOf(input.eph_bits));
  const cek = mul(s, k)[0];
  const core = sponge(TAG_CORE, [
    note[VERSION],
    note[TYPE],
    note[CONDITIONS],
    note[OWNER],
    note[PSI],
    note[PARENTS],
    note[C_MINT_X],
  ]);
  const head = [
    note[ASSET] + (note[TYPE] << 232n) + (note[VERSION] << 240n),
    note[VALUE] + (note[PARENTS] << 128n),
    note[CONDITIONS],
    note[OWNER],
    input.nk_pub[0],
  ];
  const pad = keystream(TAG_ENC_CORE, cek, core, 5);
  return [
    input.bound_params_hash_in,
    k[0],
    k[1],
    core,
    mul(s, G)[0],
    ...head.map((h, i) => mod(h + pad[i])),
  ];
}

type Party = {
  compliance: bigint;
  ak: bigint;
  nk: bigint;
  ownerTag: bigint;
  u: bigint;
  noteType: bigint;
  bound: bigint;
  account?: bigint;
};

/** An honest input built from secrets by the model. */
function honest(p: Party): Input {
  const k = mul(p.compliance, G);
  const nkPub = mul(p.nk, G);
  const ak = p.account === undefined ? mul(p.ak, G) : asPoint([0n, 0n]);
  const owner =
    p.account === undefined
      ? keyOwner(ak[0], nkPub[0], p.ownerTag)
      : accountOwner(p.account, nkPub[0], p.ownerTag);
  return {
    bound_params_hash_in: p.bound,
    compliance_pubkey_x_in: k[0],
    compliance_pubkey_y_in: k[1],
    compliance_pk_eighth: [...mul(EIGHTH, k)],
    note: [
      NOTE_VERSION,
      0n,
      p.noteType,
      0n,
      0n,
      owner,
      psiOf(k, p.u),
      0n,
      k[0],
    ],
    is_account: p.account === undefined ? 0n : 1n,
    ak: [...ak],
    ak_eighth: p.account === undefined ? [...mul(EIGHTH, ak)] : [1n, 0n],
    handle: p.account ?? 0n,
    nk_pub: [...nkPub],
    nk_pub_eighth: [...mul(EIGHTH, nkPub)],
    owner_tag: p.ownerTag,
    eph_bits: toBits(p.u, 252),
  };
}

const PARTY: Party = {
  compliance: COMPLIANCE_SECRET,
  ak: 31337n,
  nk: 5n,
  ownerTag: 1n,
  u: 77n,
  noteType: 0n,
  bound: 0n,
};

const withNote = (input: Input, index: number, value: bigint): Input => ({
  ...input,
  note: input.note.map((w, i) => (i === index ? value : w)),
});

/** What each planted fault lets through: an input the real circuit refuses because of the removed check alone. */
const FORGERIES: { [id: string]: (input: Input) => Input } = {
  "compliance-key-torsion": (input) => {
    const k = add(
      asPoint([input.compliance_pubkey_x_in, input.compliance_pubkey_y_in]),
      ORDER_2,
    );
    const moved = withNote(
      withNote(input, C_MINT_X, k[0]),
      PSI,
      psiOf(k, wordOf(input.eph_bits)),
    );
    return {
      ...moved,
      compliance_pubkey_x_in: k[0],
      compliance_pubkey_y_in: k[1],
    };
  },
  "nullifier-key-torsion": (input) => {
    const nkPub = add(asPoint(input.nk_pub), ORDER_2);
    return {
      ...withNote(
        input,
        OWNER,
        keyOwner(input.ak[0], nkPub[0], input.owner_tag),
      ),
      nk_pub: [...nkPub],
    };
  },
  "owner-not-derived": (input) =>
    withNote(input, OWNER, mod(input.note[OWNER] + 1n)),
  "parents-not-zero": (input) => withNote(input, PARENTS, PAYMENT_PARENTS),
  "asset-not-zero": (input) => withNote(input, ASSET, 1n),
  "value-not-zero": (input) => withNote(input, VALUE, 1n),
  "eph-identity": (input) => {
    const u = N - OFFSET;
    const k = asPoint([
      input.compliance_pubkey_x_in,
      input.compliance_pubkey_y_in,
    ]);
    return { ...withNote(input, PSI, psiOf(k, u)), eph_bits: toBits(u, 252) };
  },
  "note-version": (input) => withNote(input, VERSION, NOTE_VERSION - 1n),
  "note-version-next": (input) => withNote(input, VERSION, NOTE_VERSION + 1n),
  "note-type": (input) => withNote(input, TYPE, 2n),
  "conditions-not-zero": (input) => withNote(input, CONDITIONS, 1n),
  "c-mint-not-compliance-key": (input) =>
    withNote(input, C_MINT_X, mod(input.note[C_MINT_X] + 1n)),
  "psi-not-derived": (input) => withNote(input, PSI, mod(input.note[PSI] + 1n)),
  "is-account-not-boolean": (input) => {
    const state = [
      mod(2n * input.handle - input.ak[0]),
      input.nk_pub[0],
      input.owner_tag,
      mod((3n << 64n) + 2n * TAG_OWNER_ACCOUNT - TAG_OWNER),
    ];
    return { ...withNote(input, OWNER, permute(state)[0]), is_account: 2n };
  },
  "auth-key-torsion": (input) => {
    const ak = add(asPoint(input.ak), ORDER_2);
    return {
      ...withNote(
        input,
        OWNER,
        keyOwner(ak[0], input.nk_pub[0], input.owner_tag),
      ),
      ak: [...ak],
    };
  },
  "owner-tag-zero": (input) => ({
    ...withNote(input, OWNER, keyOwner(input.ak[0], input.nk_pub[0], 0n)),
    owner_tag: 0n,
  }),
  "mint-key-not-the-compliance-key": (input) =>
    withNote(
      withNote(input, C_MINT_X, input.nk_pub[0]),
      PSI,
      psiOf(asPoint(input.nk_pub), wordOf(input.eph_bits)),
    ),
};

/** Faults that replace a wired value by a hint: the honest input itself yields the forged public words. */
const UNBOUND = [
  "mint-note-unbound",
  "head-nk-x-unbound",
  "statement-key-x-unbound",
  "statement-key-y-unbound",
  "core-unbound",
  "eph-x-unbound",
  "ct-unbound",
];

const FAULTS = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "faults", "posting.json"), "utf8"),
) as PlantedFault[];

/** Signal name to wire of a tester compiled at O0, where every signal keeps its own wire. */
function wiresOf(t: Tester): Map<string, number> {
  const dir: unknown = Reflect.get(t, "dir");
  const name: unknown = Reflect.get(t, "name");
  if (typeof dir !== "string" || typeof name !== "string")
    throw new Error("the tester does not expose its build folder");
  const wires = new Map<string, number>();
  for (const line of fs
    .readFileSync(path.join(dir, `${name}.sym`), "utf8")
    .split("\n")) {
    if (line === "") continue;
    const [, wire, , ...rest] = line.split(",");
    wires.set(rest.join(","), Number(wire));
  }
  return wires;
}

function plant(fault: PlantedFault): string {
  const root = path.join(BUILD, "planted", fault.id, "circuits");
  fs.rmSync(path.dirname(root), { recursive: true, force: true });
  fs.cpSync(CIRCUITS, root, { recursive: true });
  const target = path.join(root, fault.target);
  const text = fs.readFileSync(target, "utf8");
  const hits = text.split(fault.find).length - 1;
  if (hits !== 1)
    throw new Error(
      `fault ${fault.id}: find matches ${hits} times in ${fault.target}, expected once`,
    );
  fs.writeFileSync(
    target,
    text.replace(fault.find, () => fault.replace) + (fault.append ?? ""),
  );
  return root;
}

describe("posting", () => {
  let circuit: Tester;

  beforeAll(async () => {
    circuit = await tester("posting", POSTING);
  });

  describe("vectors", () => {
    for (const kind of KINDS) {
      for (const seed of SEEDS) {
        it(`${kind} owner, seed ${seed}: every public word in order`, async () => {
          const { input, publicWords } = fromVector(
            vector("posting", seed, kind),
          );
          expect(publicWords).toHaveLength(10);
          const witness = await circuit.calculateWitness(input);
          await circuit.expectConstraintPass(witness);
          expect(witness.slice(1, 11)).toEqual(publicWords);
          expect(statement(input)).toEqual(publicWords);
          await circuit.expectPass(input, {
            bound_params_hash: publicWords[0],
            compliance_pubkey_x: publicWords[1],
            compliance_pubkey_y: publicWords[2],
            core: publicWords[3],
            eph_x: publicWords[4],
            ct: publicWords.slice(5),
          });
        });
      }
    }

    for (const { name, doc } of vectorFaults()) {
      it(`refuses ${name}`, async () => {
        await circuit.expectFail(fromVector(doc).input);
      });
    }

    it("has both posting faults of the vector set", () => {
      expect(vectorFaults()).toHaveLength(2);
    });
  });

  describe("edge values against the model", () => {
    const cases: [string, Party][] = [
      ["smallest ephemeral word", { ...PARTY, u: 0n }],
      ["ephemeral word 3", { ...PARTY, u: 3n }],
      ["largest ephemeral word", { ...PARTY, u: WORD_LIMIT - 1n }],
      ["ephemeral scalar 1", { ...PARTY, u: N + 1n - OFFSET }],
      ["ephemeral scalar r mod n", { ...PARTY, u: mod(R - OFFSET, N) }],
      [
        "note type 1, largest words",
        { ...PARTY, noteType: 1n, ownerTag: R - 1n, bound: R - 1n },
      ],
      ["account owner, handle 0", { ...PARTY, account: 0n }],
      [
        "account owner, handle r - 1",
        { ...PARTY, account: R - 1n, noteType: 1n },
      ],
      [
        "compliance key G, nullifier key -G",
        { ...PARTY, compliance: 1n, nk: N - 1n, ak: N - 1n },
      ],
    ];
    for (const [name, party] of cases) {
      it(name, async () => {
        const input = honest(party);
        const witness = await circuit.calculateWitness(input);
        await circuit.expectConstraintPass(witness);
        expect(witness.slice(1, 11)).toEqual(statement(input));
      });
    }

    it("gives the same public words for both words of one ephemeral scalar", async () => {
      const u = 12345n;
      expect(u + N < WORD_LIMIT).toBe(true);
      const one = await circuit.calculateWitness(honest({ ...PARTY, u }));
      const two = await circuit.calculateWitness(
        honest({ ...PARTY, u: u + N }),
      );
      await circuit.expectConstraintPass(two);
      expect(two.slice(1, 11)).toEqual(one.slice(1, 11));
    });
  });

  describe("forged witnesses", () => {
    const input = honest(PARTY);
    const publicWords = statement(input);

    for (const [i, name] of [
      "core",
      "eph_x",
      "ct[0]",
      "ct[1]",
      "ct[2]",
      "ct[3]",
      "ct[4]",
    ].entries()) {
      it(`refuses another ${name}`, async () => {
        await forge(circuit, input, {
          [`main.${name}`]: mod(publicWords[3 + i] + 1n),
        });
      });
    }

    it("refuses a compliance key word that differs from the key the mint uses", async () => {
      await forge(circuit, input, {
        "main.compliance_pubkey_x": mod(publicWords[1] + 1n),
      });
      await forge(circuit, input, {
        "main.compliance_pubkey_y": mod(-publicWords[2]),
      });
    });

    it("leaves bound_params_hash to the verification key: no constraint reads it", async () => {
      expect(
        await accepts(circuit, input, { "main.bound_params_hash": 9n }),
      ).toBe(true);
    });

    it("refuses an ephemeral bit of 2 and of r - 1", async () => {
      await forge(circuit, input, { "main.eph_bits[0]": 2n });
      await forge(circuit, input, { "main.eph_bits[251]": -1 });
    });

    it("refuses is_account 2 and r - 1", async () => {
      await forge(circuit, input, { "main.is_account": 2n });
      await forge(circuit, input, { "main.is_account": -1 });
    });

    const badPoints: [string, Point][] = [
      ["off the curve", [2n, 3n]],
      ["the identity", [1n, 0n]],
      ["of order 2", ORDER_2],
      ["of order 4", point(VECTORS.torsion[2])],
      ["of order 8", point(VECTORS.torsion[1])],
      ["G plus the point of order 2", add(G, ORDER_2)],
    ];
    for (const [name, p] of badPoints) {
      it(`refuses a compliance key, nullifier key and owner key ${name}`, async () => {
        const minted = withNote(
          withNote(input, C_MINT_X, p[0]),
          PSI,
          psiOf(p, wordOf(input.eph_bits)),
        );
        await circuit.expectFail({
          ...minted,
          compliance_pubkey_x_in: p[0],
          compliance_pubkey_y_in: p[1],
        });
        await circuit.expectFail({
          ...withNote(
            input,
            OWNER,
            keyOwner(input.ak[0], p[0], input.owner_tag),
          ),
          nk_pub: [...p],
        });
        await circuit.expectFail({
          ...withNote(
            input,
            OWNER,
            keyOwner(p[0], input.nk_pub[0], input.owner_tag),
          ),
          ak: [...p],
        });
      });
    }
  });

  describe("planted faults", () => {
    let real: Tester;
    let realWires: Map<string, number>;
    const input = honest(PARTY);

    beforeAll(async () => {
      real = await tester("posting_real", { ...POSTING, opt: 0 });
      realWires = wiresOf(real);
    });

    it("has one forgery per fault", () => {
      expect(FAULTS.map((f) => f.id).sort()).toEqual(
        [...Object.keys(FORGERIES), ...UNBOUND].sort(),
      );
    });

    for (const fault of FAULTS) {
      it(fault.id, async () => {
        const unbound = UNBOUND.includes(fault.id);
        const forged = unbound ? input : FORGERIES[fault.id](input);
        const root = plant(fault);
        const mutant = await tester("posting_mutant", {
          ...POSTING,
          opt: 0,
          root,
          dirBuild: path.join(path.dirname(root), "build"),
        });
        const mutantWitness = await mutant.calculateWitness(forged);
        await mutant.expectConstraintPass(mutantWitness);
        expect(mutantWitness.slice(1, 11)).not.toEqual(statement(input));
        expect(await mutant.getConstraintCount()).toBeLessThanOrEqual(
          await real.getConstraintCount(),
        );

        const mutantWires = wiresOf(mutant);
        const carried = await real.calculateWitness(input);
        const kept: string[] = [];
        for (const [name, wire] of realWires) {
          const from = mutantWires.get(name);
          if (from === undefined || from < 0) kept.push(name);
          else if (wire >= 0) carried[wire] = mutantWitness[from];
        }
        // Only the internals of a replaced component have no counterpart in the edited circuit; they stay honest.
        expect(
          kept.filter(
            (name) => !/^main\.(compliance_key|nk_point)\.|\.inv$/.test(name),
          ),
        ).toEqual([]);
        await real.expectConstraintFail(carried);
        if (!unbound) await real.expectFail(forged);
      });
    }
  });
});

describe("constraint budget of main/posting.circom at O2", () => {
  it("has 10 public outputs, no public input and the recorded count under the ceiling", () => {
    const circom = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");
    const out = path.join(PKG, "build", "posting-count");
    fs.mkdirSync(out, { recursive: true });
    const run = runCircom(circom, [
      "circuits/main/posting.circom",
      "--prime",
      "bls12381",
      "--O2",
      "--r1cs",
      "-l",
      "circuits",
      "-o",
      out,
    ]);
    const log = `${run.stdout}${run.stderr}`;
    expect(run.status, log).toBe(0);
    const count = (label: string): number => {
      const m = log.match(new RegExp(`^${label}: (\\d+)`, "m"));
      if (!m) throw new Error(`circom printed no "${label}" line`);
      return Number(m[1]);
    };
    const [budget] = budgets.templates;
    expect(budget.ceiling).toBe(4085);
    expect([
      count("non-linear constraints"),
      count("linear constraints"),
    ]).toEqual([budget.nonlinear, budget.linear]);
    expect(budget.nonlinear + budget.linear).toBeLessThanOrEqual(
      budget.ceiling,
    );
    expect([count("public outputs"), count("public inputs")]).toEqual([10, 0]);
  });
});
