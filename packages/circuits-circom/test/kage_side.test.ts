// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  accepts,
  checkFault,
  CIRCUITS,
  type Edit,
  type Json,
  type JsonSignal,
  PKG,
  symbols,
  type Tester,
  tester,
} from "./harness";
import {
  type Cheat,
  type Deal,
  draw,
  keyOwner,
  MESSAGE_WORDS,
  side,
  type Signals,
  WORD_AT,
  WORDS,
} from "./model/kage_side";
import {
  add,
  G,
  mul,
  N,
  OFFSET,
  otherWord,
  type Point,
  R,
  wordBits,
} from "./model/schnorr";

const LONG = 900_000;
const ASSET_A = 0x1234n;
const ASSET_B = 0x5678n;
const ASSET_C = 0x9abcn;
const MAX_VALUE = (1n << 128n) - 1n;
const COMPLIANCE_SECRET = 1n + (draw(20261221n, 0) % (N - 1n));
const SALT = draw(20261221n, 1);
const OTHER_SCALAR = 1n + (draw(20261221n, 2) % (N - 1n));
const STRANGER = keyOwner(
  draw(20261221n, 3),
  draw(20261221n, 4),
  draw(20261221n, 5),
);
/** The point of order 2: Edwards (0, -1). */
const ORDER_2: Point = [R - 1n, 0n];

function deal(over: Partial<Deal> = {}): Deal {
  return {
    seed: 1n,
    account: false,
    payeeAccount: false,
    complianceSecret: COMPLIANCE_SECRET,
    asset: ASSET_A,
    wantAsset: ASSET_B,
    held: 1000n,
    give: 400n,
    fee: 10n,
    got: 50n,
    salt: SALT,
    partner: 0n,
    ...over,
  };
}

type Input = Parameters<Tester["calculateWitness"]>[0];
const signals = (input: Signals): Input => input as Input;
const jsonSignals = (input: Signals): { [signal: string]: JsonSignal } =>
  Object.fromEntries(
    Object.entries(input).map(([k, v]) => [
      k,
      Array.isArray(v) ? v.map(String) : String(v),
    ]),
  );

type Obj = { [key: string]: Json };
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
  return BigInt(v);
}

function words(v: Json | undefined): bigint[] {
  if (!Array.isArray(v))
    throw new Error(
      `expected an array, got ${JSON.stringify(v)?.slice(0, 60)}`,
    );
  return v.map(word);
}

/** Maps a second-opinion vector (Noir parameter shape plus the circom words) to KageSide's input signals. */
function vectorInput(record: Obj): Signals {
  const noir = obj(record.inputs);
  const extra = obj(record.circom);
  const keystore = obj(noir.keystore);
  const point = (v: Json | undefined): bigint[] => [
    word(obj(v).x),
    word(obj(v).y),
  ];
  const pick = (v: Json | undefined, names: string[]): bigint[] =>
    names.map((k) => word(obj(v)[k]));
  const input: Signals = { partner_in: word(noir.partner) };
  for (const w of WORDS.slice(0, 6)) input[`${w}_in`] = word(noir[w]);
  for (const k of [
    "owner_tag",
    "index_in",
    "give_value",
    "salt",
    "change_blind",
    "received_blind",
    "payee_is_account",
    "payee_handle",
    "payee_nk_x",
    "payee_owner_tag",
  ]) {
    input[k] = word(noir[k]);
  }
  for (const k of ["note_in", "change_note", "received_note", "fee_note"])
    input[k] = pick(noir[k], NOTE);
  for (const k of ["nk", "change_eph", "received_eph", "fee_eph", "sig_z"])
    input[`${k}_bits`] = words(extra[`${k}_bits`]);
  for (const k of ["ak", "c_mint", "sig_r", "payee_ak", "payee_view"])
    input[k] = point(noir[k]);
  for (const k of ["compliance_pk", "ak", "c_mint", "payee_ak", "payee_view"])
    input[`${k}_eighth`] = point(extra[`${k}_eighth`]);
  for (const k of ["is_account", "slot", "acc_secret", "blind"])
    input[`keystore_${k}`] = word(keystore[k]);
  return {
    ...input,
    keystore_leaf: pick(keystore.leaf, KS_LEAF),
    keystore_path: words(keystore.path),
    path_in: words(noir.path_in),
  };
}

const VECTORS: Obj[] = (
  JSON.parse(
    fs.readFileSync(
      path.join(PKG, "test", "vectors", "kage_side.json"),
      "utf8",
    ),
  ) as { vectors: Obj[] }
).vectors;

/** The statement the prover reads off an accepted witness: wires 1 to 34. */
async function statement(t: Tester, input: Signals): Promise<bigint[]> {
  const witness = await t.calculateWitness(signals(input));
  await t.expectConstraintPass(witness);
  return witness.slice(1, 1 + WORDS.length);
}

/** The templates the witness generator names when it stops on a failed constraint, innermost first. */
async function refusedIn(t: Tester, input: Signals): Promise<string[]> {
  try {
    await t.calculateWitness(signals(input));
  } catch (e) {
    return [...String(e).matchAll(/Error in template (\w+?)_\d+/g)].map(
      (m) => m[1],
    );
  }
  throw new Error("the witness generator accepts the forged input");
}

/** Wire of every signal that has one, by .sym name. */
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
    if (Number(wire) >= 0) out.set(name.join(","), Number(wire));
  }
  return out;
}

/** A cheater's deal: the rule it breaks, where the real circuit stops, and the witness it would need. */
type Case = { deal?: Partial<Deal>; cheat: Cheat; stops: string };

const unsigned = Object.fromEntries(
  MESSAGE_WORDS.map((w): [string, Case] => [
    `unsigned_${w}`,
    {
      deal: { partner: 77n },
      cheat: { signed: { [w]: 0n } },
      stops: "SchnorrVerify",
    },
  ]),
);

const CASES: { [name: string]: Case } = {
  compliance_key: {
    cheat: { key: add(mul(COMPLIANCE_SECRET, G), ORDER_2) },
    stops: "SubgroupPoint",
  },
  foreign_note: { cheat: { noteIn: { owner: STRANGER } }, stops: "OpenInput" },
  ruled_note: {
    cheat: { noteIn: { conditionsHash: draw(20261221n, 6) } },
    stops: "OpenInput",
  },
  second_nullifier: {
    cheat: { cMint: mul(OTHER_SCALAR, G) },
    stops: "OpenInput",
  },
  free_nullifier: { cheat: { nullifierShift: 1n }, stops: "SchnorrVerify" },
  detached_nullifier: { cheat: { sharedX: 7n }, stops: "SchnorrVerify" },
  change_asset: { cheat: { change: { assetId: ASSET_C } }, stops: "KageSide" },
  fee_asset: { cheat: { fee: { assetId: ASSET_C } }, stops: "KageSide" },
  conservation: { cheat: { change: { value: 591n } }, stops: "Conservation" },
  give_wraps: { cheat: { giveValue: R - 100n }, stops: "Range" },
  equal_assets: { cheat: { received: { assetId: ASSET_A } }, stops: "NonZero" },
  zero_give: { cheat: { giveValue: 0n }, stops: "NonZero" },
  zero_received: { deal: { got: 0n }, cheat: {}, stops: "NonZero" },
  change_owner: { cheat: { change: { owner: STRANGER } }, stops: "KageSide" },
  received_owner: {
    cheat: { received: { owner: STRANGER } },
    stops: "KageSide",
  },
  change_parents: { cheat: { change: { parents: 5n } }, stops: "KageSide" },
  received_parents: { cheat: { received: { parents: 0n } }, stops: "KageSide" },
  fee_owner: { cheat: { fee: { owner: STRANGER } }, stops: "MintPayment" },
  same_eph_change_received: {
    cheat: { changeEph: OTHER_SCALAR, receivedEph: OTHER_SCALAR },
    stops: "NonZero",
  },
  opposite_eph_change_fee: {
    cheat: { changeEph: OTHER_SCALAR, feeEph: N - OTHER_SCALAR },
    stops: "NonZero",
  },
  same_eph_received_fee: {
    cheat: { receivedEph: OTHER_SCALAR, feeEph: OTHER_SCALAR },
    stops: "NonZero",
  },
  give_leg_asset: {
    cheat: { giveLeg: { asset: ASSET_A + 1n } },
    stops: "SchnorrVerify",
  },
  give_leg_value: {
    cheat: { giveLeg: { value: 401n } },
    stops: "SchnorrVerify",
  },
  want_leg_asset: {
    cheat: { received: { assetId: ASSET_B + 1n }, wantLeg: { asset: ASSET_B } },
    stops: "SchnorrVerify",
  },
  want_leg_value: {
    cheat: { received: { value: 51n }, wantLeg: { value: 50n } },
    stops: "SchnorrVerify",
  },
  signature: { cheat: { signer: OTHER_SCALAR }, stops: "SchnorrVerify" },
  ...unsigned,
};

/** Every wire of `witness` under its .sym name, for the names the other build has too. */
function carry(
  t: Tester,
  witness: readonly bigint[],
  known: ReadonlySet<string>,
): { [symbol: string]: bigint } {
  const out: { [symbol: string]: bigint } = {};
  for (const [name, wire] of wires(t)) {
    if (wire > 0 && known.has(name)) out[name] = witness[wire];
  }
  return out;
}

type Planted = Edit & {
  id: string;
  more?: Edit[];
  /** a cheater's deal of CASES: the edited circuit must accept its witness and the real one refuse the same values. */
  case?: string;
  /** wires written over the witness of the honest account deal, run by the harness. */
  forged?: { [symbol: string]: string };
};

const FAULTS: Planted[] = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "faults", "kage_side.json"), "utf8"),
);

/** Compiles KageSide from a copy of the circuits with the fault's edits applied. */
async function mutant(fault: Planted): Promise<Tester> {
  const home = path.join(
    PKG,
    "build",
    "circomkit",
    "kage_side",
    "cases",
    fault.id,
  );
  const root = path.join(home, "circuits");
  fs.rmSync(home, { recursive: true, force: true });
  fs.cpSync(CIRCUITS, root, { recursive: true });
  for (const edit of [
    { target: fault.target, find: fault.find, replace: fault.replace },
    ...(fault.more ?? []),
  ]) {
    const file = path.join(root, edit.target);
    const text = fs.readFileSync(file, "utf8");
    if (edit.find === "" || text.split(edit.find).length !== 2)
      throw new Error(
        `fault ${fault.id}: "find" must match exactly once in ${edit.target}`,
      );
    fs.writeFileSync(
      file,
      text.replace(edit.find, () => edit.replace),
    );
  }
  return tester("forged", {
    file: "kage_side",
    template: "KageSide",
    root,
    dirBuild: path.join(home, "build"),
  });
}

describe("KageSide", () => {
  let real: Tester;

  beforeAll(async () => {
    real = await tester("kage_side", {
      file: "kage_side",
      template: "KageSide",
    });
  }, LONG);

  it("publishes the 34 statement words in order as the first wires", () => {
    const at = wires(real);
    expect(WORDS.length).toBe(34);
    expect(WORDS.map((w) => at.get(`main.${w}`))).toEqual(
      WORDS.map((_, i) => i + 1),
    );
  });

  const honest: [string, Partial<Deal>][] = [
    ["a key owner paying a key payee", {}],
    ["an account owner paying a key payee", { seed: 2n, account: true }],
    [
      "a key owner paying an account payee",
      { seed: 3n, payeeAccount: true, partner: draw(3n, 900) },
    ],
    [
      "an account owner paying an account payee",
      { seed: 4n, account: true, payeeAccount: true },
    ],
    ["a zero fee", { seed: 5n, fee: 0n }],
    [
      "a change of zero and the largest amounts",
      {
        seed: 6n,
        account: true,
        held: MAX_VALUE,
        give: MAX_VALUE - 1n,
        fee: 1n,
        got: MAX_VALUE,
      },
    ],
    [
      "the smallest amounts and partner r - 1",
      { seed: 7n, held: 1n, give: 1n, fee: 0n, got: 1n, partner: R - 1n },
    ],
  ];
  for (const [name, over] of honest) {
    it(
      `returns the model's statement for ${name}`,
      async () => {
        const s = side(deal(over));
        expect(await statement(real, s.input)).toEqual(s.public);
      },
      LONG,
    );
  }

  for (const record of VECTORS) {
    it(
      `returns the second opinion's statement for the ${String(record.owner)} vector ${String(record.seed)}`,
      async () => {
        expect(await statement(real, vectorInput(record))).toEqual(
          words(record.public),
        );
      },
      LONG,
    );
  }

  it(
    "gives the same statement for the second word of each ephemeral scalar, and refuses one that is 0 mod n",
    async () => {
      const small = [0x1234n, 0x5678n, 0x9abcn].map((u) => (OFFSET + u) % N);
      const cheat: Cheat = {
        changeEph: small[0],
        receivedEph: small[1],
        feeEph: small[2],
      };
      const first = side(deal({ seed: 9n }), cheat);
      const again: Signals = { ...first.input };
      for (const [i, name] of [
        "change_eph_bits",
        "received_eph_bits",
        "fee_eph_bits",
      ].entries()) {
        const other = otherWord(small[i]);
        if (other === null) throw new Error("the scalar has no second word");
        again[name] = wordBits(other);
        expect(again[name]).not.toEqual(first.input[name]);
      }
      expect(await statement(real, first.input)).toEqual(first.public);
      expect(await statement(real, again)).toEqual(first.public);
      expect(
        await refusedIn(real, side(deal({ seed: 9n }), { feeEph: N }).input),
      ).toContain("NotIdentity");
    },
    LONG,
  );

  it(
    "gives two sides of one swap legs that cross-match, and no match for another price or salt",
    async () => {
      const taker = side(deal({ seed: 11n }));
      const takerWords = await statement(real, taker.input);
      const makerDeal = deal({
        seed: 12n,
        account: true,
        asset: ASSET_B,
        wantAsset: ASSET_A,
        held: 80n,
        give: 50n,
        fee: 3n,
        got: 400n,
        partner: takerWords[WORD_AT.nullifier],
      });
      const makerWords = await statement(real, side(makerDeal).input);
      expect(takerWords[WORD_AT.give_leg]).toBe(makerWords[WORD_AT.want_leg]);
      expect(makerWords[WORD_AT.give_leg]).toBe(takerWords[WORD_AT.want_leg]);
      expect(takerWords[WORD_AT.give_leg]).not.toBe(
        takerWords[WORD_AT.want_leg],
      );
      expect(makerWords[WORD_AT.partner]).toBe(takerWords[WORD_AT.nullifier]);
      expect(makerWords[WORD_AT.nullifier]).not.toBe(
        takerWords[WORD_AT.nullifier],
      );
      expect([
        makerWords[WORD_AT.compliance_pubkey_x],
        makerWords[WORD_AT.compliance_pubkey_y],
      ]).toEqual([
        takerWords[WORD_AT.compliance_pubkey_x],
        takerWords[WORD_AT.compliance_pubkey_y],
      ]);

      const short = await statement(
        real,
        side({ ...makerDeal, give: 49n }).input,
      );
      expect(short[WORD_AT.give_leg]).not.toBe(takerWords[WORD_AT.want_leg]);
      expect(short[WORD_AT.want_leg]).toBe(takerWords[WORD_AT.give_leg]);
      const salted = await statement(
        real,
        side({ ...makerDeal, salt: SALT + 1n }).input,
      );
      expect(salted[WORD_AT.give_leg]).not.toBe(takerWords[WORD_AT.want_leg]);
      expect(salted[WORD_AT.want_leg]).not.toBe(takerWords[WORD_AT.give_leg]);
    },
    LONG,
  );

  it(
    "pins every statement word but hook_root, which no constraint reads",
    async () => {
      const witness = await real.calculateWitness(
        signals(side(deal({ seed: 2n, account: true })).input),
      );
      await real.expectConstraintPass(witness);
      for (const [i, name] of WORDS.entries()) {
        const forged = witness.slice();
        forged[i + 1] = (forged[i + 1] + 1n) % R;
        if (name === "hook_root") await real.expectConstraintPass(forged);
        else await real.expectConstraintFail(forged);
      }
    },
    LONG,
  );
});

describe("planted faults: kage_side", () => {
  let real: Tester;
  let realNames: Set<string>;
  const honest = side(deal({ seed: 2n, account: true })).input;

  beforeAll(async () => {
    real = await tester("kage_side", {
      file: "kage_side",
      template: "KageSide",
    });
    realNames = new Set(symbols(real));
  }, LONG);

  it(
    "carries a witness by name without loss: another honest witness written over this one is accepted",
    async () => {
      const other = side(
        deal({
          seed: 8n,
          payeeAccount: true,
          give: 123n,
          fee: 7n,
          got: 9n,
          partner: 5n,
        }),
      ).input;
      const witness = await real.calculateWitness(signals(other));
      expect(witness).not.toEqual(await real.calculateWitness(signals(honest)));
      expect(
        await accepts(real, signals(honest), carry(real, witness, realNames)),
      ).toBe(true);
    },
    LONG,
  );

  it("covers every cheater's deal", () => {
    const used = new Set(FAULTS.map((f) => f.case));
    expect(Object.keys(CASES).filter((c) => !used.has(c))).toEqual([]);
  });

  for (const fault of FAULTS) {
    it(
      fault.id,
      async () => {
        if ((fault.case === undefined) === (fault.forged === undefined))
          throw new Error(`fault ${fault.id}: give either case or forged`);
        if (fault.forged !== undefined) {
          const { id, target, find, replace, more, forged } = fault;
          await checkFault(
            {
              id,
              target,
              find,
              replace,
              more,
              file: "kage_side",
              template: "KageSide",
              input: jsonSignals(honest),
              forged,
            },
            { scope: "kage_side" },
          );
          return;
        }
        const cheater = CASES[fault.case ?? ""];
        if (!cheater)
          throw new Error(`fault ${fault.id}: no case ${fault.case}`);
        const forged = side(deal(cheater.deal), cheater.cheat);
        expect(await refusedIn(real, forged.input)).toContain(cheater.stops);

        const edited = await mutant(fault);
        const witness = await edited.calculateWitness(signals(forged.input));
        await edited.expectConstraintPass(witness);
        expect(witness.slice(1, 1 + WORDS.length)).toEqual(forged.public);

        expect(
          [...wires(edited).keys()].filter((name) => !realNames.has(name)),
        ).toEqual([]);
        expect(
          await accepts(
            real,
            signals(honest),
            carry(edited, witness, realNames),
          ),
        ).toBe(false);
      },
      LONG,
    );
  }
});
