// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/rule_deposit.json";
import { accepts, forge, PKG, R, type Tester, tester, vector } from "./harness";
import {
  type Case,
  depositInput,
  faultVectors,
  obj,
  type Obj,
  type Planted,
  publicOf,
  refusedIn,
  runPlanted,
  signals,
  statement,
  wires,
} from "./rule_cases";

const CIRCUIT = { file: "rule_deposit", template: "RuleDeposit", words: 12 };
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const LONG = 600_000;
const WORDS = [
  "bound_params_hash",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
  "leaf",
  "eph_x",
  "value",
  "asset_id",
  ...[0, 1, 2, 3, 4].map((i) => `ct[${i}]`),
];

const FORGED = obj(
  obj(
    JSON.parse(
      fs.readFileSync(path.join(PKG, "test", "vectors", "rule.json"), "utf8"),
    ),
  ).rule_deposit,
);
const FAULT_VECTORS = faultVectors("rule_deposit");

/** The template whose check stops each forged input, then templates that check sits under. */
const REFUSED_IN: { [name: string]: string[] } = {
  "052": ["SubgroupPoint"],
  "053": ["MintChecks", "MintSelfUnderRule"],
  compliance_key: ["SubgroupPoint"],
  nk_pub: ["SubgroupPoint"],
  ak: ["GatedSubgroupPoint", "AddressOwner"],
  owner: ["RuleDeposit"],
  account_owner: ["RuleDeposit"],
  parents: ["RuleDeposit"],
  stray_word: ["TimelockWords"],
  wide_t_abs: ["Bits", "TimelockWords"],
  wide_delta: ["Bits", "TimelockWords"],
  other_words: ["MintChecks", "MintSelfUnderRule"],
  other_kind: ["MintChecks", "MintSelfUnderRule"],
  wide_value: ["Bits", "MintLeaf"],
  no_rule: ["MintChecks", "MintSelfUnderRule"],
};

function record(name: string): Obj {
  if (/^\d{3}$/.test(name)) {
    const found = FAULT_VECTORS.get(name);
    if (!found) throw new Error(`no rule_deposit fault vector ${name}`);
    return found;
  }
  for (const group of ["cases", "refused", "open"]) {
    const found = obj(FORGED[group])[name];
    if (found !== undefined) return obj(found);
  }
  throw new Error(`no rule_deposit case ${name} in test/vectors/rule.json`);
}

const caseOf = (name: string): Case => ({
  input: depositInput(record(name)),
  publicWords: publicOf(record(name)),
});

describe("RuleDeposit", () => {
  let real: Tester;
  const key = vector("rule_deposit", SEEDS[0], "key");

  beforeAll(async () => {
    real = await tester("real", CIRCUIT);
  }, LONG);

  it(
    "stays under its constraint ceiling at O2",
    async () => {
      const [b] = budgets.templates;
      const t = await tester("budget", { ...CIRCUIT, opt: 2 });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
      expect(b.nonlinear + b.linear).toBeLessThanOrEqual(b.ceiling);
    },
    LONG,
  );

  it("publishes the 12 statement words in order as the first wires", () => {
    const at = wires(real);
    expect(WORDS.map((w) => at.get(`main.${w}`))).toEqual(
      WORDS.map((_, i) => i + 1),
    );
  });

  for (const kind of ["key", "account"]) {
    for (const seed of SEEDS) {
      it(
        `accepts the ${kind} vector ${seed} and returns its public words`,
        async () => {
          const v = vector("rule_deposit", seed, kind);
          expect(await statement(real, depositInput(v), CIRCUIT.words)).toEqual(
            publicOf(v),
          );
        },
        LONG,
      );
    }
  }

  for (const name of Object.keys(obj(FORGED.open))) {
    it(
      `accepts the edge case ${name} and returns the model's public words`,
      async () => {
        expect(
          await statement(real, caseOf(name).input, CIRCUIT.words),
        ).toEqual(caseOf(name).publicWords);
      },
      LONG,
    );
  }

  it(
    "gives the same public words for the second word of the ephemeral scalar",
    async () => {
      const aliased = obj(FORGED.aliased);
      expect(
        await statement(real, depositInput(aliased), CIRCUIT.words),
      ).toEqual(publicOf(aliased));
      const again = {
        ...aliased,
        circom: { ...obj(aliased.circom), ...obj(aliased.circom_alt) },
      };
      expect(depositInput(again)).not.toEqual(depositInput(aliased));
      expect(await statement(real, depositInput(again), CIRCUIT.words)).toEqual(
        publicOf(aliased),
      );
    },
    LONG,
  );

  it(
    "pins every public word but bound_params_hash, which no constraint reads",
    async () => {
      const input = signals(depositInput(key));
      const honest = publicOf(key);
      for (const [i, name] of WORDS.entries()) {
        const forged = { [`main.${name}`]: honest[i] + 1n };
        if (name === "bound_params_hash")
          expect(await accepts(real, input, forged)).toBe(true);
        else await forge(real, input, forged);
      }
    },
    LONG,
  );

  it(
    "refuses a witness whose point input is the identity, the point of order 2 or a point with a part of order 8",
    async () => {
      const input = signals(depositInput(key));
      const stated = depositInput(record("052"));
      const mixed = [
        stated.compliance_pubkey_x_in,
        stated.compliance_pubkey_y_in,
      ].map((w) => BigInt(String(w)));
      for (const [x, y] of [
        ["main.compliance_pubkey_x", "main.compliance_pubkey_y"],
        ["main.nk_pub[0]", "main.nk_pub[1]"],
        ["main.ak[0]", "main.ak[1]"],
      ]) {
        for (const point of [[1n, 0n], [R - 1n, 0n], mixed]) {
          await forge(real, input, { [x]: point[0], [y]: point[1] });
        }
      }
    },
    LONG,
  );

  it("has a refusing template named for every forged input and fault vector", () => {
    const names = [
      ...FAULT_VECTORS.keys(),
      ...Object.keys(obj(FORGED.cases)),
      ...Object.keys(obj(FORGED.refused)),
    ];
    expect(names.filter((n) => REFUSED_IN[n] === undefined)).toEqual([]);
    expect([...FAULT_VECTORS.values()].map((v) => v.expect)).toEqual([
      "refused",
      "refused",
    ]);
  });

  for (const name of Object.keys(REFUSED_IN)) {
    it(
      `refuses ${name} in ${REFUSED_IN[name][0]}`,
      async () => {
        const stops = await refusedIn(real, caseOf(name).input);
        expect(stops[0]).toBe(REFUSED_IN[name][0]);
        expect(stops[stops.length - 1]).toBe(CIRCUIT.template);
        for (const under of REFUSED_IN[name]) expect(stops).toContain(under);
      },
      LONG,
    );
  }
});

describe("planted faults: rule_deposit", () => {
  const faults: Planted[] = JSON.parse(
    fs.readFileSync(
      path.join(PKG, "test", "faults", "rule_deposit.json"),
      "utf8",
    ),
  );
  const honest = depositInput(vector("rule_deposit", SEEDS[0], "key"));

  it("uses every forged case that one check alone refuses, and every fault vector", () => {
    const used = new Set(faults.flatMap((f) => f.cases ?? []));
    const cases = [...FAULT_VECTORS.keys(), ...Object.keys(obj(FORGED.cases))];
    expect(cases.filter((c) => !used.has(c))).toEqual([]);
  });

  for (const fault of faults) {
    it(
      fault.id,
      async () => {
        await runPlanted(CIRCUIT, fault, honest, caseOf);
      },
      LONG,
    );
  }
});
