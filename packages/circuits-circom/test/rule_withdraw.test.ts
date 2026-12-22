// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/rule_withdraw.json";
import { accepts, forge, PKG, R, type Tester, tester, vector } from "./harness";
import {
  type Case,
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
  withdrawInput,
} from "./rule_cases";

const CIRCUIT = { file: "rule_withdraw", template: "RuleWithdraw", words: 18 };
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const LONG = 900_000;
const WORDS = [
  "bound_params_hash",
  "time_word",
  "ks_root",
  "hook_root",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
  "recipient",
  "withdraw_value",
  "nullifier",
  "root",
  "asset_id",
  "change_leaf",
  "change_eph_x",
  ...[0, 1, 2, 3, 4].map((i) => `change_ct[${i}]`),
];
const NULLIFIER = WORDS.indexOf("nullifier");
const ROOT = WORDS.indexOf("root");
/** Words no constraint reads: the pool checks them against the transaction. */
const UNREAD = ["hook_root", "recipient"];

const FORGED = obj(
  obj(
    JSON.parse(
      fs.readFileSync(path.join(PKG, "test", "vectors", "rule.json"), "utf8"),
    ),
  ).rule_withdraw,
);
const FAULT_VECTORS = faultVectors("rule_withdraw");

/** The template whose check stops each forged input, then templates that check sits under. */
const REFUSED_IN: { [name: string]: string[] } = {
  "040": ["Conservation"],
  "041": ["SubgroupPoint", "InputKey"],
  "043": ["SubgroupPoint"],
  "044": ["SubgroupPoint"],
  "045": ["Authorize"],
  "046": ["LeanRoot", "OpenInput"],
  "054": ["TimelockOpen"],
  compliance_key: ["SubgroupPoint"],
  second_nullifier: ["OpenInput"],
  index_alias: ["LeanRoot", "OpenInput"],
  plain_note: ["OpenInput"],
  other_kind: ["OpenInput"],
  early_absolute: ["TimelockOpen"],
  early_relative: ["TimelockOpen"],
  young_root: ["TimelockOpen"],
  unstamped_root: ["TimelockOpen"],
  wrapping_sum: ["TimelockOpen"],
  stray_word: ["TimelockWords", "TimelockOpen"],
  negative_t_abs: ["Bits", "TimelockWords", "TimelockOpen"],
  negative_delta: ["Bits", "TimelockWords", "TimelockOpen"],
  wide_t_abs: ["Bits", "TimelockWords", "TimelockOpen"],
  wide_delta: ["Bits", "TimelockWords", "TimelockOpen"],
  foreign_note: ["OpenInput"],
  change_rule: ["MintChecks", "MintSelf"],
  change_asset: ["RuleWithdraw"],
  change_owner: ["RuleWithdraw"],
  account_change_owner: ["RuleWithdraw"],
  change_parents: ["RuleWithdraw"],
  amount: ["Conservation"],
  negative_amount: ["Bits", "Range"],
  negative_change: ["Bits", "MintLeaf", "MintSelf"],
  signature: ["SchnorrVerify"],
  detached_nullifier: ["SchnorrVerify"],
  detached_rule_words: ["OpenInput"],
};

function record(name: string): Obj {
  if (/^\d{3}$/.test(name)) {
    const found = FAULT_VECTORS.get(name);
    if (!found) throw new Error(`no rule_withdraw fault vector ${name}`);
    return found;
  }
  for (const group of ["cases", "refused", "open"]) {
    const found = obj(FORGED[group])[name];
    if (found !== undefined) return obj(found);
  }
  throw new Error(`no rule_withdraw case ${name} in test/vectors/rule.json`);
}

const caseOf = (name: string): Case => ({
  input: withdrawInput(record(name)),
  publicWords: publicOf(record(name)),
});

describe("RuleWithdraw", () => {
  let real: Tester;
  const key = vector("rule_withdraw", SEEDS[0], "key");
  const honest = publicOf(key);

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

  it("publishes the 18 statement words in order as the first wires", () => {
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
          const v = vector("rule_withdraw", seed, kind);
          expect(
            await statement(real, withdrawInput(v), CIRCUIT.words),
          ).toEqual(publicOf(v));
        },
        LONG,
      );
    }
  }

  for (const name of Object.keys(obj(FORGED.open))) {
    it(
      `accepts the open lock ${name} and returns the model's public words`,
      async () => {
        expect(
          await statement(real, caseOf(name).input, CIRCUIT.words),
        ).toEqual(caseOf(name).publicWords);
      },
      LONG,
    );
  }

  it(
    "gives the same public words for the second word of nk, the ephemeral scalar and sig_z",
    async () => {
      const aliased = obj(FORGED.aliased);
      expect(
        await statement(real, withdrawInput(aliased), CIRCUIT.words),
      ).toEqual(publicOf(aliased));
      const again = {
        ...aliased,
        circom: { ...obj(aliased.circom), ...obj(aliased.circom_alt) },
      };
      expect(withdrawInput(again)).not.toEqual(withdrawInput(aliased));
      expect(
        await statement(real, withdrawInput(again), CIRCUIT.words),
      ).toEqual(publicOf(aliased));
    },
    LONG,
  );

  it(
    "pins every public word of an account spend but hook_root and recipient, which no constraint reads",
    async () => {
      const account = vector("rule_withdraw", SEEDS[0], "account");
      const input = signals(withdrawInput(account));
      for (const [i, name] of WORDS.entries()) {
        const forged = { [`main.${name}`]: publicOf(account)[i] + 1n };
        if (UNREAD.includes(name))
          expect(await accepts(real, input, forged)).toBe(true);
        else await forge(real, input, forged);
      }
    },
    LONG,
  );

  it(
    "leaves a key owner's ks_root to the pool",
    async () => {
      expect(
        await accepts(real, signals(withdrawInput(key)), {
          "main.ks_root": honest[WORDS.indexOf("ks_root")] + 1n,
        }),
      ).toBe(true);
    },
    LONG,
  );

  it(
    "refuses a witness whose point input is the identity, the point of order 2 or a point with a part of order 8",
    async () => {
      const input = signals(withdrawInput(key));
      const off = obj(obj(record("041").inputs).c_mint);
      const mixed = [off.x, off.y].map((w) => BigInt(String(w)));
      for (const [x, y] of [
        ["main.compliance_pubkey_x", "main.compliance_pubkey_y"],
        ["main.c_mint[0]", "main.c_mint[1]"],
        ["main.ak[0]", "main.ak[1]"],
      ]) {
        for (const point of [[1n, 0n], [R - 1n, 0n], mixed]) {
          await forge(real, input, { [x]: point[0], [y]: point[1] });
        }
      }
    },
    LONG,
  );

  it("has a refusing template named for every forged input and refused fault vector", () => {
    const refused = [...FAULT_VECTORS]
      .filter(([, v]) => v.expect === "refused")
      .map(([n]) => n);
    expect(refused).toEqual(["040", "041", "043", "044", "045", "046", "054"]);
    const names = [
      ...refused,
      ...Object.keys(obj(FORGED.cases)),
      ...Object.keys(obj(FORGED.refused)),
    ];
    expect(names.filter((n) => REFUSED_IN[n] === undefined)).toEqual([]);
  });

  for (const name of Object.keys(REFUSED_IN)) {
    it(
      `refuses ${name} in ${REFUSED_IN[name][0]}`,
      async () => {
        const stops = await refusedIn(real, caseOf(name).input);
        expect(stops[0]).toBe(REFUSED_IN[name][0]);
        expect(stops[stops.length - 1]).toBe(CIRCUIT.template);
        for (const under of REFUSED_IN[name]) expect(stops).toContain(under);
        if (name === "negative_amount")
          expect(stops).toEqual(["Bits", "Range", CIRCUIT.template]);
      },
      LONG,
    );
  }

  it(
    "accepts the fault vectors the model accepts: the same nullifier for nk + n, another root for a wrong sibling",
    async () => {
      const accepted = [...FAULT_VECTORS]
        .filter(([, v]) => v.expect === "accepted")
        .map(([n]) => n);
      expect(accepted).toEqual(["042", "047"]);
      const sameKey = await statement(real, caseOf("042").input, CIRCUIT.words);
      expect(sameKey).toEqual(caseOf("042").publicWords);
      expect(sameKey).toEqual(honest);
      const sibling = await statement(real, caseOf("047").input, CIRCUIT.words);
      expect(sibling).toEqual(caseOf("047").publicWords);
      expect(sibling[ROOT]).not.toBe(honest[ROOT]);
      expect(sibling.filter((_, i) => i !== ROOT)).toEqual(
        honest.filter((_, i) => i !== ROOT),
      );
    },
    LONG,
  );

  it("names a second nullifier in the forged inputs that claim one", () => {
    for (const name of ["second_nullifier", "index_alias", "046"]) {
      expect(caseOf(name).publicWords?.[NULLIFIER], name).not.toBe(
        honest[NULLIFIER],
      );
    }
  });
});

describe("planted faults: rule_withdraw", () => {
  const faults: Planted[] = JSON.parse(
    fs.readFileSync(
      path.join(PKG, "test", "faults", "rule_withdraw.json"),
      "utf8",
    ),
  );

  it("uses every forged case and every refused fault vector but the three that two checks refuse at once", () => {
    const used = new Set(faults.flatMap((f) => f.cases ?? []));
    const refused = [...FAULT_VECTORS]
      .filter(([, v]) => v.expect === "refused")
      .map(([n]) => n);
    expect(
      [...refused, ...Object.keys(obj(FORGED.cases))].filter(
        (c) => !used.has(c),
      ),
    ).toEqual(["041", "043", "044"]);
  });

  for (const fault of faults) {
    it(
      fault.id,
      async () => {
        await runPlanted(
          CIRCUIT,
          fault,
          withdrawInput(
            vector("rule_withdraw", SEEDS[0], fault.owner ?? "key"),
          ),
          caseOf,
        );
      },
      LONG,
    );
  }
});
