// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/keystore_register.json";
import {
  accepts,
  CIRCUITS,
  forge,
  R,
  type Tester,
  tester,
  vector,
} from "./harness";
import {
  type Case,
  checkCase,
  checkWires,
  type Circuit,
  expectRefusal,
  expectWordOrder,
  faultVectors,
  loadFaults,
  obj,
  type Obj,
  point,
  statement,
  word,
  words,
} from "./keystore_entry";
import {
  accountId,
  keyCommit,
  leafHash,
  recoveryCommit,
  Refused,
  register,
  registerInput,
  type Registration,
  SLOT_LIMIT,
  sparseRoot,
} from "./model/keystore_entry";
import { G, IDENTITY, type Point, sponge } from "./model/schnorr";

const CIRCUIT: Circuit = {
  file: "keystore_register",
  template: "KeystoreRegister",
  words: 6,
};
const WORDS = [
  "slot",
  "old_root",
  "new_root",
  "new_leaf",
  "spend_commit",
  "recovery_commit",
];
const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const LONG = 600_000;
/** Root of the tree with every leaf empty: z0 = 0, z(i+1) = H(0, [z(i), z(i), i]), 20 times. */
const EMPTY_ROOT =
  0x1855bba4cb537fe17de67c011bc7ec7e1df765bb8cd3f75c9ee3c20d672f1f7fn;

function registration(record: Obj): Registration {
  const noir = obj(record.inputs);
  return {
    slot: word(noir.slot),
    path: words(noir.path),
    accSecret: word(noir.acc_secret),
    spendKey: point(noir.spend_key),
    hasRecovery: word(noir.has_recovery),
    recoveryKey: point(noir.recovery_key),
  };
}

const first = registration(vector("keystore_register", SEEDS[0], "key"));
const honest = registerInput(first);

function emptyPath(): bigint[] {
  const zeros = [0n];
  for (let i = 0; i < 20; i++)
    zeros.push(sponge(0n, [zeros[i], zeros[i], BigInt(i)]));
  expect(zeros[20]).toBe(EMPTY_ROOT);
  return zeros.slice(0, 20);
}

function forgedCase(
  r: Registration,
  rule: "slot-range" | "recovery-flag",
  refusedIn: string,
  refusedAt: string,
): Case {
  expect(() => register(r)).toThrow(new Refused(rule));
  return {
    input: registerInput(r),
    honest,
    publicWords: register(r, new Set([rule])).publicWords,
    refusedIn,
    refusedAt,
  };
}

const SLOT_SPLIT = "signal slot_bit[20] <== Bits(20)(slot);";
const FLAG_CHECK = "Bool()(has_recovery);";

const CASES: { [name: string]: () => Case } = {
  "slot-plus-2-20": () =>
    forgedCase(
      { ...first, slot: first.slot + SLOT_LIMIT },
      "slot-range",
      "Bits",
      SLOT_SPLIT,
    ),
  "recovery-flag-2": () =>
    forgedCase(
      { ...first, hasRecovery: 2n },
      "recovery-flag",
      "Bool",
      FLAG_CHECK,
    ),
  "recovery-flag-r-minus-1": () =>
    forgedCase(
      { ...first, hasRecovery: R - 1n },
      "recovery-flag",
      "Bool",
      FLAG_CHECK,
    ),
};

describe("KeystoreRegister", () => {
  let real: Tester;

  beforeAll(async () => {
    real = await tester("real", {
      file: CIRCUIT.file,
      template: CIRCUIT.template,
    });
  }, LONG);

  it("publishes the 6 statement words in order as the first wires and nothing else", async () => {
    expectWordOrder(real, WORDS);
    const main = fs.readFileSync(
      path.join(CIRCUITS, "main", "keystore_register.circom"),
      "utf8",
    );
    expect(main).toBe(
      '// SPDX-License-Identifier: Apache-2.0\npragma circom 2.2.3;\n\ninclude "../keystore_register.circom";\n\ncomponent main = KeystoreRegister();\n',
    );
  });

  for (const seed of SEEDS) {
    it(
      `accepts the vector ${seed} and returns its public words, as the model does`,
      async () => {
        const record = vector("keystore_register", seed, "key");
        const r = registration(record);
        expect(register(r).publicWords).toEqual(words(record.public));
        expect(await statement(real, registerInput(r), CIRCUIT.words)).toEqual(
          words(record.public),
        );
      },
      LONG,
    );
  }

  it(
    "matches the model on edge values",
    async () => {
      const offCurve: Point = [1n, 1n];
      const edges: Registration[] = [
        { ...first, slot: 0n },
        { ...first, slot: SLOT_LIMIT - 1n },
        { ...first, hasRecovery: 0n },
        { ...first, accSecret: 0n },
        { ...first, accSecret: R - 1n },
        { ...first, spendKey: [0n, 0n], recoveryKey: [0n, 0n] },
        { ...first, spendKey: IDENTITY, recoveryKey: offCurve },
        { ...first, spendKey: [R - 1n, R - 1n], recoveryKey: G },
        { ...first, spendKey: first.recoveryKey, recoveryKey: first.spendKey },
        { ...first, path: first.path.map(() => 0n) },
        { ...first, path: first.path.map(() => R - 1n) },
      ];
      for (const r of edges) {
        expect(await statement(real, registerInput(r), CIRCUIT.words)).toEqual(
          register(r).publicWords,
        );
      }
      expect(register(edges[2]).publicWords[5]).toBe(0n);
      expect(register(edges[8]).publicWords[4]).not.toBe(
        register(first).publicWords[5],
      );
    },
    LONG,
  );

  it(
    "proves the empty root as old_root when the path is the empty tree's",
    async () => {
      for (const slot of [0n, 777n, SLOT_LIMIT - 1n]) {
        const r = { ...first, slot, path: emptyPath() };
        const out = await statement(real, registerInput(r), CIRCUIT.words);
        expect(out[1]).toBe(EMPTY_ROOT);
        expect(out).toEqual(register(r).publicWords);
      }
    },
    LONG,
  );

  it("derives each word as the statement says", () => {
    const [slot, oldRoot, newRoot, newLeaf, spend, recovery] =
      register(first).publicWords;
    const account = accountId(first.slot, first.accSecret);
    expect(slot).toBe(first.slot);
    expect(spend).toBe(keyCommit(account, first.spendKey));
    expect(recovery).toBe(recoveryCommit(account, first.recoveryKey));
    expect(newLeaf).toBe(leafHash([account, 1n, spend, recovery, 0n, 0n]));
    expect(oldRoot).toBe(sparseRoot(0n, first.slot, first.path));
    expect(newRoot).toBe(sparseRoot(newLeaf, first.slot, first.path));
    expect(keyCommit(account, first.spendKey)).not.toBe(
      recoveryCommit(account, first.spendKey),
    );
  });

  it(
    "pins every public word",
    async () => {
      const words6 = register(first).publicWords;
      for (const [i, name] of WORDS.entries())
        await forge(real, honest, { [`main.${name}`]: words6[i] + 1n });
      expect(await accepts(real, honest, { "main.old_root": words6[1] })).toBe(
        true,
      );
    },
    LONG,
  );

  it(
    "refuses a slot outside 20 bits and a recovery flag that is not a bit",
    async () => {
      for (const slot of [
        SLOT_LIMIT,
        SLOT_LIMIT + first.slot,
        1n << 64n,
        R - 1n,
      ]) {
        await expectRefusal(
          CIRCUIT,
          real,
          forgedCase({ ...first, slot }, "slot-range", "Bits", SLOT_SPLIT),
        );
      }
      for (const hasRecovery of [2n, R - 1n, (R + 1n) / 2n]) {
        await expectRefusal(
          CIRCUIT,
          real,
          forgedCase(
            { ...first, hasRecovery },
            "recovery-flag",
            "Bool",
            FLAG_CHECK,
          ),
        );
      }
    },
    LONG,
  );

  for (const { file, record } of faultVectors("keystore_register")) {
    it(
      `fault vector ${file}: ${String(record.expect)}`,
      async () => {
        const r = registration(record);
        if (record.expect === "refused") {
          expect(() => register(r)).toThrow(Refused);
          await expectRefusal(CIRCUIT, real, {
            input: registerInput(r),
            honest,
            publicWords: [],
            refusedIn: "Bits",
            refusedAt: SLOT_SPLIT,
          });
          expect(register(r, new Set(["slot-range"])).publicWords).toEqual(
            words(record.public),
          );
          return;
        }
        expect(register(r).publicWords).toEqual(words(record.public));
        expect(await statement(real, registerInput(r), CIRCUIT.words)).toEqual(
          words(record.public),
        );
      },
      LONG,
    );
  }

  it("has the three register faults of the vector set", () => {
    expect(faultVectors("keystore_register").map((v) => v.file)).toEqual([
      "055-keystore_register-the-same-slot-as-slot-2-20.json",
      "056-keystore_register-one-wrong-sibling-in-the-path.json",
      "057-keystore_register-a-slot-that-is-already-taken.json",
    ]);
  });

  it(
    "proves another old root for a wrong sibling and for a slot that is already taken",
    async () => {
      const [, emptyAt, afterFirst, firstLeaf] = register(first).publicWords;
      const sibling = register({
        ...first,
        path: [first.path[0] + 1n, ...first.path.slice(1)],
      }).publicWords;
      expect(sibling[1]).not.toBe(emptyAt);
      expect(sibling.slice(3)).toEqual(register(first).publicWords.slice(3));

      const second = { ...first, accSecret: first.accSecret + 1n };
      const again = await statement(real, registerInput(second), CIRCUIT.words);
      expect(again).toEqual(register(second).publicWords);
      expect(afterFirst).toBe(sparseRoot(firstLeaf, first.slot, first.path));
      expect(again[1]).toBe(emptyAt);
      expect(again[1]).not.toBe(afterFirst);
      await forge(real, registerInput(second), { "main.old_root": afterFirst });
    },
    LONG,
  );
});

describe("constraint budget at O2: keystore_register", () => {
  for (const b of budgets.templates) {
    it(
      `${b.template} is ${b.nonlinear} + ${b.linear}, under the ceiling ${b.ceiling}, and that system accepts the first vector`,
      async () => {
        const t = await tester("count", {
          file: CIRCUIT.file,
          template: b.template,
          opt: 2,
        });
        expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
        expect(b.nonlinear + b.linear).toBeLessThanOrEqual(b.ceiling);
        expect(b.public_words).toBe(CIRCUIT.words);
        expect(await statement(t, honest, CIRCUIT.words)).toEqual(
          register(first).publicWords,
        );
      },
      LONG,
    );
  }
});

describe("planted faults: keystore_register", () => {
  const faults = loadFaults("keystore_register");
  let real: Tester;

  beforeAll(async () => {
    real = await tester("real", {
      file: CIRCUIT.file,
      template: CIRCUIT.template,
    });
  }, LONG);

  it(
    "lets a planted fault through for its own cases only",
    async () => {
      const fault = (id: string) => faults.filter((f) => f.id === id)[0];
      for (const [id, name] of [
        ["slot-range", "recovery-flag-2"],
        ["recovery-flag", "slot-plus-2-20"],
      ]) {
        await expect(
          checkCase(CIRCUIT, real, fault(id), CASES[name]()),
          `${id} accepts ${name}`,
        ).rejects.toThrow(/Assert Failed/);
      }
    },
    LONG,
  );

  it("uses every forged case", () => {
    const used = new Set(
      faults.flatMap((f) => [...(f.cases ?? []), ...(f.refuses ?? [])]),
    );
    expect(Object.keys(CASES).filter((name) => !used.has(name))).toEqual([]);
  });

  for (const fault of faults) {
    for (const name of fault.cases ?? []) {
      it(
        `${fault.id}: ${name}`,
        () => checkCase(CIRCUIT, real, fault, CASES[name]()),
        LONG,
      );
    }
    if (fault.forged !== undefined)
      it(fault.id, () => checkWires(CIRCUIT, fault, honest), LONG);
  }
});
