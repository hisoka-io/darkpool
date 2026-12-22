// SPDX-License-Identifier: Apache-2.0
// Shared by the deposit, withdraw and transfer tests: one suite over the stored vectors, the forged inputs of
// vectors/entry.json and the planted faults of an entry circuit.
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  accepts,
  checkFault,
  type Edit,
  forge,
  PKG,
  type Tester,
  tester,
} from "./harness";
import {
  type Case,
  type Planted,
  refusedIn,
  runPlanted,
  signals,
  statement,
  wires,
} from "./rule_cases";
import {
  obj,
  type Obj,
  publicOf,
  storedFaults,
  storedSet,
  storedVector,
  vectorInput,
} from "./vector_input";

const SEEDS = [20261221, 20261222, 20261223, 20261224, 20261225];
const LONG = 900_000;

export type Budget = {
  template: string;
  nonlinear: number;
  linear: number;
  ceiling: number;
};

export type Entry = {
  /** file under circuits/ and name of the vector folder. */
  file: string;
  template: string;
  /** statement words in order. */
  words: string[];
  /** words no constraint reads: the pool checks them against the transaction. */
  unread: string[];
  /** words an account spend binds and a key spend leaves to the pool. */
  accountOnly: string[];
  /** for each forged input, the templates the witness generator names when it stops, innermost first. */
  refusedIn: { [name: string]: string[] };
  /** for each point a rule vector breaks, the templates that refuse it, innermost first. */
  keyChecks: { [point: string]: string[] };
  /** number of stored rule and edge vectors. */
  stored: { rules: number; edges: number };
  /** forged inputs no planted fault uses, each with the reason. */
  unplanted: { [name: string]: string };
  budget: Budget;
};

/** A planted fault: a case fault of rule_cases, or wires written over the mutant's witness, with further edits. */
type EntryFault = Planted & { more?: Edit[] };

const sameShape = (find: string, replace: string): boolean =>
  find.length === replace.length &&
  [...find].every((c, i) => (c === "\n") === (replace[i] === "\n"));

export function entrySuite(entry: Entry): void {
  const circuit = {
    file: entry.file,
    template: entry.template,
    words: entry.words.length,
  };
  const forged = obj(
    obj(
      JSON.parse(
        fs.readFileSync(
          path.join(PKG, "test", "vectors", "entry.json"),
          "utf8",
        ),
      ),
    )[entry.file],
  );
  const cases = obj(forged.cases);
  const faultVectors = storedFaults(entry.file);
  const refusedVectors = [...faultVectors]
    .filter(([, v]) => v.expect === "refused")
    .map(([n]) => n);
  const acceptedVectors = [...faultVectors]
    .filter(([, v]) => v.expect === "accepted")
    .map(([n]) => n);
  const faults: EntryFault[] = JSON.parse(
    fs.readFileSync(
      path.join(PKG, "test", "faults", `${entry.file}.json`),
      "utf8",
    ),
  );

  function record(name: string): Obj {
    const found = /^\d{3}$/.test(name) ? faultVectors.get(name) : cases[name];
    if (found === undefined)
      throw new Error(`no ${entry.file} fault vector or forged case ${name}`);
    return obj(found);
  }
  const caseOf = (name: string): Case => ({
    input: vectorInput(record(name)),
    publicWords: publicOf(record(name)),
  });
  const run = (t: Tester, v: Obj, alt?: Obj): Promise<bigint[]> =>
    statement(t, vectorInput(v, alt), circuit.words);

  describe(entry.template, () => {
    let real: Tester;
    const key = storedVector(entry.file, SEEDS[0], "key");
    const account = storedVector(entry.file, SEEDS[0], "account");

    beforeAll(async () => {
      real = await tester("real", circuit);
    }, LONG);

    it(
      `costs ${entry.budget.nonlinear + entry.budget.linear} constraints at O2, at most ${entry.budget.ceiling}`,
      async () => {
        const t = await tester("budget", { ...circuit, opt: 2 });
        expect(await t.getConstraintCount()).toBe(
          entry.budget.nonlinear + entry.budget.linear,
        );
        expect(
          entry.budget.nonlinear + entry.budget.linear,
        ).toBeLessThanOrEqual(entry.budget.ceiling);
      },
      LONG,
    );

    it(`publishes the ${circuit.words} statement words in order as the first wires`, () => {
      const at = wires(real);
      expect(entry.words.map((w) => at.get(`main.${w}`))).toEqual(
        entry.words.map((_, i) => i + 1),
      );
    });

    for (const kind of ["key", "account"]) {
      for (const seed of SEEDS) {
        it(
          `accepts the ${kind} vector ${seed} and returns its public words`,
          async () => {
            const v = storedVector(entry.file, seed, kind);
            expect(await run(real, v)).toEqual(publicOf(v));
          },
          LONG,
        );
      }
    }

    it(
      "gives the same public words for the second word of every scalar",
      async () => {
        const aliased = obj(forged.aliased);
        const alt = obj(aliased.circom_alt);
        expect(Object.keys(alt).length).toBeGreaterThan(0);
        expect(vectorInput(aliased, alt)).not.toEqual(vectorInput(aliased));
        expect(await run(real, aliased)).toEqual(publicOf(aliased));
        expect(await run(real, aliased, alt)).toEqual(publicOf(aliased));
      },
      LONG,
    );

    it(
      "accepts minted notes of type 1 with the model's public words, which differ from type 0",
      async () => {
        const typed = obj(forged.typed);
        expect(await run(real, typed)).toEqual(publicOf(typed));
        expect(publicOf(typed)).not.toEqual(publicOf(key));
      },
      LONG,
    );

    it(
      `pins every public word of an account vector but ${entry.unread.join(", ")}, which no constraint reads`,
      async () => {
        const input = signals(vectorInput(account));
        for (const [i, name] of entry.words.entries()) {
          const forgedWord = { [`main.${name}`]: publicOf(account)[i] + 1n };
          if (entry.unread.includes(name))
            expect(await accepts(real, input, forgedWord)).toBe(true);
          else await forge(real, input, forgedWord);
        }
      },
      LONG,
    );

    for (const name of entry.accountOnly) {
      it(
        `leaves a key owner's ${name} to the pool`,
        async () => {
          const forgedWord = {
            [`main.${name}`]: publicOf(key)[entry.words.indexOf(name)] + 1n,
          };
          expect(
            await accepts(real, signals(vectorInput(key)), forgedWord),
          ).toBe(true);
        },
        LONG,
      );
    }

    it("names the refusing templates of every forged input and refused fault vector", () => {
      expect(
        [...refusedVectors, ...Object.keys(cases)].filter(
          (n) => entry.refusedIn[n] === undefined,
        ),
      ).toEqual([]);
    });

    for (const name of Object.keys(entry.refusedIn)) {
      it(
        `refuses ${name} (${String(record(name).fault)}) in ${entry.refusedIn[name][0]}`,
        async () => {
          expect(await refusedIn(real, caseOf(name).input)).toEqual([
            ...entry.refusedIn[name],
            entry.template,
          ]);
        },
        LONG,
      );
    }

    const rules = storedSet("rules", entry.file);
    const edges = storedSet("edges", entry.file);

    it(`has ${entry.stored.rules} rule and ${entry.stored.edges} edge vectors`, () => {
      expect({ rules: rules.size, edges: edges.size }).toEqual(entry.stored);
    });

    for (const [name, v] of rules) {
      const point = String(v.circom_rule).split(" ")[0];
      it(
        `refuses the rule vector ${name} by the check of ${point}`,
        async () => {
          expect(v.expect).toBe("refused");
          const check = entry.keyChecks[point];
          expect(check).toBeDefined();
          const identity =
            String(v.circom_rule) === `${point} is not the identity`;
          expect(await refusedIn(real, vectorInput(v))).toEqual([
            ...(identity && check[0] === "SubgroupPoint"
              ? ["NotIdentity"]
              : []),
            ...check,
            entry.template,
          ]);
        },
        LONG,
      );
    }

    for (const [name, v] of edges) {
      it(
        `accepts the edge vector ${name} with the model's public words`,
        async () => {
          expect(v.expect).toBe("accepted");
          expect(await run(real, v)).toEqual(publicOf(v));
          if (v.circom_alt !== undefined)
            expect(await run(real, v, obj(v.circom_alt))).toEqual(publicOf(v));
        },
        LONG,
      );
    }

    for (const name of acceptedVectors) {
      it(
        `accepts the fault vector ${name} (${String(record(name).fault)}) with the model's public words`,
        async () => {
          const v = record(name);
          const words = await run(real, v);
          expect(words).toEqual(publicOf(v));
          if (v.circom_alt !== undefined)
            expect(await run(real, v, obj(v.circom_alt))).toEqual(publicOf(v));
          if (v.seed !== SEEDS[0]) return;
          const honest = publicOf(key);
          const root = entry.words.indexOf("root");
          expect(words.filter((_, i) => i !== root)).toEqual(
            honest.filter((_, i) => i !== root),
          );
          expect(words[root] === honest[root]).toBe(
            !String(v.fault).includes("sibling"),
          );
        },
        LONG,
      );
    }
  });

  describe(`planted faults: ${entry.file}`, () => {
    it("uses every forged input and refused fault vector but the listed ones", () => {
      const used = new Set(faults.flatMap((f) => f.cases ?? []));
      expect(
        [...refusedVectors, ...Object.keys(cases)]
          .filter((c) => !used.has(c))
          .sort(),
      ).toEqual(Object.keys(entry.unplanted).sort());
    });

    for (const fault of faults) {
      it(
        fault.id,
        async () => {
          const honest = vectorInput(
            storedVector(entry.file, SEEDS[0], fault.owner ?? "key"),
          );
          if (fault.forged === undefined) {
            await runPlanted(circuit, fault, honest, caseOf);
            return;
          }
          if (fault.cases !== undefined || fault.append !== undefined)
            throw new Error(
              `fault ${fault.id}: a wire fault takes no cases and no append`,
            );
          const { id, target, find, replace, more } = fault;
          for (const edit of [{ target, find, replace }, ...(more ?? [])]) {
            if (!sameShape(edit.find, edit.replace))
              throw new Error(
                `fault ${id}: "replace" must be as long as "find" and break lines at the same places`,
              );
          }
          await checkFault(
            {
              id,
              target,
              find,
              replace,
              more,
              file: entry.file,
              template: entry.template,
              input: honest,
              forged: fault.forged,
            },
            { scope: "entry" },
          );
        },
        LONG,
      );
    }
  });
}
