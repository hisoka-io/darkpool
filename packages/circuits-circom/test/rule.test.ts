// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/rule.json";
import {
  accepts,
  checkFault,
  forge,
  PKG,
  R,
  type Tester,
  tester,
} from "./harness";
import {
  KIND_TIMELOCK,
  timelock,
  timelockOpen,
  timelockWords,
  TWO_64,
} from "./model/rule";
import {
  type Case,
  obj,
  type Planted,
  refusedIn,
  runPlanted,
  type Signals,
  signals,
  words,
} from "./rule_cases";

const FILE = "lib/rule";
const LONG = 600_000;
const NOW = 1900000000n;
const HOUR = 3600n;
const ROOT_TIME = NOW - HOUR;
const MAX = TWO_64 - 1n;

const VECTORS = obj(
  JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "vectors", "rule.json"), "utf8"),
  ),
);
const str = (ws: readonly bigint[]): string[] => ws.map(String);
const wordsInput = (ws: readonly bigint[]): Signals => ({
  rule_words: str(ws),
});
const openInput = (
  ws: readonly bigint[],
  now: bigint,
  rootTime: bigint,
): Signals => ({
  rule_words: str(ws),
  now: now.toString(),
  root_time: rootTime.toString(),
});
const stray = (i: number, w: bigint = 1n): bigint[] =>
  timelock(0n, HOUR).map((x, j) => (j === i ? w : x));

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(
      `${b.template}(${b.params.join(", ")}) costs ${b.nonlinear} + ${b.linear}`,
      async () => {
        const t = await tester("budget", {
          file: FILE,
          template: b.template,
          params: b.params.map(BigInt),
          opt: 2,
        });
        expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
      },
      LONG,
    );
  }
});

describe("RuleHash", () => {
  const hashes = (Array.isArray(VECTORS.hash) ? VECTORS.hash : []).map(obj);

  it("has model vectors for three kinds, with every word position distinct in one of them", () => {
    expect(new Set(hashes.map((h) => h.kind))).toEqual(new Set([1, 2, 8]));
    expect(hashes.some((h) => new Set(words(h.words)).size === 8)).toBe(true);
  });

  for (const [i, h] of hashes.entries()) {
    it(
      `matches the model on vector ${i} (kind ${String(h.kind)})`,
      async () => {
        const t = await tester("hash", {
          file: FILE,
          template: "RuleHash",
          params: [BigInt(Number(h.kind))],
        });
        await t.expectPass(
          { rule_words: words(h.words).map(BigInt) },
          { out: BigInt(String(h.out)) },
        );
      },
      LONG,
    );
  }

  it("gives one kind one hash: the same words under kinds 1 and 2 differ, and neither is 0", () => {
    const zero = hashes.filter((h) =>
      words(h.words).every((w) => BigInt(w) === 0n),
    );
    expect(zero.map((h) => h.kind)).toEqual([1, 2]);
    expect(zero[0].out).not.toBe(zero[1].out);
    expect(zero.map((h) => BigInt(String(h.out)) === 0n)).toEqual([
      false,
      false,
    ]);
  });

  it(
    "refuses a forged output and a forged word",
    async () => {
      const t = await tester("hash", {
        file: FILE,
        template: "RuleHash",
        params: [KIND_TIMELOCK],
      });
      const input = signals(wordsInput(timelock(0n, HOUR)));
      await forge(t, input, { "main.out": BigInt(String(hashes[0].out)) + 1n });
      for (let i = 0; i < 8; i++)
        await forge(t, input, { [`main.rule_words[${i}]`]: 7n });
    },
    LONG,
  );
});

describe("TimelockWords", () => {
  let t: Tester;
  const honest = signals(wordsInput(timelock(0n, HOUR)));

  beforeAll(async () => {
    t = await tester("real", { file: FILE, template: "TimelockWords" });
  }, LONG);

  const TABLE: bigint[][] = [
    timelock(0n, 0n),
    timelock(0n, HOUR),
    timelock(NOW, 0n),
    timelock(1n, 1n),
    timelock(MAX, MAX),
    timelock(TWO_64, 0n),
    timelock(0n, TWO_64),
    timelock(TWO_64 + 1n, HOUR),
    timelock(1n << 128n, 0n),
    timelock(0n, (1n << 128n) - 1n),
    timelock(R - 1n, 0n),
    timelock(0n, R - 1n),
    ...[2, 3, 4, 5, 6, 7].flatMap((i) => [
      stray(i),
      stray(i, R - 1n),
      stray(i, TWO_64),
    ]),
  ];

  it(
    "agrees with the model on every word list of the table",
    async () => {
      expect(TABLE.filter(timelockWords).length).toBe(5);
      for (const ws of TABLE) {
        if (timelockWords(ws)) {
          await t.expectPass(signals(wordsInput(ws)));
        } else {
          const stops = await refusedIn(t, wordsInput(ws));
          expect(stops[0], `words ${ws.join(",")}`).toBe(
            ws.slice(2).some((w) => w !== 0n) ? "TimelockWords" : "Bits",
          );
        }
      }
    },
    LONG,
  );

  it(
    "refuses a witness with a stray word written into it",
    async () => {
      for (let i = 2; i < 8; i++) {
        for (const w of [1n, 2n, R - 1n])
          await forge(t, honest, { [`main.rule_words[${i}]`]: w });
      }
    },
    LONG,
  );

  it(
    "refuses a witness with T_abs or delta at 2^64 and at r - 1",
    async () => {
      for (const i of [0, 1]) {
        for (const w of [TWO_64, R - 1n])
          await forge(t, honest, { [`main.rule_words[${i}]`]: w });
      }
      expect(await accepts(t, honest, { "main.rule_words[1]": HOUR })).toBe(
        true,
      );
    },
    LONG,
  );
});

describe("TimelockOpen", () => {
  let t: Tester;

  beforeAll(async () => {
    t = await tester("real", { file: FILE, template: "TimelockOpen" });
  }, LONG);

  const TABLE: [words: bigint[], now: bigint, rootTime: bigint][] = [
    [timelock(NOW, 0n), NOW, ROOT_TIME],
    [timelock(0n, HOUR), NOW, ROOT_TIME],
    [timelock(NOW, HOUR), NOW, ROOT_TIME],
    [timelock(0n, 0n), 0n, 0n],
    [timelock(NOW + 1n, 0n), NOW, ROOT_TIME],
    [timelock(0n, HOUR + 1n), NOW, ROOT_TIME],
    [timelock(0n, HOUR), NOW, ROOT_TIME + 1n],
    [timelock(0n, 1n), NOW, 0n],
    [timelock(0n, HOUR), NOW, 0n],
    [timelock(0n, 0n), NOW, 0n],
    [timelock(0n, 0n), 5n, 10n],
    [timelock(NOW, 0n), NOW, NOW + 5n],
    [timelock(0n, 1n), 5n, 10n],
    [timelock(0n, 1n), 1n, 1n],
    [timelock(0n, 1n), 2n, 1n],
    [timelock(1n, 0n), 0n, 0n],
    [timelock(MAX, 0n), MAX, 0n],
    [timelock(MAX, 0n), MAX - 1n, 0n],
    [timelock(MAX, MAX - 1n), MAX, 1n],
    [timelock(MAX, MAX), MAX, 1n],
    [timelock(0n, MAX), MAX, MAX],
    [timelock(0n, 1n), MAX, MAX],
    [timelock(0n, 1n), MAX, MAX - 1n],
    [timelock(0n, MAX), 0n, 1n],
    [timelock(0n, TWO_64), NOW, ROOT_TIME],
    [timelock(TWO_64, 0n), NOW, ROOT_TIME],
    [timelock(0n, R - 1n), NOW, ROOT_TIME],
    [timelock(R - 1n, 0n), NOW, ROOT_TIME],
    [stray(7), NOW, ROOT_TIME],
    [stray(2), NOW, ROOT_TIME],
  ];

  it(
    "agrees with the model on every row of the table",
    async () => {
      expect(
        TABLE.filter(([ws, now, rootTime]) => timelockOpen(ws, now, rootTime))
          .length,
      ).toBe(11);
      for (const [ws, now, rootTime] of TABLE) {
        const input = openInput(ws, now, rootTime);
        const label = `words ${ws.slice(0, 2).join(",")} now ${now} root time ${rootTime}`;
        if (timelockOpen(ws, now, rootTime)) {
          await t.expectPass(signals(input));
        } else {
          const stops = await refusedIn(t, input);
          expect(stops[stops.length - 1], label).toBe("TimelockOpen");
          if (timelockWords(ws)) expect(stops[0], label).toBe("TimelockOpen");
        }
      }
    },
    LONG,
  );

  it(
    "pins every flag: a witness with one flag flipped or out of {0, 1} is refused",
    async () => {
      const input = signals(openInput(timelock(NOW, HOUR), NOW, ROOT_TIME));
      const honest = {
        "main.reached.out": 1n,
        "main.no_delta.out": 0n,
        "main.no_stamp.out": 0n,
        "main.aged.out": 1n,
      };
      expect(await accepts(t, input, honest)).toBe(true);
      for (const [name, value] of Object.entries(honest)) {
        for (const forged of [1n - value, 2n, R - 1n])
          await forge(t, input, { [name]: forged });
      }
    },
    LONG,
  );

  it(
    "refuses a witness with one time moved and nothing else",
    async () => {
      const input = signals(openInput(timelock(NOW, HOUR), NOW, ROOT_TIME));
      await forge(t, input, { "main.now": NOW - 1n });
      await forge(t, input, { "main.root_time": ROOT_TIME + 1n });
      await forge(t, input, { "main.root_time": 0n });
      await forge(t, input, { "main.rule_words[0]": NOW + 1n });
      await forge(t, input, { "main.rule_words[1]": HOUR + 1n });
    },
    LONG,
  );
});

describe("planted faults: rule", () => {
  const faults: (Planted & { template: string; params?: number[] })[] =
    JSON.parse(
      fs.readFileSync(path.join(PKG, "test", "faults", "rule.json"), "utf8"),
    );
  const HONEST: { [template: string]: Signals } = {
    RuleHash: wordsInput(timelock(0n, HOUR)),
    TimelockWords: wordsInput(timelock(0n, HOUR)),
    TimelockOpen: openInput(timelock(NOW, HOUR), NOW, ROOT_TIME),
  };
  const CASES: { [name: string]: Case } = {
    early_absolute: {
      input: openInput(timelock(NOW + 1n, 0n), NOW, ROOT_TIME),
    },
    early_absolute_widest: { input: openInput(timelock(MAX, 0n), 0n, 0n) },
    early_relative: {
      input: openInput(timelock(0n, HOUR + 1n), NOW, ROOT_TIME),
    },
    young_root: { input: openInput(timelock(0n, HOUR), NOW, ROOT_TIME + 1n) },
    wrapping_sum: { input: openInput(timelock(0n, MAX), MAX, MAX) },
    unstamped_root: { input: openInput(timelock(0n, HOUR), NOW, 0n) },
    unstamped_root_widest: { input: openInput(timelock(0n, MAX), MAX, 0n) },
    negative_t_abs: {
      input: openInput(timelock(R - 1n, HOUR), NOW, ROOT_TIME),
    },
    negative_delta: { input: openInput(timelock(0n, R - 1n), NOW, ROOT_TIME) },
    stray_word: { input: openInput(stray(7), NOW, ROOT_TIME) },
  };

  it("uses every forged case", () => {
    const used = new Set(faults.flatMap((f) => f.cases ?? []));
    expect(Object.keys(CASES).filter((c) => !used.has(c))).toEqual([]);
  });

  for (const fault of faults) {
    it(
      `${fault.template}: ${fault.id}`,
      async () => {
        const { template, params, ...planted } = fault;
        if (params !== undefined) {
          if (planted.forged === undefined)
            throw new Error(`fault ${fault.id}: params need a wire fault`);
          await checkFault({
            ...planted,
            forged: planted.forged,
            file: FILE,
            template,
            params,
            input: HONEST[template],
          });
          return;
        }
        await runPlanted(
          { file: FILE, template, words: 0 },
          planted,
          HONEST[template],
          (name) => CASES[name],
        );
      },
      LONG,
    );
  }
});
