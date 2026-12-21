// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/field.json";
import {
  accepts,
  type Fault,
  forge,
  fromBits,
  mod,
  N,
  PKG,
  plantedFaults,
  R,
  symbols,
  type Tester,
  tester,
  toBits,
  valuesOf,
} from "./harness";
import * as model from "./model/field";

const FILE = "lib/field";
const TWO = 2n;
const MINUS_ONE = R - 1n;
const NOT_BOOLEAN = [TWO, MINUS_ONE];
const pow2 = (n: number): bigint => 1n << BigInt(n);
const LARGEST_ALIASED = pow2(255) - R - 1n;

function make(
  name: string,
  template: string,
  params: (number | bigint)[] = [],
): Promise<Tester> {
  return tester(name, { file: FILE, template, params });
}

/** Deterministic field elements: four words of a 64-bit linear congruential stream per value. */
function stream(seed: bigint): () => bigint {
  let state = seed;
  const word = (): bigint => {
    state =
      (state * 6364136223846793005n + 1442695040888963407n) & (pow2(64) - 1n);
    return state;
  };
  return () =>
    mod(word() | (word() << 64n) | (word() << 128n) | (word() << 192n));
}

function bitNames(
  prefix: string,
  bits: readonly bigint[],
): { [symbol: string]: bigint } {
  return Object.fromEntries(bits.map((b, i) => [`${prefix}[${i}]`, b]));
}

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template}(${b.params.join(", ")}) costs ${b.nonlinear} + ${b.linear}`, async () => {
      const params: string[] = b.params;
      const t = await tester("budget", {
        file: FILE,
        template: b.template,
        params: params.map(BigInt),
        opt: 2,
      });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }

  it("follows the budget formulas", () => {
    for (const b of budgets.templates) {
      const params: string[] = b.params;
      const first = Number(params[0]);
      const total = b.nonlinear + b.linear;
      if (b.template === "Bits" || b.template === "Range")
        expect(total).toBe(first);
      if (b.template === "GreaterEq") expect(total).toBe(first + 1);
    }
  });
});

describe("Bool", () => {
  let bool: Tester;
  beforeAll(async () => {
    bool = await make("bool", "Bool");
  });

  it("accepts 0 and 1 and nothing else", async () => {
    await bool.expectPass({ in: 0n });
    await bool.expectPass({ in: 1n });
    for (const v of [TWO, MINUS_ONE, pow2(128), (R + 1n) / 2n])
      await bool.expectFail({ in: v });
  });

  it("refuses a forged 2 and r - 1", async () => {
    for (const honest of [0n, 1n]) {
      for (const v of NOT_BOOLEAN)
        await forge(bool, { in: honest }, { "main.in": v });
    }
  });
});

describe("Bits", () => {
  const widths = [1, 8, 64, 128, 254];
  const testers = new Map<number, Tester>();
  beforeAll(async () => {
    for (const n of widths) testers.set(n, await make("bits", "Bits", [n]));
  });
  const bits = (n: number): Tester => {
    const t = testers.get(n);
    if (!t) throw new Error(`no Bits(${n}) tester`);
    return t;
  };

  it("returns the little-endian split at edge and random values", async () => {
    const next = stream(11n);
    for (const n of widths) {
      const edge = [
        0n,
        1n,
        pow2(n) - 1n,
        pow2(n - 1),
        pow2(n) - 2n,
        (pow2(n) - 1n) / 3n,
      ];
      const random = Array.from({ length: 4 }, () => next() & (pow2(n) - 1n));
      for (const x of [...edge, ...random]) {
        const expected = model.split(x, n);
        if (!expected)
          throw new Error(`the model has no ${n}-bit split of ${x}`);
        await bits(n).expectPass({ in: x }, { out: expected });
      }
    }
  });

  it("has no witness for a value of more than N bits", async () => {
    for (const n of widths) {
      for (const x of [pow2(n), pow2(n) + 1n, MINUS_ONE, R - 2n]) {
        expect(model.split(x, n)).toBeUndefined();
        await bits(n).expectFail({ in: x });
      }
    }
  });

  it("refuses every bit forged to 2 and to r - 1 with the sum kept", async () => {
    for (const n of [8, 254]) {
      const x = (pow2(n) - 1n) / 3n;
      const honest = toBits(x, n);
      for (let i = 0; i < n; i++) {
        for (const v of NOT_BOOLEAN) {
          await forge(
            bits(n),
            { in: x },
            {
              [`main.out[${i}]`]: v,
              "main.in": mod(x + (v - honest[i]) * pow2(i)),
            },
          );
        }
      }
    }
  });

  it("refuses a flipped bit and a carry moved between neighbours", async () => {
    const x = 0b0101n;
    await forge(bits(8), { in: x }, { "main.out[3]": 1n });
    await forge(bits(8), { in: x }, { "main.out[0]": 0n });
    await forge(bits(8), { in: x }, { "main.out[1]": 2n, "main.out[2]": 0n });
    await forge(bits(8), { in: x }, { "main.out[0]": -1, "main.out[1]": 1n });
  });

  it("is unique at 254 bits: x + r never fits and no other split passes", async () => {
    expect(R > pow2(254)).toBe(true);
    for (const x of [0n, 1n, pow2(253), pow2(254) - 1n, R - pow2(254)]) {
      expect(model.split(x + R, 254)).toBeUndefined();
      await bits(254).expectPass({ in: x }, { out: toBits(x, 254) });
      const wrapped = toBits((x + R) & (pow2(254) - 1n), 254);
      await forge(bits(254), { in: x }, bitNames("main.out", wrapped));
    }
  });

  it("does not compile at 255 bits", async () => {
    await expect(make("bits", "Bits", [255])).rejects.toThrow(
      /False assert reached/,
    );
    await expect(make("range", "Range", [255])).rejects.toThrow(
      /False assert reached/,
    );
  });
});

describe("Range", () => {
  const widths = [8, 64, 128];
  const testers = new Map<number, Tester>();
  beforeAll(async () => {
    for (const n of widths) testers.set(n, await make("range", "Range", [n]));
  });
  const range = (n: number): Tester => {
    const t = testers.get(n);
    if (!t) throw new Error(`no Range(${n}) tester`);
    return t;
  };

  it("accepts every value below 2^N at the edges and refuses the first value above", async () => {
    for (const n of widths) {
      for (const x of [0n, 1n, pow2(n - 1), pow2(n) - 1n])
        await range(n).expectPass({ in: x });
      for (const x of [pow2(n), pow2(n) + 1n, MINUS_ONE, R - pow2(n)])
        await range(n).expectFail({ in: x });
    }
  });

  it("refuses a forged 2^N and r - 1, alone and with a bit bent to carry it", async () => {
    for (const n of widths) {
      await forge(range(n), { in: pow2(n) - 1n }, { "main.in": pow2(n) });
      await forge(range(n), { in: pow2(n) - 1n }, { "main.in": MINUS_ONE });
      await forge(
        range(n),
        { in: pow2(n - 1) },
        { "main.in": pow2(n), [`main.split.out[${n - 1}]`]: TWO },
      );
      await forge(
        range(n),
        { in: 0n },
        { "main.in": MINUS_ONE, "main.split.out[0]": MINUS_ONE },
      );
    }
  });
});

describe("BitsLeConst", () => {
  it("agrees with the integer comparison for every 4-bit constant and input", async () => {
    for (let c = 0n; c < 16n; c++) {
      const le = await make("le", "BitsLeConst", [4, c]);
      for (let x = 0n; x < 16n; x++) {
        const input = { in: toBits(x, 4) };
        if (model.leConst(input.in, c)) await le.expectPass(input);
        else await le.expectFail(input);
      }
    }
  });

  it("agrees with the integer comparison for mixed 9-bit constants", async () => {
    for (const c of [
      0b101100110n,
      0b100000000n,
      0b011111111n,
      0b110011001n,
      0b111111110n,
    ]) {
      const le = await make("le", "BitsLeConst", [9, c]);
      for (let x = 0n; x < 512n; x++) {
        const input = { in: toBits(x, 9) };
        if (x <= c) await le.expectPass(input);
        else await le.expectFail(input);
      }
    }
  });

  it("bounds 255 bits by r - 1 at every bit position", async () => {
    const top = R - 1n;
    const le = await make("le", "BitsLeConst", [255, top]);
    for (const x of [
      0n,
      1n,
      top,
      top - 1n,
      pow2(254),
      pow2(254) - 1n,
      LARGEST_ALIASED,
    ])
      await le.expectPass({ in: toBits(x, 255) });
    for (const x of [R, R + 1n, pow2(255) - 1n, R + LARGEST_ALIASED])
      await le.expectFail({ in: toBits(x, 255) });
    for (let i = 0; i < 255; i++) {
      if ((top >> BigInt(i)) & 1n) {
        const below = (top & ~pow2(i)) | (pow2(i) - 1n);
        expect(below < top).toBe(true);
        await le.expectPass({ in: toBits(below, 255) });
      } else {
        const above = top | pow2(i);
        expect(above > top).toBe(true);
        await le.expectFail({ in: toBits(above, 255) });
      }
    }
  });

  it("leaves the booleans to its caller: a non-boolean entry can hide a larger sum", async () => {
    const le = await make("le", "BitsLeConst", [4, 10]);
    await le.expectFail({ in: toBits(12n, 4) });
    await le.expectPass({ in: [0n, 0n, 0n, TWO] });
  });

  it("reads -1 as r - 1 and refuses a constant wider than N bits", async () => {
    const le = await make("le", "BitsLeConst", [255, -1n]);
    await le.expectPass({ in: toBits(R - 1n, 255) });
    await le.expectFail({ in: toBits(R, 255) });
    await expect(make("le", "BitsLeConst", [4, 16])).rejects.toThrow(
      /False assert reached/,
    );
    await expect(make("le", "BitsLeConst", [256, 0])).rejects.toThrow(
      /False assert reached/,
    );
  });
});

describe("CanonicalBits255", () => {
  let canonical: Tester;
  beforeAll(async () => {
    canonical = await make("canonical", "CanonicalBits255");
  });
  const aliased = [
    0n,
    1n,
    2n,
    3n,
    5n,
    pow2(128) - 1n,
    LARGEST_ALIASED - 1n,
    LARGEST_ALIASED,
  ];

  it("returns the bits of the representative below r", async () => {
    const next = stream(23n);
    const edge = [
      0n,
      1n,
      2n,
      R - 1n,
      R - 2n,
      pow2(254),
      pow2(254) - 1n,
      pow2(128) - 1n,
      LARGEST_ALIASED,
      LARGEST_ALIASED + 1n,
    ];
    for (const x of [...edge, next(), next(), next(), next()]) {
      await canonical.expectPass({ in: x }, { out: model.canonicalBits(x) });
    }
  });

  it("refuses the bits of x + r for small x and for the largest aliased x", async () => {
    for (const x of aliased) {
      const alias = model.aliasBits(x);
      expect(alias).toBeDefined();
      expect(mod(fromBits(alias ?? []))).toBe(x);
      await forge(canonical, { in: x }, bitNames("main.out", alias ?? []));
    }
  });

  it("has exactly the aliases below 2^255 - r to refuse", () => {
    expect(model.aliasBits(LARGEST_ALIASED)).toEqual(
      toBits(pow2(255) - 1n, 255),
    );
    expect(model.aliasBits(LARGEST_ALIASED + 1n)).toBeUndefined();
    expect(2n * R > pow2(255)).toBe(true);
  });

  it("refuses every bit forged to 2 and to r - 1 with the sum kept", async () => {
    for (const x of [(pow2(254) - 1n) / 3n, 5n]) {
      const honest = model.canonicalBits(x);
      for (let i = 0; i < 255; i++) {
        for (const v of NOT_BOOLEAN) {
          await forge(
            canonical,
            { in: x },
            {
              [`main.out[${i}]`]: v,
              "main.in": mod(x + (v - honest[i]) * pow2(i)),
            },
          );
        }
      }
    }
  });

  it("refuses a flipped bit", async () => {
    for (const i of [0, 1, 31, 32, 127, 253, 254]) {
      const honest = model.canonicalBits(77n);
      await forge(
        canonical,
        { in: 77n },
        { [`main.out[${i}]`]: 1n - honest[i] },
      );
    }
  });
});

describe("NonZero", () => {
  let nonZero: Tester;
  beforeAll(async () => {
    nonZero = await make("nonzero", "NonZero");
  });

  it("accepts every value but 0", async () => {
    for (const x of [1n, 2n, MINUS_ONE, pow2(128) - 1n, (R + 1n) / 2n])
      await nonZero.expectPass({ in: x });
    await nonZero.expectFail({ in: 0n });
  });

  it("refuses a forged inverse and a forged 0", async () => {
    const input = { in: 5n };
    await forge(nonZero, input, { "main.inv": 0n });
    await forge(nonZero, input, { "main.inv": model.inverse(5n) + 1n });
    await forge(nonZero, input, { "main.in": 0n });
    for (const inv of [0n, 1n, MINUS_ONE, model.inverse(5n)])
      await forge(nonZero, input, { "main.in": 0n, "main.inv": inv });
    expect(
      await accepts(nonZero, input, {
        "main.in": 7n,
        "main.inv": model.inverse(7n),
      }),
    ).toBe(true);
  });
});

describe("IsZero", () => {
  let isZero: Tester;
  beforeAll(async () => {
    isZero = await make("iszero", "IsZero");
  });

  it("returns 1 at 0 and 0 elsewhere", async () => {
    for (const x of [0n, 1n, 2n, MINUS_ONE, pow2(128) - 1n, pow2(254)]) {
      await isZero.expectPass({ in: x }, { out: model.isZero(x) });
    }
  });

  it("refuses a forged answer for a non-zero input", async () => {
    for (const x of [3n, MINUS_ONE]) {
      const input = { in: x };
      await forge(isZero, input, { "main.out": 1n });
      await forge(isZero, input, { "main.inv": 0n });
      await forge(isZero, input, { "main.inv": 0n, "main.out": 1n });
      await forge(isZero, input, {
        "main.inv": model.inverse(x) + 1n,
        "main.out": mod(-x),
      });
      for (const v of NOT_BOOLEAN)
        await forge(isZero, input, {
          "main.out": v,
          "main.inv": mod((1n - v) * model.inverse(x)),
        });
    }
  });

  it("refuses a forged answer for 0, whatever the inverse hint", async () => {
    const input = { in: 0n };
    for (const inv of [0n, 1n, 5n, MINUS_ONE]) {
      expect(await accepts(isZero, input, { "main.inv": inv })).toBe(true);
      for (const out of [0n, TWO, MINUS_ONE])
        await forge(isZero, input, { "main.inv": inv, "main.out": out });
    }
  });
});

describe("IsEqual", () => {
  let isEqual: Tester;
  beforeAll(async () => {
    isEqual = await make("isequal", "IsEqual");
  });

  it("returns 1 for equal values and 0 otherwise", async () => {
    const values = [0n, 1n, MINUS_ONE, pow2(128) - 1n];
    for (const a of values) {
      for (const b of values)
        await isEqual.expectPass({ a, b }, { out: model.isEqual(a, b) });
    }
    await isEqual.expectPass({ a: 5n, b: 5n + R }, { out: 1n });
  });

  it("refuses a forged answer", async () => {
    const differ = { a: 1n, b: 2n };
    await forge(isEqual, differ, { "main.out": 1n });
    await forge(isEqual, differ, { "main.diff.inv": 0n, "main.out": 1n });
    for (const v of NOT_BOOLEAN)
      await forge(isEqual, differ, {
        "main.out": v,
        "main.diff.inv": mod(v - 1n),
      });
    const same = { a: 9n, b: 9n };
    await forge(isEqual, same, { "main.out": 0n });
    await forge(isEqual, same, { "main.diff.inv": 4n, "main.out": 0n });
    expect(await accepts(isEqual, same, { "main.diff.inv": 4n })).toBe(true);
  });
});

describe("Mux", () => {
  let mux: Tester;
  beforeAll(async () => {
    mux = await make("mux", "Mux");
  });

  it("selects a at 0 and b at 1", async () => {
    const values = [0n, 1n, MINUS_ONE, pow2(128) - 1n];
    for (const s of [0n, 1n]) {
      for (const a of values) {
        for (const b of values)
          await mux.expectPass({ s, a, b }, { out: model.mux(s, a, b) });
      }
    }
  });

  it("refuses a forged output", async () => {
    await forge(mux, { s: 0n, a: 3n, b: 4n }, { "main.out": 4n });
    await forge(mux, { s: 1n, a: 3n, b: 4n }, { "main.out": 3n });
  });

  it("leaves the selector to its caller: a non-boolean s is accepted with the matching output", async () => {
    const input = { s: 1n, a: 3n, b: 10n };
    for (const v of NOT_BOOLEAN)
      expect(
        await accepts(mux, input, {
          "main.s": v,
          "main.out": model.mux(v, 3n, 10n),
        }),
      ).toBe(true);
  });
});

describe("GreaterEq", () => {
  const widths = [1, 64, 66, 252];
  const testers = new Map<number, Tester>();
  beforeAll(async () => {
    for (const n of widths) testers.set(n, await make("ge", "GreaterEq", [n]));
  });
  const ge = (n: number): Tester => {
    const t = testers.get(n);
    if (!t) throw new Error(`no GreaterEq(${n}) tester`);
    return t;
  };

  it("compares equal, adjacent and extreme values", async () => {
    for (const n of widths) {
      const max = pow2(n) - 1n;
      const mid = pow2(n - 1);
      const pairs: [bigint, bigint][] = [
        [0n, 0n],
        [1n, 1n],
        [mid, mid],
        [max, max],
        [1n, 0n],
        [0n, 1n],
        [mid, mid - 1n],
        [mid - 1n, mid],
        [max, max - 1n],
        [max - 1n, max],
        [max, 0n],
        [0n, max],
      ];
      for (const [a, b] of pairs)
        await ge(n).expectPass({ a, b }, { out: model.greaterEq(a, b) });
    }
  });

  it("agrees with the integer comparison on random 64-bit and 66-bit pairs", async () => {
    const next = stream(37n);
    for (const n of [64, 66]) {
      for (let k = 0; k < 16; k++) {
        const a = next() & (pow2(n) - 1n);
        const b = k % 4 === 0 ? a : next() & (pow2(n) - 1n);
        await ge(n).expectPass({ a, b }, { out: model.greaterEq(a, b) });
      }
    }
  });

  it("refuses a forged answer and every bit forged to 2 and to r - 1 with the sum kept", async () => {
    for (const n of [64, 66]) {
      const splitIn = symbols(ge(n)).filter((s) =>
        /^main\.Bits_\d+_\d+\.in$/.test(s),
      );
      expect(splitIn).toHaveLength(1);
      for (const [a, b] of [
        [1n, 2n],
        [2n, 1n],
        [7n, 7n],
      ]) {
        const input = { a, b };
        await forge(ge(n), input, { "main.out": 1n - model.greaterEq(a, b) });
        const shifted = a - b + pow2(n);
        const honest = toBits(shifted, n + 1);
        for (let i = 0; i <= n; i++) {
          for (const v of NOT_BOOLEAN) {
            const moved = (v - honest[i]) * pow2(i);
            await forge(ge(n), input, {
              [`main.bit[${i}]`]: v,
              [splitIn[0]]: mod(shifted + moved),
              "main.a": mod(a + moved),
            });
          }
        }
      }
    }
  });

  it("refuses a top bit claimed against the lower bits", async () => {
    await forge(
      ge(64),
      { a: 1n, b: 2n },
      { "main.bit[64]": 1n, "main.bit[63]": MINUS_ONE },
    );
    await forge(
      ge(64),
      { a: 2n, b: 1n },
      { "main.bit[64]": 0n, "main.bit[63]": 1n, "main.bit[62]": TWO },
    );
  });

  it("compares differences, so an input above 2^N has no witness or a wrong answer: callers range-check first", async () => {
    await ge(64).expectFail({ a: pow2(64), b: 0n });
    await ge(64).expectFail({ a: 0n, b: pow2(64) + 1n });
    await ge(64).expectPass({ a: MINUS_ONE, b: 0n }, { out: 0n });
  });

  it("does not compile above 252 bits", async () => {
    await expect(make("ge", "GreaterEq", [253])).rejects.toThrow(
      /False assert reached/,
    );
  });
});

describe("ScalarBits", () => {
  let scalarBits: Tester;
  beforeAll(async () => {
    scalarBits = await make("scalarbits", "ScalarBits");
  });
  const zeroScalarWord = N - pow2(251) - 1n;

  it("copies a boolean word at edge and random values", async () => {
    const next = stream(41n);
    expect(mod(pow2(251) + 1n + zeroScalarWord, N)).toBe(0n);
    for (const u of [
      0n,
      3n,
      3n + N,
      pow2(252) - 1n,
      zeroScalarWord,
      next() & (pow2(252) - 1n),
    ]) {
      const word = toBits(u, 252);
      await scalarBits.expectPass({ in: word }, { out: word });
    }
  });

  it("has no witness for a word with a non-boolean entry", async () => {
    for (const v of NOT_BOOLEAN) {
      const word = toBits(5n, 252);
      word[100] = v;
      await scalarBits.expectFail({ in: word });
    }
  });

  it("refuses every bit forged to 2 and to r - 1", async () => {
    const word = toBits((pow2(252) - 1n) / 3n, 252);
    for (let i = 0; i < 252; i++) {
      for (const v of NOT_BOOLEAN)
        await forge(scalarBits, { in: word }, { [`main.in[${i}]`]: v });
    }
  });

  it("refuses an output that differs from its input", async () => {
    const word = toBits(5n, 252);
    await forge(
      scalarBits,
      { in: word },
      { "main.out[0]": 0n, "main.in[0]": 1n },
    );
    await forge(
      scalarBits,
      { in: word },
      { "main.out[1]": 1n, "main.in[1]": 0n },
    );
  });
});

describe("witness layout", () => {
  it("gives every signal the value the unoptimised system has, so forged names mean the same wires", async () => {
    const cases: [
      string,
      (number | bigint)[],
      { [signal: string]: bigint | bigint[] },
    ][] = [
      ["CanonicalBits255", [], { in: LARGEST_ALIASED }],
      ["GreaterEq", [64], { a: 5n, b: 9n }],
      ["BitsLeConst", [255, R - 1n], { in: toBits(R - 2n, 255) }],
      ["Range", [64], { in: pow2(63) + 1n }],
      ["IsEqual", [], { a: 4n, b: 4n }],
    ];
    for (const [template, params, input] of cases) {
      const plain = await tester("layout", {
        file: FILE,
        template,
        params,
        opt: 0,
      });
      const truth = valuesOf(plain, await plain.calculateWitness(input));
      expect(truth.size).toBe(symbols(plain).length);
      for (const opt of [1, 2] as const) {
        const t = await tester("layout", { file: FILE, template, params, opt });
        for (const [name, value] of valuesOf(
          t,
          await t.calculateWitness(input),
        )) {
          expect(value, `${template} O${opt} ${name}`).toBe(truth.get(name));
        }
      }
    }
  });
});

describe("planted fault data", () => {
  const faults = JSON.parse(
    fs.readFileSync(path.join(PKG, "test", "faults", "field.json"), "utf8"),
  ) as Fault[];
  const forgedBits = (id: string): bigint[] => {
    const fault = faults.find((f) => f.id === id);
    if (!fault) throw new Error(`no fault ${id}`);
    return Array.from({ length: 255 }, (_, i) =>
      BigInt(fault.forged[`main.out[${i}]`]),
    );
  };

  it("forges the bits of x + r in the canonical faults", () => {
    expect(forgedBits("canonical-le-zero")).toEqual(model.aliasBits(0n));
    expect(forgedBits("canonical-le-top")).toEqual(
      model.aliasBits(LARGEST_ALIASED),
    );
    expect(faults.find((f) => f.id === "canonical-le-top")?.input.in).toBe(
      LARGEST_ALIASED.toString(),
    );
  });

  it("feeds the bits of r - 1 to the field-order fault", () => {
    const fault = faults.find((f) => f.id === "le-const-field-order");
    expect(fault?.input.in).toEqual(toBits(R - 1n, 255).map(String));
  });
});

plantedFaults("field");
