// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/jubjub.json";
import {
  accepts,
  CIRCUITS,
  forge,
  N,
  PKG,
  plantedFaults,
  R,
  type Tester,
  tester,
  toBits,
} from "./harness";
import {
  baseTable,
  baseWires,
  D,
  edAdd,
  edMul,
  edNeg,
  fromMont,
  G,
  gatedWires,
  IDENTITY,
  inverse,
  mod,
  MONT_A,
  MONT_SCALE,
  mulWires,
  type MulTamper,
  OFFSET,
  onCurve,
  onMont,
  type Point,
  point,
  same,
  scalarWords,
  subgroupWires,
  toMont,
  VECTORS,
  type Wires,
  WORD_LIMIT,
  wordScalar,
} from "./model/jubjub";

const FILE = "lib/jubjub";
const LONG = 240_000;
const make = (name: string, template: string): Promise<Tester> =>
  tester(name, { file: FILE, template });
// ScalarMul takes a tagged point, which a main component cannot: test/fixtures/jubjub holds the mains that feed it.
const FIXTURES = path.join(PKG, "test", "fixtures", "jubjub", "circuits");
const fixture = (
  name: string,
  file: string,
  template: string,
  opt: 1 | 2 = 1,
): Promise<Tester> =>
  tester(name, {
    file,
    template,
    opt,
    root: FIXTURES,
    include: [CIRCUITS],
    dirBuild: path.join(PKG, "build", "circomkit", "jubjub", "fixtures"),
  });
/** Wires of the model's ScalarMul, renamed to the component `mul` of the fixture mains. */
const inMul = (w: Wires): { [name: string]: bigint } =>
  Object.fromEntries(
    [...w]
      .filter(([k]) => !k.startsWith("main.out"))
      .map(([k, v]) => [k.replace(/^main\./, "main.mul."), v]),
  );
const bits = (u: bigint): bigint[] => toBits(u, 252);
const pt = (p: Point): bigint[] => [p[0], p[1]];
const all = (w: Wires): { [name: string]: bigint } => Object.fromEntries(w);

/** TORSION[k] = [k]T for a point T of order 8: orders 1, 8, 4, 8, 2, 8, 4, 8. */
const TORSION = VECTORS.torsion.map(point);
const OFF_CURVE = VECTORS.off_curve.map(point);
const G_PLUS_TORSION = VECTORS.g_plus_torsion.map(point);
const SUBGROUP = VECTORS.eighth.map((e) => ({
  name: e.name,
  p: point(e.p),
  eighths: e.eighths.map(point),
}));
const G_EIGHTHS = SUBGROUP[0].eighths;
const P1 = point(VECTORS.subgroup.p1);
const ZERO_WORD = BigInt(VECTORS.zero_word);
const TOP_WORD = WORD_LIMIT - 1n;
const TABLE = baseTable();

/** The six kinds of point a key must not be, with every representative the vectors hold. */
const BAD_POINTS: [string, Point][] = [
  ...OFF_CURVE.map((p, i): [string, Point] => [`off the curve ${i}`, p]),
  ["the identity", IDENTITY],
  ["order 2", TORSION[4]],
  ["order 4", TORSION[2]],
  ["order 4, the other one", TORSION[6]],
  ...[1, 3, 5, 7].map((k): [string, Point] => [`order 8, [${k}]T`, TORSION[k]]),
  ...[4, 2, 6, 1, 3, 5, 7].map((k): [string, Point] => [
    `G + [${k}]T`,
    G_PLUS_TORSION[k],
  ]),
];

/** Every eighth a prover could try for p: p itself, the eight torsion points, the eight eighths of G, and the honest formula applied to p. */
function eighthCandidates(p: Point): Point[] {
  const out = [p, ...TORSION, ...G_EIGHTHS];
  if (onCurve(p)) out.push(edMul(inverse(8n, N), p));
  return out;
}

describe("the model against the curve file's arithmetic", () => {
  it("holds the constants of the curve file and of the generated circom", () => {
    expect(BigInt(VECTORS.r)).toBe(R);
    expect(BigInt(VECTORS.n)).toBe(N);
    expect(D).toBe(BigInt(VECTORS.d));
    expect(MONT_A).toBe(BigInt(VECTORS.mont_a));
    expect(MONT_A).toBe(40962n);
    expect(mod(MONT_SCALE * MONT_SCALE + MONT_A + 2n)).toBe(0n);
    const gen = fs.readFileSync(
      path.join(PKG, "circuits", "lib", "gen", "jubjub_tables.circom"),
      "utf8",
    );
    const constant = (name: string): bigint => {
      const m = gen.match(
        new RegExp(
          `function ${name}\\(\\) \\{\\s*return (0x[0-9a-f]+|[0-9]+);`,
        ),
      );
      if (!m) throw new Error(`no ${name} in the generated file`);
      return BigInt(m[1]);
    };
    expect(constant("jubjubD")).toBe(D);
    expect(constant("jubjubMontA")).toBe(MONT_A);
    expect(constant("jubjubMontScale")).toBe(MONT_SCALE);
  });

  it("has G of order n and the torsion points of orders 1, 8, 4, 8, 2, 8, 4, 8", () => {
    expect(onCurve(G)).toBe(true);
    expect(same(G, IDENTITY)).toBe(false);
    expect(same(edMul(N, G), IDENTITY)).toBe(true);
    const order = (p: Point): number =>
      [1, 2, 4, 8].find((k) => same(edMul(BigInt(k), p), IDENTITY)) ?? 0;
    expect(TORSION.map(order)).toEqual([1, 8, 4, 8, 2, 8, 4, 8]);
    expect(TORSION[4]).toEqual([R - 1n, 0n]);
    for (const [k, p] of G_PLUS_TORSION.entries())
      expect(same(edMul(N, p), IDENTITY)).toBe(k === 0);
    for (const p of OFF_CURVE) expect(onCurve(p)).toBe(false);
  });

  it("adds, doubles and multiplies as the curve file does", () => {
    for (const v of VECTORS.add)
      expect(edAdd(point(v.p), point(v.q)), v.name).toEqual(point(v.out));
    for (const v of VECTORS.double)
      expect(edAdd(point(v.p), point(v.p)), v.name).toEqual(point(v.out));
    for (const v of VECTORS.base) {
      expect(wordScalar(BigInt(v.u)), v.name).toBe(BigInt(v.scalar));
      expect(edMul(wordScalar(BigInt(v.u)), G), v.name).toEqual(point(v.out));
    }
    for (const v of VECTORS.mul)
      expect(edMul(wordScalar(BigInt(v.u)), point(v.p)), v.name).toEqual(
        point(v.out),
      );
  });

  it("gives every scalar one or two words, n apart", () => {
    expect(scalarWords(0n)).toEqual([ZERO_WORD]);
    expect(ZERO_WORD).toBe(N - OFFSET);
    for (const s of [
      0n,
      1n,
      2n,
      N - 1n,
      OFFSET - 1n,
      OFFSET,
      OFFSET + 1n,
      WORD_LIMIT - N,
      N >> 1n,
    ]) {
      const words = scalarWords(s);
      expect(
        words.length === 1 || (words.length === 2 && words[1] - words[0] === N),
      ).toBe(true);
      for (const u of words) {
        expect(u >= 0n && u < WORD_LIMIT).toBe(true);
        expect(wordScalar(u)).toBe(mod(s, N));
      }
      expect(words.length).toBe(words[0] + N < WORD_LIMIT ? 2 : 1);
    }
  });

  it("rebuilds the generated table entry for entry", () => {
    const gen = fs.readFileSync(
      path.join(PKG, "circuits", "lib", "gen", "jubjub_tables.circom"),
      "utf8",
    );
    const body = gen.slice(gen.indexOf("function jubjubBaseTable()"));
    const words = [...body.matchAll(/0x[0-9a-f]+/g)].map((m) => BigInt(m[0]));
    expect(words.length).toBe(84 * 8 * 2);
    expect(TABLE.flat(2)).toEqual(words);
    for (const row of TABLE.slice(0, 83))
      for (const m of row) expect(onMont(m) && m[1] !== 0n).toBe(true);
  });

  it("computes the gadgets' outputs through the wire model too", () => {
    for (const v of VECTORS.base)
      expect(baseWires(TABLE, BigInt(v.u)).out, v.name).toEqual(point(v.out));
    for (const v of VECTORS.mul)
      expect(mulWires(BigInt(v.u), point(v.p)).out, v.name).toEqual(
        point(v.out),
      );
  });
});

describe("OnCurve", () => {
  let t: Tester;
  beforeAll(async () => {
    t = await make("oncurve", "OnCurve");
  });

  it("accepts the identity, G, every torsion point, G plus each of them and the subgroup points", async () => {
    for (const p of [
      IDENTITY,
      G,
      ...TORSION,
      ...G_PLUS_TORSION,
      ...SUBGROUP.map((s) => s.p),
    ])
      await t.expectPass({ p: pt(p) });
  });

  it("refuses points off the curve, also with squares that match them", async () => {
    for (const p of OFF_CURVE) {
      await t.expectFail({ p: pt(p) });
      await forge(
        t,
        { p: pt(G) },
        {
          "main.p[0]": p[0],
          "main.p[1]": p[1],
          "main.xx": mod(p[1] * p[1]),
          "main.yy": mod(p[0] * p[0]),
        },
      );
    }
    await forge(t, { p: pt(G) }, { "main.xx": 0n });
    await forge(t, { p: pt(G) }, { "main.yy": 1n });
  });
});

describe("EdAdd and EdDouble", () => {
  let add: Tester;
  let dbl: Tester;
  beforeAll(async () => {
    add = await make("edadd", "EdAdd");
    dbl = await make("eddouble", "EdDouble");
  });

  it("adds as the curve file does, equal, opposite, torsion and identity operands included", async () => {
    for (const v of VECTORS.add)
      await add.expectPass(
        { p: pt(point(v.p)), q: pt(point(v.q)) },
        { out: pt(point(v.out)) },
      );
  });

  it("doubles as the curve file does, torsion points and the identity included", async () => {
    for (const v of VECTORS.double)
      await dbl.expectPass({ p: pt(point(v.p)) }, { out: pt(point(v.out)) });
  });

  it("refuses a forged coordinate of the sum", async () => {
    for (const name of [
      "G + 2G",
      "G + (-G)",
      "T8 + 7 T8",
      "G + T2",
      "identity + identity",
    ]) {
      const v = VECTORS.add.find((a) => a.name === name);
      if (!v) throw new Error(`no add vector ${name}`);
      const input = { p: pt(point(v.p)), q: pt(point(v.q)) };
      const out = point(v.out);
      await forge(add, input, { "main.out[0]": mod(out[0] + 1n) });
      await forge(add, input, { "main.out[1]": mod(out[1] + 1n) });
      if (out[0] !== 0n)
        await forge(add, input, { "main.out[0]": mod(-out[0]) });
      if (out[1] !== 0n)
        await forge(add, input, { "main.out[1]": mod(-out[1]) });
    }
  });

  it("refuses a forged coordinate of the double", async () => {
    for (const v of VECTORS.double.slice(0, 6)) {
      const input = { p: pt(point(v.p)) };
      const out = point(v.out);
      await forge(dbl, input, { "main.out[0]": mod(out[0] + 1n) });
      await forge(dbl, input, { "main.out[1]": mod(out[1] + 1n) });
      if (out[0] !== 0n)
        await forge(dbl, input, { "main.out[0]": mod(-out[0]) });
      if (out[1] !== 0n)
        await forge(dbl, input, { "main.out[1]": mod(-out[1]) });
    }
  });
});

describe("SubgroupPoint", () => {
  let t: Tester;
  const honest = { p: pt(G), eighth: pt(G_EIGHTHS[0]) };
  beforeAll(async () => {
    t = await make("subgroup", "SubgroupPoint");
  });

  it("accepts a subgroup point with each of its eight eighths", async () => {
    for (const s of SUBGROUP) {
      for (const e of s.eighths) {
        expect(same(edMul(8n, e), s.p)).toBe(true);
        await t.expectPass({ p: pt(s.p), eighth: pt(e) }, { out: pt(s.p) });
      }
    }
  });

  it("accepts the model's witness of another honest pair written over this one", async () => {
    for (const s of SUBGROUP.slice(1))
      expect(
        await accepts(t, honest, all(subgroupWires(s.p, s.eighths[3]))),
      ).toBe(true);
  });

  it("refuses the six kinds of bad point with every candidate eighth", async () => {
    let tried = 0;
    for (const [name, p] of BAD_POINTS) {
      for (const e of eighthCandidates(p)) {
        await t.expectFail({ p: pt(p), eighth: pt(e) });
        expect(await accepts(t, honest, all(subgroupWires(p, e))), name).toBe(
          false,
        );
        tried++;
      }
    }
    expect(tried).toBeGreaterThan(300);
  });

  it("refuses the identity under each torsion eighth for every inverse", async () => {
    for (const e of TORSION) {
      expect(same(edMul(8n, e), IDENTITY)).toBe(true);
      for (const inv of [0n, 1n, R - 1n, 12345n]) {
        expect(
          await accepts(t, honest, {
            ...all(subgroupWires(IDENTITY, e)),
            "main.nz.inv": inv,
          }),
        ).toBe(false);
      }
    }
  });

  it("refuses an eighth off the curve whose doublings are all consistent", async () => {
    for (const e of [
      ...OFF_CURVE.slice(3),
      [mod(G_EIGHTHS[0][0] + 1n), G_EIGHTHS[0][1]] as Point,
    ]) {
      expect(onCurve(e)).toBe(false);
      const w = subgroupWires(IDENTITY, e);
      const whole: Point = [
        w.get("main.oct.dbl[2].out[0]") ?? 0n,
        w.get("main.oct.dbl[2].out[1]") ?? 0n,
      ];
      expect(whole[1]).not.toBe(0n);
      expect(await accepts(t, honest, all(subgroupWires(whole, e)))).toBe(
        false,
      );
    }
  });

  it("refuses a forged inverse and forged doublings", async () => {
    await forge(t, honest, { "main.nz.inv": 0n });
    await forge(t, honest, { "main.nz.inv": mod(inverse(G[1]) + 1n) });
    const w = subgroupWires(G, G_EIGHTHS[0]);
    for (const name of [
      "main.oct.dbl[0].out[0]",
      "main.oct.dbl[0].out[1]",
      "main.oct.dbl[1].out[0]",
      "main.oct.dbl[1].out[1]",
    ]) {
      await forge(t, honest, { [name]: mod((w.get(name) ?? 0n) + 1n) });
    }
    await forge(t, honest, { "main.p[0]": mod(G[0] + 1n) });
    await forge(t, honest, {
      "main.p[1]": mod(-G[1]),
      "main.nz.inv": inverse(mod(-G[1])),
    });
    await forge(t, honest, { "main.out[0]": mod(G[0] + 1n) });
    await forge(t, honest, {
      "main.out[1]": mod(-G[1]),
      "main.nz.inv": inverse(mod(-G[1])),
    });
  });
});

describe("GatedSubgroupPoint", () => {
  let t: Tester;
  const honest = { enable: 1n, p: pt(G), eighth: pt(G_EIGHTHS[0]) };
  const junk: Point[] = [
    [0n, 0n],
    ...OFF_CURVE,
    IDENTITY,
    TORSION[4],
    TORSION[1],
    G_PLUS_TORSION[4],
    [R - 1n, R - 1n],
    G,
  ];
  beforeAll(async () => {
    t = await make("gated", "GatedSubgroupPoint");
  });

  it("enabled: accepts a subgroup point with each of its eighths", async () => {
    for (const s of SUBGROUP)
      for (const e of s.eighths)
        await t.expectPass({ enable: 1n, p: pt(s.p), eighth: pt(e) });
  });

  it("enabled: refuses the six kinds of bad point with every candidate eighth", async () => {
    for (const [name, p] of BAD_POINTS) {
      for (const e of eighthCandidates(p)) {
        await t.expectFail({ enable: 1n, p: pt(p), eighth: pt(e) });
        expect(await accepts(t, honest, all(gatedWires(1n, p, e))), name).toBe(
          false,
        );
      }
    }
  });

  it("enabled: refuses the identity under each torsion eighth for every inverse", async () => {
    for (const e of TORSION) {
      for (const inv of [0n, 1n, R - 1n])
        expect(
          await accepts(t, honest, {
            ...all(gatedWires(1n, IDENTITY, e)),
            "main.inv": inv,
          }),
        ).toBe(false);
    }
  });

  it("disabled: accepts any p, junk included, with the identity as eighth", async () => {
    for (const p of junk)
      await t.expectPass({ enable: 0n, p: pt(p), eighth: pt(IDENTITY) });
  });

  it("disabled: accepts any eighth on the curve and refuses one off it", async () => {
    for (const e of [G_EIGHTHS[0], G, TORSION[1], TORSION[4]])
      await t.expectPass({ enable: 0n, p: [0n, 0n], eighth: pt(e) });
    for (const e of OFF_CURVE) {
      await t.expectFail({ enable: 0n, p: [0n, 0n], eighth: pt(e) });
      expect(
        await accepts(
          t,
          { enable: 0n, p: [0n, 0n], eighth: pt(IDENTITY) },
          all(gatedWires(0n, [0n, 0n], e)),
        ),
      ).toBe(false);
    }
  });

  it("pins the inverse when enabled, and leaves it a dead end when disabled", async () => {
    await forge(t, honest, { "main.inv": 0n });
    await forge(t, honest, { "main.inv": mod(inverse(G[1]) + 1n) });
    const off = { enable: 0n, p: pt(G_PLUS_TORSION[4]), eighth: pt(IDENTITY) };
    await forge(t, off, { "main.inv": 1n });
    await forge(t, off, { "main.inv": inverse(G_PLUS_TORSION[4][1]) });
    const idle = { enable: 0n, p: [0n, 0n], eighth: pt(IDENTITY) };
    for (const inv of [1n, 12345n, R - 1n])
      expect(await accepts(t, idle, { "main.inv": inv })).toBe(true);
  });

  it("enabled: refuses a p that differs from [8]eighth in one coordinate", async () => {
    await forge(t, honest, { "main.p[0]": mod(G[0] + 1n) });
    await forge(t, honest, { "main.p[1]": mod(-G[1]) });
    await forge(t, honest, {
      "main.p[1]": mod(-G[1]),
      "main.inv": inverse(mod(-G[1])),
    });
  });
});

describe("NotIdentity", () => {
  let t: Tester;
  beforeAll(async () => {
    t = await make("notidentity", "NotIdentity");
  });

  it("accepts the subgroup points", async () => {
    for (const s of SUBGROUP) await t.expectPass({ p: pt(s.p) });
  });

  it("refuses the identity for every inverse", async () => {
    await t.expectFail({ p: pt(IDENTITY) });
    for (const inv of [0n, 1n, R - 1n, 12345n])
      await forge(
        t,
        { p: pt(G) },
        { "main.p[0]": 1n, "main.p[1]": 0n, "main.inv": inv },
      );
  });

  it("refuses a forged inverse", async () => {
    await forge(t, { p: pt(G) }, { "main.inv": 0n });
    await forge(t, { p: pt(G) }, { "main.inv": mod(inverse(G[1]) + 1n) });
  });
});

describe("EdToMont and MontToEd", () => {
  let toM: Tester;
  let toE: Tester;
  beforeAll(async () => {
    toM = await make("tomont", "EdToMont");
    toE = await make("toed", "MontToEd");
  });

  it("map the subgroup points there and back as the model does", async () => {
    for (const s of SUBGROUP) {
      const m = toMont(s.p);
      expect(onMont(m)).toBe(true);
      expect(fromMont(m)).toEqual(s.p);
      await toM.expectPass({ p: pt(s.p) }, { out: [m[0], m[1]] });
      await toE.expectPass({ m: [m[0], m[1]] }, { out: pt(s.p) });
    }
  });

  it("refuse a forged coordinate, alone and with the other one following it", async () => {
    const m = toMont(G);
    await forge(toM, { p: pt(G) }, { "main.out[0]": mod(m[0] + 1n) });
    await forge(
      toM,
      { p: pt(G) },
      {
        "main.out[0]": mod(m[0] + 1n),
        "main.out[1]": mod(MONT_SCALE * (m[0] + 1n) * inverse(G[1])),
      },
    );
    await forge(toM, { p: pt(G) }, { "main.out[1]": mod(m[1] + 1n) });
    await forge(toM, { p: pt(G) }, { "main.out[1]": mod(-m[1]) });
    await forge(toE, { m: [m[0], m[1]] }, { "main.out[0]": mod(G[0] + 1n) });
    await forge(toE, { m: [m[0], m[1]] }, { "main.out[1]": mod(G[1] + 1n) });
    await forge(toE, { m: [m[0], m[1]] }, { "main.out[1]": mod(-G[1]) });
  });

  it("has no witness for the identity", async () => {
    await toM.expectFail({ p: pt(IDENTITY) });
    for (const u of [0n, 1n, R - 1n])
      await forge(
        toM,
        { p: pt(G) },
        {
          "main.p[0]": 1n,
          "main.p[1]": 0n,
          "main.out[0]": u,
          "main.out[1]": 0n,
        },
      );
  });

  it("outside its contract, leaves v free at the point of order 2: callers must prove the order first", async () => {
    for (const v of [1n, 12345n, R - 1n])
      expect(
        await accepts(toM, { p: pt(TORSION[4]) }, { "main.out[1]": v }),
      ).toBe(true);
  });
});

/** The integer s_j before window j and the term t_j it adds, both as multiples of H = [1/2]G. */
function digitSums(u: bigint): { s: bigint; t: bigint }[] {
  const out: { s: bigint; t: bigint }[] = [];
  let s = 0n;
  for (let j = 0; j < 84; j++) {
    const t = (2n * ((u >> BigInt(3 * j)) & 7n) - 7n) * 8n ** BigInt(j);
    out.push({ s, t });
    s += t;
  }
  return out;
}

const abs = (x: bigint): bigint => (x < 0n ? -x : x);
const lowWindows = (w: bigint, j: number): bigint =>
  w === 0n ? 0n : (1n << BigInt(3 * j)) - 1n;
/** The four words that bring the sum and the term of window j as close as the digit set allows: s + t or s - t is 1 or -1. */
const nearMisses = (j: number): bigint[] =>
  [7n, 0n].flatMap((w) =>
    [3n, 4n].map((d) => lowWindows(w, j) + (d << BigInt(3 * j))),
  );

describe("ScalarBaseG", () => {
  let t: Tester;
  beforeAll(async () => {
    t = await make("baseg", "ScalarBaseG");
  });

  it("equals [2^251 + 1 + u]G on the edge words, every window value and 20 random words", async () => {
    expect(VECTORS.base.filter((v) => v.name.startsWith("random")).length).toBe(
      20,
    );
    for (const v of VECTORS.base)
      await t.expectPass({ u: bits(BigInt(v.u)) }, { out: pt(point(v.out)) });
  });

  it("gives the identity for the word of 0, G for the word of 1 and -G for the word of n - 1", async () => {
    await t.expectPass({ u: bits(ZERO_WORD) }, { out: pt(IDENTITY) });
    await t.expectPass({ u: bits(scalarWords(1n)[0]) }, { out: pt(G) });
    await t.expectPass(
      { u: bits(scalarWords(N - 1n)[0]) },
      { out: pt(edNeg(G)) },
    );
  });

  it("gives equal points for u and u + n", async () => {
    for (const [a, b] of VECTORS.pairs.map((p) => [
      BigInt(p[0]),
      BigInt(p[1]),
    ])) {
      expect(b - a).toBe(N);
      const out = pt(edMul(wordScalar(a), G));
      await t.expectPass({ u: bits(a) }, { out });
      await t.expectPass({ u: bits(b) }, { out });
    }
  });

  it("keeps the range argument on integers: before every incomplete addition |s + t| and |s - t| are in [1, 8^(j+1) - 1], below n", () => {
    const words = [
      0n,
      TOP_WORD,
      ZERO_WORD,
      ...VECTORS.base.map((v) => BigInt(v.u)),
    ];
    for (let j = 1; j < 83; j++) words.push(...nearMisses(j));
    let closest = N;
    for (const u of words) {
      const sums = digitSums(u);
      for (let j = 1; j < 83; j++) {
        const { s, t: term } = sums[j];
        expect(abs(s) % 2n === 1n && abs(s) <= 8n ** BigInt(j) - 1n).toBe(true);
        expect(
          abs(term) >= 8n ** BigInt(j) && abs(term) <= 7n * 8n ** BigInt(j),
        ).toBe(true);
        for (const v of [abs(s + term), abs(s - term)]) {
          expect(v >= 1n && v <= 8n ** BigInt(j + 1) - 1n && v < N).toBe(true);
          if (v < closest) closest = v;
        }
      }
    }
    expect(closest).toBe(1n);
    expect(8n ** 83n - 1n < N).toBe(true);
  });

  it("has the wires the model computes", async () => {
    for (const u of [
      0n,
      TOP_WORD,
      ZERO_WORD,
      BigInt(VECTORS.base[VECTORS.base.length - 1].u),
    ]) {
      expect(
        await accepts(t, { u: bits(u) }, all(baseWires(TABLE, u).wires)),
      ).toBe(true);
    }
  });

  for (const [label, u] of [
    ["every digit -7", 0n],
    ["every digit 7", TOP_WORD],
  ] as [string, bigint][]) {
    it(
      `refuses a forged slope or sum at each of the 82 incomplete additions, ${label}`,
      async () => {
        const input = { u: bits(u) };
        const honest = baseWires(TABLE, u);
        for (let j = 1; j < 83; j++) {
          const step = honest.steps[j - 1];
          expect(step.a[0]).not.toBe(step.b[0]);
          const at = `main.acc[${j - 1}]`;
          await forge(t, input, { [`${at}.lam`]: mod(step.lam + 1n) });
          await forge(t, input, { [`${at}.out[0]`]: mod(step.out[0] + 1n) });
          await forge(t, input, { [`${at}.out[1]`]: mod(step.out[1] + 1n) });
          const forged = baseWires(TABLE, u, { window: j, shift: 1n });
          expect(forged.out).not.toEqual(honest.out);
          expect(await accepts(t, input, all(forged.wires))).toBe(false);
        }
      },
      LONG,
    );
  }

  it(
    "refuses a forged slope where the sum and the term are closest, with every later wire following the forgery",
    async () => {
      for (let j = 1; j < 83; j++) {
        for (const u of nearMisses(j)) {
          const input = { u: bits(u) };
          const honest = baseWires(TABLE, u);
          const step = honest.steps[j - 1];
          expect(step.a[0]).not.toBe(step.b[0]);
          await forge(t, input, {
            [`main.acc[${j - 1}].lam`]: mod(step.lam + 1n),
          });
          const forged = baseWires(TABLE, u, { window: j, shift: 1n });
          expect(forged.out).not.toEqual(honest.out);
          expect(await accepts(t, input, all(forged.wires))).toBe(false);
        }
      }
    },
    LONG,
  );

  it("binds every table entry to its three bits: the wires of another word do not fit these bits", async () => {
    const u = BigInt(VECTORS.base[VECTORS.base.length - 3].u);
    for (const k of [0, 1, 2, 3, 4, 125, 126, 246, 248, 249, 250, 251]) {
      const other = baseWires(TABLE, u ^ (1n << BigInt(k)));
      expect(
        await accepts(t, { u: bits(u) }, all(other.wires)),
        `bit ${k}`,
      ).toBe(false);
    }
    const w = baseWires(TABLE, u).wires;
    for (const j of [0, 1, 41, 82, 83]) {
      for (const i of [0, 1])
        await forge(
          t,
          { u: bits(u) },
          {
            [`main.win[${j}].out[${i}]`]: mod(
              (w.get(`main.win[${j}].out[${i}]`) ?? 0n) + 1n,
            ),
          },
        );
      await forge(
        t,
        { u: bits(u) },
        {
          [`main.win[${j}].b12`]:
            1n - ((u >> BigInt(3 * j + 1)) & (u >> BigInt(3 * j + 2)) & 1n),
        },
      );
    }
  });

  it("refuses a forged conversion and a forged last sum", async () => {
    const u = BigInt(VECTORS.base[VECTORS.base.length - 2].u);
    const w = baseWires(TABLE, u).wires;
    for (const name of [
      "main.low.out[0]",
      "main.low.out[1]",
      "main.out[0]",
      "main.out[1]",
    ]) {
      await forge(t, { u: bits(u) }, { [name]: mod((w.get(name) ?? 0n) + 1n) });
    }
  });
});

/** The multiple k of p the ladder holds before each of its 250 steps, then after the last. */
function ladderMultiples(tWord: bigint): bigint[] {
  const out = [2n];
  for (let i = 0; i < 250; i++)
    out.push(2n * out[i] + 2n * ((tWord >> BigInt(249 - i)) & 1n) - 1n);
  return out;
}

describe("ScalarMul", () => {
  let t: Tester;
  const T_MAX = (1n << 250n) - 1n;
  beforeAll(async () => {
    t = await fixture("mul", "jubjub_main", "ScalarMulAlone");
  });

  it(
    "equals [2^251 + 1 + u]p on the edge words, both boundary t with every (b1, b0) and 20 random pairs",
    async () => {
      expect(
        VECTORS.mul.filter((v) => v.name.startsWith("random")).length,
      ).toBe(20);
      for (const tn of ["t = 0", "t = 2^250 - 1"])
        expect(
          VECTORS.mul.filter((v) => v.name.startsWith(`G, ${tn},`)).length,
        ).toBe(4);
      for (const v of VECTORS.mul)
        await t.expectPass(
          { u: bits(BigInt(v.u)), p: pt(point(v.p)) },
          { out: pt(point(v.out)) },
        );
    },
    LONG,
  );

  it("gives the identity for the word of 0, p for the word of 1 and -p for the word of n - 1", async () => {
    await t.expectPass(
      { u: bits(ZERO_WORD), p: pt(P1) },
      { out: pt(IDENTITY) },
    );
    await t.expectPass(
      { u: bits(scalarWords(1n)[0]), p: pt(P1) },
      { out: pt(P1) },
    );
    await t.expectPass(
      { u: bits(scalarWords(N - 1n)[0]), p: pt(P1) },
      { out: pt(edNeg(P1)) },
    );
  });

  it("gives equal points for u and u + n", async () => {
    for (const [a, b] of VECTORS.pairs.map((p) => [
      BigInt(p[0]),
      BigInt(p[1]),
    ])) {
      const out = pt(edMul(wordScalar(a), P1));
      await t.expectPass({ u: bits(a), p: pt(P1) }, { out });
      await t.expectPass({ u: bits(b), p: pt(P1) }, { out });
    }
  });

  it("agrees with ScalarBaseG on G", async () => {
    for (const v of VECTORS.base.slice(-5))
      await t.expectPass(
        { u: bits(BigInt(v.u)), p: pt(G) },
        { out: pt(point(v.out)) },
      );
  });

  it("keeps the range argument on integers: 2 <= k and 2k + 1 < n at every step, ending at 2^250 + 2t + 1", () => {
    const words = [
      0n,
      T_MAX,
      1n,
      T_MAX - 1n,
      1n << 249n,
      (1n << 249n) - 1n,
      ...VECTORS.mul.map((v) => BigInt(v.u) >> 2n),
    ];
    let highest = 0n;
    for (const tWord of words) {
      const ks = ladderMultiples(tWord);
      expect(ks[250]).toBe((1n << 250n) + 2n * tWord + 1n);
      for (let i = 0; i < 250; i++) {
        const k = ks[i];
        expect(k >= 2n && 2n * k + 1n < N).toBe(true);
        if (i > 0)
          expect(
            k >= (1n << BigInt(i)) + 1n && k <= 3n * (1n << BigInt(i)) - 1n,
          ).toBe(true);
        for (const v of [k - 1n, k, k + 1n, 2n * k - 1n, 2n * k + 1n])
          expect(v % N).not.toBe(0n);
        if (2n * k + 1n > highest) highest = 2n * k + 1n;
      }
    }
    expect(highest).toBe(3n * (1n << 250n) - 1n);
    expect(3n * (1n << 251n) - 1n > N).toBe(true);
  });

  it("has the wires the model computes", async () => {
    for (const v of [VECTORS.mul[0], VECTORS.mul[VECTORS.mul.length - 1]]) {
      const u = BigInt(v.u);
      expect(
        await accepts(
          t,
          { u: bits(u), p: pt(point(v.p)) },
          inMul(mulWires(u, point(v.p)).wires),
        ),
      ).toBe(true);
    }
  });

  for (const [label, tWord] of [
    ["t = 0", 0n],
    ["t = 2^250 - 1", T_MAX],
  ] as [string, bigint][]) {
    const u = 4n * tWord + 1n;
    const input = { u: bits(u), p: pt(P1) };

    it(
      `refuses a forged slope at the first doubling and at each chord of the 250 steps, alone, ${label}`,
      async () => {
        const honest = mulWires(u, P1);
        await forge(t, input, {
          "main.mul.start.lam": mod(
            (honest.wires.get("main.start.lam") ?? 0n) + 1n,
          ),
        });
        for (let i = 0; i < 250; i++) {
          const step = honest.steps[i];
          expect(step.a[0]).not.toBe(step.q[0]);
          expect(step.a[0]).not.toBe(step.ur);
          await forge(t, input, {
            [`main.mul.step[${i}].l1`]: mod(step.l1 + 1n),
          });
          await forge(t, input, {
            [`main.mul.step[${i}].l2`]: mod(step.l2 + 1n),
          });
        }
      },
      LONG,
    );

    it(
      `refuses a forged middle or sum at each of the 250 steps, ${label}`,
      async () => {
        const honest = mulWires(u, P1);
        for (const name of [
          "start.out[0]",
          "start.out[1]",
          "base.out[0]",
          "base.out[1]",
        ]) {
          await forge(t, input, {
            [`main.mul.${name}`]: mod(
              (honest.wires.get(`main.${name}`) ?? 0n) + 1n,
            ),
          });
        }
        for (let i = 0; i < 250; i++) {
          const step = honest.steps[i];
          await forge(t, input, {
            [`main.mul.step[${i}].ur`]: mod(step.ur + 1n),
          });
          await forge(t, input, {
            [`main.mul.step[${i}].out[0]`]: mod(step.out[0] + 1n),
          });
          await forge(t, input, {
            [`main.mul.step[${i}].out[1]`]: mod(step.out[1] + 1n),
          });
        }
      },
      LONG,
    );

    for (const at of ["l1", "l2"] as const) {
      it(
        `refuses a forged ${at} at each of the 250 steps with every later wire following the forgery, ${label}`,
        async () => {
          const honest = mulWires(u, P1);
          for (let i = 0; i < 250; i++) {
            const tamper: MulTamper = { at, step: i };
            const forged = mulWires(u, P1, tamper);
            expect(forged.out).not.toEqual(honest.out);
            expect(
              await accepts(t, input, {
                ...inMul(forged.wires),
                "main.out[0]": forged.out[0],
                "main.out[1]": forged.out[1],
              }),
            ).toBe(false);
          }
        },
        LONG,
      );
    }
  }

  it("refuses a forged first doubling with every later wire following the forgery", async () => {
    const u = BigInt(VECTORS.mul[VECTORS.mul.length - 1].u);
    const forged = mulWires(u, P1, { at: "start" });
    expect(forged.out).not.toEqual(mulWires(u, P1).out);
    expect(
      await accepts(
        t,
        { u: bits(u), p: pt(P1) },
        {
          ...inMul(forged.wires),
          "main.out[0]": forged.out[0],
          "main.out[1]": forged.out[1],
        },
      ),
    ).toBe(false);
  });

  it("binds the multiple to the bits: the wires of another word do not fit these bits", async () => {
    const u = BigInt(VECTORS.mul[VECTORS.mul.length - 2].u);
    for (const k of [0, 1, 2, 3, 100, 250, 251]) {
      const other = mulWires(u ^ (1n << BigInt(k)), P1);
      expect(
        await accepts(
          t,
          { u: bits(u), p: pt(P1) },
          {
            ...inMul(other.wires),
            "main.out[0]": other.out[0],
            "main.out[1]": other.out[1],
          },
        ),
        `bit ${k}`,
      ).toBe(false);
    }
  });

  it("refuses a forged conversion, a forged sign and a forged tail", async () => {
    const u = BigInt(VECTORS.mul[VECTORS.mul.length - 3].u);
    const w = mulWires(u, P1).wires;
    const names = [
      "high.out[0]",
      "high.out[1]",
      "twice.out[0]",
      "twice.out[1]",
      "signed_ex",
      "odd.out[0]",
      "odd.out[1]",
      "last[0]",
      "last[1]",
      "out[0]",
      "out[1]",
      "vq[0]",
      "vq[249]",
    ];
    for (const name of names)
      await forge(
        t,
        { u: bits(u), p: pt(P1) },
        { [`main.mul.${name}`]: mod((w.get(`main.${name}`) ?? 0n) + 1n) },
      );
  });

  it("has no witness for the identity as p", async () => {
    await t.expectFail({ u: bits(5n), p: pt(IDENTITY) });
  });

  it(
    "behind SubgroupPoint, multiplies a checked point and refuses the six kinds of bad point",
    async () => {
      const checked = await fixture(
        "checked",
        "jubjub_main",
        "ScalarMulChecked",
      );
      const eighths = SUBGROUP.find((s) => s.name === "p1")?.eighths ?? [];
      for (const v of VECTORS.mul
        .filter((m) => m.name.startsWith("p1, t = "))
        .slice(0, 4)) {
        await checked.expectPass(
          { u: bits(BigInt(v.u)), p: pt(P1), eighth: pt(eighths[5]) },
          { out: pt(point(v.out)) },
        );
      }
      for (const [, p] of BAD_POINTS) {
        for (const e of eighthCandidates(p))
          await checked.expectFail({ u: bits(5n), p: pt(p), eighth: pt(e) });
      }
    },
    LONG,
  );

  it("cannot be reached by a point without the subgroup tag: the compiler refuses", async () => {
    await expect(
      fixture("untagged", "jubjub_untagged", "ScalarMulUntagged"),
    ).rejects.toThrow(/requires tag subgroup/);
    await expect(
      fixture("aftergate", "jubjub_after_gate", "ScalarMulAfterGate"),
    ).rejects.toThrow(/requires tag subgroup/);
    const source = fs.readFileSync(
      path.join(CIRCUITS, "lib", "jubjub.circom"),
      "utf8",
    );
    expect(source.split("{subgroup}").length - 1).toBe(2);
    expect(
      source.includes("signal output {subgroup} out[2];") &&
        source.includes("signal input {subgroup} p[2];"),
    ).toBe(true);
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template} is ${b.nonlinear} + ${b.linear}`, async () => {
      const t =
        b.template === "ScalarMul"
          ? await fixture("count", "jubjub_main", "ScalarMulAlone", 2)
          : await tester("count", { file: FILE, template: b.template, opt: 2 });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }
});

plantedFaults("jubjub");
