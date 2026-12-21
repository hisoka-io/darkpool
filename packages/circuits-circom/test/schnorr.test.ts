// SPDX-License-Identifier: Apache-2.0
// SchnorrVerify takes its key under the subgroup tag, which a main component cannot declare, so every tester here
// compiles a main of test/fixtures/schnorr/circuits/schnorr_main.circom from a copy of circuits/lib.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import budgets from "./budgets/schnorr.json";
import inputFaults from "./faults/schnorr_inputs.json";
import {
  accepts,
  CIRCUITS,
  forge,
  type Json,
  PKG,
  plantedFaults,
  type Tester,
  tester,
  vector,
} from "./harness";
import {
  add,
  aliasBits,
  bits,
  challengeHash,
  challengeScalar,
  D,
  G,
  IDENTITY,
  inv,
  mod,
  montU,
  mul,
  N,
  neg,
  OFFSET,
  onCurve,
  otherWord,
  type Point,
  R,
  samePoint,
  scalarWord,
  SCHNORR_DOMAIN,
  permute,
  sign,
  signWith,
  sponge,
  verify,
  WORD_LIMIT,
  wordBits,
} from "./model/schnorr";
import hashVectors from "./vectors/hash.json";
import vectors from "./vectors/schnorr.json";

const TEMPLATE = "SchnorrVerify";
const MAIN = "schnorr_main";
const MAIN_FILE = path.join(
  PKG,
  "test",
  "fixtures",
  "schnorr",
  "circuits",
  `${MAIN}.circom`,
);
const HOME = path.join(PKG, "build", "circomkit", "schnorr");
const FAULT_TIMEOUT_MS = 300_000;
/** A window of the fixed-base multiplication with an incomplete addition before and after it. */
const FORGED_WINDOW = 40;
const GRIND_LIMIT = 4096n;

type Wrapper = "SchnorrAlone" | "SchnorrChecked";
type Input = {
  ak: bigint[];
  sig_r: bigint[];
  sig_z_bits: bigint[];
  m: bigint;
  ak_eighth?: bigint[];
};
type Signed = {
  sk: string;
  k: string;
  m: string;
  ak: string[];
  sig_r: string[];
  c: string;
  e: string;
  sig_z: string;
  sig_z_word: string;
};
type Edit = { id: string; target: string; find: string; replace: string };

/** A circuits root with the library and the test mains, the edit applied when one is given. */
function root(edit?: Edit): string {
  const dir = path.join(
    HOME,
    edit ? path.join("planted", edit.id) : "root",
    "circuits",
  );
  fs.rmSync(dir, { recursive: true, force: true });
  fs.cpSync(path.join(CIRCUITS, "lib"), path.join(dir, "lib"), {
    recursive: true,
    preserveTimestamps: true,
  });
  fs.cpSync(MAIN_FILE, path.join(dir, `${MAIN}.circom`), {
    preserveTimestamps: true,
  });
  if (edit) {
    const file = path.join(dir, edit.target);
    const text = fs.readFileSync(file, "utf8");
    const hits = text.split(edit.find).length - 1;
    if (hits !== 1)
      throw new Error(
        `fault ${edit.id}: "find" matches ${hits} times in ${edit.target}, it must match exactly once`,
      );
    fs.writeFileSync(
      file,
      text.replace(edit.find, () => edit.replace),
    );
  }
  return dir;
}

const ROOT = root();
const SOURCE = fs
  .readFileSync(path.join(ROOT, "lib", "schnorr.circom"), "utf8")
  .split("\n");

function lineOf(text: string): number {
  const hits = SOURCE.flatMap((line, i) =>
    line.includes(text) ? [i + 1] : [],
  );
  if (hits.length !== 1)
    throw new Error(
      `lib/schnorr.circom: ${JSON.stringify(text)} is on ${hits.length} lines, expected one`,
    );
  return hits[0];
}

/** Where the witness generator stops: at a line of SchnorrVerify under either main. Its message grows over calls, so only the end counts. */
const stopsAt = (line: number): RegExp =>
  new RegExp(
    `Error in template ${TEMPLATE}_\\d+ line: ${line}\\nError in template Schnorr(Alone|Checked)_\\d+ line: \\d+\\n$`,
  );
/** The three checks of the template. */
const CHECK = {
  bits: stopsAt(lineOf("ScalarBits()(sig_z_bits)")),
  x: stopsAt(lineOf("sig_r[0] === r_calc[0];")),
  y: stopsAt(lineOf("sig_r[1] === r_calc[1];")),
};
/** The key check of the SchnorrChecked main, before the template runs. */
const KEY_CHECK =
  /Error in template SubgroupPoint_\d+ line: \d+\nError in template SchnorrChecked_\d+ line: \d+\n$/;

const main = (wrapper: Wrapper, circuits: string = ROOT): Promise<Tester> =>
  tester(circuits === ROOT ? "schnorr" : "planted", {
    file: MAIN,
    template: wrapper,
    root: circuits,
    dirBuild: path.join(path.dirname(circuits), "build"),
  });
const verifier = (): Promise<Tester> => main("SchnorrAlone");

async function refused(t: Tester, bad: Input, stop: RegExp): Promise<void> {
  const message = await t.expectFail(bad);
  expect(message).toContain("Assert Failed.");
  expect(message).toMatch(stop);
}

const point = (p: readonly (string | bigint)[]): Point => [
  BigInt(p[0]),
  BigInt(p[1]),
];
const input = (ak: Point, sigR: Point, zWord: bigint, m: bigint): Input => ({
  ak: [...ak],
  sig_r: [...sigR],
  sig_z_bits: wordBits(zWord),
  m,
});
const stored = (c: Signed): Input =>
  input(point(c.ak), point(c.sig_r), BigInt(c.sig_z_word), BigInt(c.m));
/** The witness point of SubgroupPoint for a point of prime order: [1/8 mod n]p. */
const eighthOf = (p: Point): Point => mul(inv(8n, N), p);
const withEighth = (i: Input, eighth: Point): Input => ({
  ...i,
  ak_eighth: [...eighth],
});
/** The response word of nonce k for the commitment the circuit is shown, which need not be [k]G. */
const respond = (
  sk: bigint,
  k: bigint,
  ak: Point,
  shown: Point,
  m: bigint,
): bigint => scalarWord(k + challengeScalar(challengeHash(ak, shown, m)) * sk);

const SIGNED: Signed[] = [
  ...vectors.from_vectors,
  ...vectors.edge,
  vectors.alias,
  vectors.two_words,
];
const TORSION: [number, Point][] = [
  [2, point(vectors.torsion.order2)],
  [4, point(vectors.torsion.order4)],
  [8, point(vectors.torsion.order8)],
];
const SK = BigInt(vectors.alias.sk);
const K = BigInt(vectors.alias.k);
const HONEST = vectors.from_vectors[0];

function member(doc: Json, key: string): Json {
  if (
    typeof doc !== "object" ||
    doc === null ||
    Array.isArray(doc) ||
    !(key in doc)
  )
    throw new Error(`the vector has no field ${key}`);
  return doc[key];
}

function hexPoint(doc: Json): Point {
  const x = member(doc, "x");
  const y = member(doc, "y");
  if (typeof x !== "string" || typeof y !== "string")
    throw new Error("a vector point is not a pair of hex words");
  return [BigInt(x), BigInt(y)];
}

/**
 * A signature under ak + T for a point T of the given order: the nonce is drawn until the integer the ladder multiplies
 * by, 2^251 + 1 + u_e, is a multiple of that order, so the part T drops out of [e](ak + T) and the equation holds.
 */
function groundSignature(order: bigint, torsion: Point): Input {
  const ak = add(mul(SK, G), torsion);
  const m = 11n;
  let sigR = mul(K, G);
  for (let k = K; k < K + GRIND_LIMIT; k++) {
    const e = OFFSET + (challengeHash(ak, sigR, m) % WORD_LIMIT);
    if (e % order === 0n) return input(ak, sigR, scalarWord(k + e * SK), m);
    sigR = add(sigR, G);
  }
  throw new Error(
    `no nonce in ${GRIND_LIMIT} tries gives a challenge that is a multiple of ${order}`,
  );
}

describe("bigint signer against the second model", () => {
  it("uses the second model's field, curve, generator, offset and domain", () => {
    expect([R, N, D, OFFSET, SCHNORR_DOMAIN]).toEqual(
      [
        vectors.curve.r,
        vectors.curve.n,
        vectors.curve.d,
        vectors.curve.offset,
        vectors.domain,
      ].map(BigInt),
    );
    expect(G).toEqual(point(vectors.curve.g));
    expect(onCurve(G)).toBe(true);
    expect(mul(N, G)).toEqual(IDENTITY);
    expect(OFFSET).toBe((1n << 251n) + 1n);
  });

  it("hashes as the second model does, every length and tag of the hash vectors", () => {
    expect(new Set(hashVectors.hash.map((v) => v.n)).size).toBe(10);
    for (const v of hashVectors.perm)
      expect(permute(v.in.map(BigInt))).toEqual(v.out.map(BigInt));
    for (const v of hashVectors.hash)
      expect(sponge(BigInt(v.tag), v.in.map(BigInt))).toBe(BigInt(v.out));
  });

  it("makes the same signature from the same key, nonce and message", () => {
    expect(vectors.from_vectors.length).toBeGreaterThanOrEqual(8);
    for (const c of SIGNED) {
      const s = sign(BigInt(c.sk), BigInt(c.k), BigInt(c.m));
      expect([s.ak, s.sigR]).toEqual([point(c.ak), point(c.sig_r)]);
      expect([s.c, s.e, s.z, scalarWord(s.z)]).toEqual(
        [c.c, c.e, c.sig_z, c.sig_z_word].map(BigInt),
      );
      expect(verify(s.ak, s.sigR, scalarWord(s.z), BigInt(c.m))).toBe(true);
    }
  });

  it("holds the signatures of the entry-circuit vectors as they are stored today", () => {
    for (const c of vectors.from_vectors) {
      const [circuit, kind, seed] = c.source.replace(".json", "").split(/[/-]/);
      const v = vector(circuit, seed, kind);
      const circom = member(v, "circom");
      expect(
        hexPoint(
          member(
            member(v, "inputs"),
            circuit === "keystore_rotate" ? "signer" : "ak",
          ),
        ),
      ).toEqual(point(c.ak));
      expect(hexPoint(member(circom, "sig_r"))).toEqual(point(c.sig_r));
      expect(member(circom, "sig_z")).toBe(c.sig_z);
      expect(member(circom, "sig_z_bits")).toEqual(
        wordBits(BigInt(c.sig_z_word)).map(Number),
      );
    }
  });

  it("refuses a signature made with the full challenge c mod n", () => {
    for (const p of vectors.port_rule) {
      expect(
        verify(point(p.ak), point(p.sig_r), BigInt(p.sig_z_word), BigInt(p.m)),
      ).toBe(false);
      expect(
        samePoint(
          mul(BigInt(p.sig_z), G),
          add(
            point(p.sig_r),
            mul(
              challengeHash(point(p.ak), point(p.sig_r), BigInt(p.m)) % N,
              point(p.ak),
            ),
          ),
        ),
      ).toBe(true);
    }
  });

  it("reads both words of one response as the same scalar", () => {
    const c = vectors.two_words;
    const z = BigInt(c.sig_z);
    expect(otherWord(z)).toBe(BigInt(c.sig_z_word_other));
    expect(BigInt(c.sig_z_word_other)).toBe(BigInt(c.sig_z_word) + N);
    expect(
      verify(
        point(c.ak),
        point(c.sig_r),
        BigInt(c.sig_z_word_other),
        BigInt(c.m),
      ),
    ).toBe(true);
    expect(scalarWord(0n)).toBe(BigInt(vectors.zero_word));
    expect(otherWord(0n)).toBeNull();
  });
});

describe("SchnorrVerify accepts", () => {
  it("every signature of the second model, edge keys, nonces and messages included", async () => {
    const t = await verifier();
    expect(vectors.edge.map((c) => BigInt(c.m))).toEqual(
      expect.arrayContaining([0n, 1n, R - 1n, (1n << 128n) - 1n]),
    );
    expect(vectors.edge.map((c) => BigInt(c.sk))).toEqual(
      expect.arrayContaining([1n, N - 1n]),
    );
    for (const c of SIGNED) await t.expectPass(stored(c));
  });

  it("a fresh signature of the bigint signer", async () => {
    const t = await verifier();
    for (const [sk, k, m] of [
      [2n, 3n, 7n],
      [N - 2n, 5n, R - 2n],
      [SK, K + 1n, 1n << 200n],
    ]) {
      const s = sign(sk, k, m);
      await t.expectPass(input(s.ak, s.sigR, scalarWord(s.z), m));
    }
  });

  it("the second word of a response, u + n, when it fits in 252 bits", async () => {
    const t = await verifier();
    const c = vectors.two_words;
    const other = BigInt(c.sig_z_word_other);
    expect(other).toBeLessThan(WORD_LIMIT);
    await t.expectPass(stored(c));
    await t.expectPass(input(point(c.ak), point(c.sig_r), other, BigInt(c.m)));
  });

  it("a signature whose challenge hash has a second 255-bit pattern, under the canonical one", async () => {
    const c = vectors.alias;
    expect(aliasBits(BigInt(c.c))).not.toBeNull();
    await (await verifier()).expectPass(stored(c));
  });

  it("the identity as commitment from the key holder, who used the nonce 0", async () => {
    const [ak, m] = [point(HONEST.ak), BigInt(HONEST.m)];
    await (
      await verifier()
    ).expectPass(
      input(ak, IDENTITY, respond(BigInt(HONEST.sk), 0n, ak, IDENTITY, m), m),
    );
  });

  it("behind the key check, with each eighth of the key", async () => {
    const t = await main("SchnorrChecked");
    const eighth = eighthOf(point(HONEST.ak));
    for (const c of vectors.from_vectors.slice(0, 2))
      await t.expectPass(withEighth(stored(c), eighthOf(point(c.ak))));
    for (const [, torsion] of TORSION)
      await t.expectPass(withEighth(stored(HONEST), add(eighth, torsion)));
  });
});

describe("SchnorrVerify refuses", () => {
  const c = HONEST;
  const [sk, k, m] = [BigInt(c.sk), BigInt(c.k), BigInt(c.m)];
  const [ak, sigR, zWord] = [point(c.ak), point(c.sig_r), BigInt(c.sig_z_word)];

  it("another message", async () => {
    const t = await verifier();
    await refused(t, input(ak, sigR, zWord, mod(m + 1n)), CHECK.x);
    await refused(t, input(ak, sigR, zWord, 0n), CHECK.x);
  });

  it("another key", async () => {
    const t = await verifier();
    const otherKey = point(vectors.from_vectors[1].ak);
    expect(samePoint(otherKey, ak)).toBe(false);
    await refused(t, input(otherKey, sigR, zWord, m), CHECK.x);
    await refused(t, input(mul(2n, ak), sigR, zWord, m), CHECK.x);
  });

  it("the opposite key with the key's signature, as it is and with every part negated", async () => {
    const t = await verifier();
    await refused(t, input(neg(ak), sigR, zWord, m), CHECK.x);
    await refused(
      t,
      input(neg(ak), neg(sigR), scalarWord(-BigInt(c.sig_z)), m),
      CHECK.x,
    );
    await refused(
      t,
      input(neg(ak), sigR, respond(sk, k, neg(ak), sigR, m), m),
      CHECK.x,
    );
  });

  for (const [order, torsion] of TORSION) {
    it(`a commitment moved by a point of order ${order}, with the old response and with one made for it`, async () => {
      const t = await verifier();
      const moved = add(sigR, torsion);
      expect(onCurve(moved)).toBe(true);
      expect(samePoint(mul(BigInt(order), torsion), IDENTITY)).toBe(true);
      await refused(t, input(ak, moved, zWord, m), CHECK.x);
      await refused(
        t,
        input(ak, moved, respond(sk, k, ak, moved, m), m),
        CHECK.x,
      );
      await refused(
        t,
        input(ak, torsion, respond(sk, 0n, ak, torsion, m), m),
        CHECK.x,
      );
    });
  }

  it("the identity as commitment with the response 0, and with the word 0", async () => {
    const t = await verifier();
    const zero = BigInt(vectors.zero_word);
    expect(samePoint(mul(mod(OFFSET + zero, N), G), IDENTITY)).toBe(true);
    await refused(t, input(ak, IDENTITY, zero, m), CHECK.x);
    await refused(t, input(ak, IDENTITY, 0n, m), CHECK.x);
  });

  it("a commitment off the curve", async () => {
    const t = await verifier();
    const off: Point = [mod(sigR[0] + 1n), sigR[1]];
    expect(onCurve(off)).toBe(false);
    await refused(t, input(ak, off, zWord, m), CHECK.x);
    await refused(t, input(ak, off, respond(sk, k, ak, off, m), m), CHECK.x);
  });

  it("a signature made with the full challenge c mod n", async () => {
    const t = await verifier();
    for (const p of vectors.port_rule) {
      await refused(
        t,
        input(point(p.ak), point(p.sig_r), BigInt(p.sig_z_word), BigInt(p.m)),
        CHECK.x,
      );
      await refused(
        t,
        input(point(p.ak), point(p.sig_r), BigInt(p.sig_z), BigInt(p.m)),
        CHECK.x,
      );
    }
    const own = signWith(sk, k, m, (hash) => hash % N);
    expect(own.z).not.toBe(BigInt(c.sig_z));
    await refused(t, input(own.ak, own.sigR, scalarWord(own.z), m), CHECK.x);
  });

  it("a signature made with the second 255-bit pattern of the challenge hash", async () => {
    const a = vectors.alias;
    const lifted = BigInt(a.c) + R;
    const e = (OFFSET + (lifted % WORD_LIMIT)) % N;
    expect(e).toBe(BigInt(a.alias_e));
    expect(scalarWord(BigInt(a.k) + e * BigInt(a.sk))).toBe(
      BigInt(a.alias_sig_z_word),
    );
    await refused(
      await verifier(),
      input(
        point(a.ak),
        point(a.sig_r),
        BigInt(a.alias_sig_z_word),
        BigInt(a.m),
      ),
      CHECK.x,
    );
  });

  it("a response bit that is not 0 or 1", async () => {
    const t = await verifier();
    for (const [i, v] of [
      [0, 2n],
      [100, R - 1n],
      [251, 2n],
    ] as [number, bigint][]) {
      const bad = input(ak, sigR, zWord, m);
      bad.sig_z_bits[i] = v;
      await refused(t, bad, CHECK.bits);
    }
  });
});

describe("the subgroup tag of the key", () => {
  it("does not compile a key that no SubgroupPoint returned", async () => {
    const dir = root({
      id: "untagged-key",
      target: `${MAIN}.circom`,
      find: "    component key = SchnorrTagOnly();\n    key.p <== ak;\n    component verify = SchnorrVerify();\n    verify.ak <== key.out;\n",
      replace:
        "    component verify = SchnorrVerify();\n    verify.ak <== ak;\n",
    });
    await expect(main("SchnorrAlone", dir)).rejects.toThrow(
      /Missing tag: input signal ak requires tag subgroup/,
    );
  });

  for (const [order, torsion] of TORSION) {
    it(`stands for the key check: without it a key with a part of order ${order} signs, behind it no eighth passes`, async () => {
      const ground = groundSignature(BigInt(order), torsion);
      const [prime, torn] = [mul(SK, G), point(ground.ak)];
      expect(samePoint(mul(N, torn), mul(N, torsion))).toBe(true);
      expect(samePoint(mul(N, torn), IDENTITY)).toBe(false);
      await (await verifier()).expectPass(ground);
      const checked = await main("SchnorrChecked");
      for (const eighth of [
        eighthOf(prime),
        add(eighthOf(prime), torsion),
        torn,
        IDENTITY,
      ]) {
        await refused(checked, withEighth(ground, eighth), KEY_CHECK);
      }
    });
  }
});

describe("SchnorrVerify forged witnesses", () => {
  const honest = stored(vectors.alias);
  const hash = BigInt(vectors.alias.c);

  it("a response bit of 2 or r - 1", async () => {
    const t = await verifier();
    for (const i of [0, 1, 3 * FORGED_WINDOW, 250, 251]) {
      await forge(t, honest, { [`main.sig_z_bits[${i}]`]: 2n });
      await forge(t, honest, { [`main.sig_z_bits[${i}]`]: R - 1n });
      await forge(t, honest, {
        [`main.verify.z[${i}]`]: 1n - honest.sig_z_bits[i],
      });
    }
  });

  it("the bits of c + r in the challenge split", async () => {
    const t = await verifier();
    const canonical = bits(hash, 255);
    const lifted = aliasBits(hash);
    if (lifted === null)
      throw new Error("the alias vector has no second bit pattern");
    const over = (values: bigint[]): { [name: string]: bigint } =>
      Object.fromEntries(values.map((b, i) => [`main.verify.c_bits[${i}]`, b]));
    expect(await accepts(t, honest, over(canonical))).toBe(true);
    await forge(t, honest, over(lifted));
  });

  it("one flipped challenge bit, used or not", async () => {
    const t = await verifier();
    for (const i of [0, 1, 2, 251, 252, 253, 254])
      await forge(t, honest, {
        [`main.verify.c_bits[${i}]`]: 1n - ((hash >> BigInt(i)) & 1n),
      });
    for (const i of [0, 251])
      await forge(t, honest, { [`main.verify.u_e[${i}]`]: 2n });
  });

  it("another challenge hash, product or sum", async () => {
    const t = await verifier();
    await forge(t, honest, { "main.verify.c": mod(hash + 1n) });
    await forge(t, honest, { "main.verify.c": mod(hash + (1n << 252n)) });
    for (const name of ["z_g", "e_ak", "r_calc"]) {
      for (const i of [0, 1])
        await forge(t, honest, { [`main.verify.${name}[${i}]`]: 5n });
    }
    await forge(t, honest, {
      "main.verify.r_calc[0]": 1n,
      "main.verify.r_calc[1]": 0n,
    });
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template} is ${b.nonlinear} + ${b.linear}, the tag of its key costing nothing`, async () => {
      expect(b.template).toBe(TEMPLATE);
      const t = await tester("count", {
        file: MAIN,
        template: "SchnorrAlone",
        opt: 2,
        root: ROOT,
        dirBuild: path.join(path.dirname(ROOT), "build"),
      });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }
});

plantedFaults("schnorr", { root: ROOT });

/**
 * A response whose window FORGED_WINDOW is (b, 0, 0) with b off {0, 1}: the table lookup is linear in b, and at this b
 * the line through entries 0 and 1 (digits -7 and -5) meets the curve again, at the multiple 12. The other bits make up
 * for the 19 steps of difference, so the equation holds for a response that is not a bit string.
 */
function nonBooleanResponse(): Input {
  const unit = mod((1n << BigInt(3 * FORGED_WINDOW)) * inv(2n, N), N);
  const entry = (digit: bigint): bigint => montU(mul(mod(digit * unit, N), G));
  const b = mod((entry(12n) - entry(-7n)) * inv(entry(-5n) - entry(-7n)));
  expect(b === 0n || b === 1n).toBe(false);
  for (let m = 0n; m < GRIND_LIMIT; m++) {
    const s = sign(SK, K, m);
    const made = mod(s.z - 19n * unit, N);
    for (const word of [scalarWord(made), otherWord(made)]) {
      if (word === null || ((word >> BigInt(3 * FORGED_WINDOW)) & 7n) !== 0n)
        continue;
      const forged = input(s.ak, s.sigR, word, m);
      forged.sig_z_bits[3 * FORGED_WINDOW] = b;
      return forged;
    }
  }
  throw new Error(
    `no message below ${GRIND_LIMIT} gives a response with an empty window ${FORGED_WINDOW}`,
  );
}

function aliasChallenge(): Input {
  const a = vectors.alias;
  return input(
    point(a.ak),
    point(a.sig_r),
    BigInt(a.alias_sig_z_word),
    BigInt(a.m),
  );
}

/** A response for the commitment [k]G, shown to the circuit with one coordinate negated. */
function wrongCommitment(negated: 0 | 1): Input {
  const m = 11n;
  const s = sign(SK, K, m);
  const shown: Point =
    negated === 0 ? [mod(-s.sigR[0]), s.sigR[1]] : [s.sigR[0], mod(-s.sigR[1])];
  expect(onCurve(shown)).toBe(true);
  return input(s.ak, shown, respond(SK, K, s.ak, shown, m), m);
}

/** A signature made without the key, for a challenge that does not depend on the commitment: R = [z]G - [e]ak for any z. */
function keylessSignature(): Input {
  const ak = point(HONEST.ak);
  const [m, zWord] = [11n, 0x5eedn];
  const e = challengeScalar(
    sponge(0n, [SCHNORR_DOMAIN, 0n, 0n, ak[0], ak[1], m]),
  );
  return input(
    ak,
    add(mul(mod(OFFSET + zWord, N), G), neg(mul(e, ak))),
    zWord,
    m,
  );
}

type Forgery = {
  wrapper: Wrapper;
  forged: Input;
  /** where the real main stops on the forged input. */
  stop: RegExp;
  /** whether the fault leaves honest signatures valid. */
  keepsHonest: boolean;
};

const FORGERIES: { [name: string]: () => Forgery } = {
  nonBooleanResponse: () => ({
    wrapper: "SchnorrAlone",
    forged: nonBooleanResponse(),
    stop: CHECK.bits,
    keepsHonest: true,
  }),
  aliasChallenge: () => ({
    wrapper: "SchnorrAlone",
    forged: aliasChallenge(),
    stop: CHECK.x,
    keepsHonest: true,
  }),
  wrongCommitmentX: () => ({
    wrapper: "SchnorrAlone",
    forged: wrongCommitment(0),
    stop: CHECK.x,
    keepsHonest: true,
  }),
  wrongCommitmentY: () => ({
    wrapper: "SchnorrAlone",
    forged: wrongCommitment(1),
    stop: CHECK.y,
    keepsHonest: true,
  }),
  keylessSignature: () => ({
    wrapper: "SchnorrAlone",
    forged: keylessSignature(),
    stop: CHECK.x,
    keepsHonest: false,
  }),
  tornKey: () => ({
    wrapper: "SchnorrChecked",
    forged: withEighth(
      groundSignature(8n, point(vectors.torsion.order8)),
      eighthOf(mul(SK, G)),
    ),
    stop: KEY_CHECK,
    keepsHonest: true,
  }),
};

describe("planted faults with a forged input: schnorr", () => {
  it("names a forgery for every fault", () => {
    expect(inputFaults.map((f) => f.forgery).sort()).toEqual(
      Object.keys(FORGERIES).sort(),
    );
  });

  for (const fault of inputFaults) {
    it(
      fault.id,
      async () => {
        const { wrapper, forged, stop, keepsHonest } =
          FORGERIES[fault.forgery]();
        await refused(await main(wrapper), forged, stop);
        const mutant = await main(wrapper, root(fault));
        await mutant.expectConstraintPass(
          await mutant.calculateWitness(forged),
        );
        await mutant.expectFail({ ...forged, m: mod(forged.m + 1n) });
        expect(aliasBits(BigInt(HONEST.c))).toBeNull();
        const honest =
          wrapper === "SchnorrChecked"
            ? withEighth(stored(HONEST), eighthOf(point(HONEST.ak)))
            : stored(HONEST);
        if (keepsHonest) await mutant.expectPass(honest);
        else await mutant.expectFail(honest);
      },
      FAULT_TIMEOUT_MS,
    );
  }
});
