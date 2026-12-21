// SPDX-License-Identifier: Apache-2.0
import { beforeAll, describe, expect, it } from "vitest";
import {
  accepts,
  type Forgery,
  forge,
  mod,
  N,
  plantedFaults,
  R,
  type Tester,
  tester,
} from "./harness";

/** A curve point in statement order: [x, y] = [Edwards y, Edwards x]. */
type Point = readonly [bigint, bigint];

// Jubjub -ex^2 + ey^2 = 1 + d ex^2 ey^2 and its generator, from gnark-crypto ecc/bls12-381/twistededwards.
const D =
  19257038036680949359750312669786877991949435402254120286184196891950884077233n;
const G: Point = [
  13262374693698910701929044844600465831413122818447359594527400194675274060458n,
  8076246640662884909881801758704306714034609987455869804520522091855516602923n,
];
const IDENTITY: Point = [1n, 0n];
const ORDER_2: Point = [R - 1n, 0n];

function pow(base: bigint, exponent: bigint, m: bigint = R): bigint {
  let acc = 1n;
  let b = mod(base, m);
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) acc = (acc * b) % m;
    b = (b * b) % m;
  }
  return acc;
}

const inverse = (x: bigint, m: bigint = R): bigint => pow(x, m - 2n, m);
const same = (p: Point, q: Point): boolean => p[0] === q[0] && p[1] === q[1];

function onCurve([ey, ex]: Point): boolean {
  return mod(ey * ey - ex * ex - 1n - D * mod(ex * ex) * mod(ey * ey)) === 0n;
}

function add([y1, x1]: Point, [y2, x2]: Point): Point {
  const t = mod(D * mod(x1 * x2) * mod(y1 * y2));
  return [
    mod((y1 * y2 + x1 * x2) * inverse(1n - t)),
    mod((x1 * y2 + y1 * x2) * inverse(1n + t)),
  ];
}

function mul(s: bigint, p: Point): Point {
  let acc = IDENTITY;
  let base = p;
  for (let k = s; k > 0n; k >>= 1n) {
    if (k & 1n) acc = add(acc, base);
    base = add(base, base);
  }
  return acc;
}

/** Tonelli and Shanks for r - 1 = 2^32 * odd; null when x is not a square. */
function sqrt(x: bigint): bigint | null {
  if (x === 0n) return 0n;
  if (pow(x, (R - 1n) / 2n) !== 1n) return null;
  const odd = (R - 1n) >> 32n;
  let nonSquare = 2n;
  while (pow(nonSquare, (R - 1n) / 2n) === 1n) nonSquare++;
  let c = pow(nonSquare, odd);
  let root = pow(x, (odd + 1n) / 2n);
  let t = pow(x, odd);
  let m = 32;
  while (t !== 1n) {
    let i = 0;
    for (let u = t; u !== 1n; u = mod(u * u)) i++;
    const b = pow(c, 1n << BigInt(m - i - 1));
    root = mod(root * b);
    c = mod(b * b);
    t = mod(t * c);
    m = i;
  }
  return root;
}

/** A point of order 8: [n]P for the first curve point P whose cofactor part has full order. */
function order8(): Point {
  for (let ey = 2n; ; ey++) {
    const ex = sqrt(mod((ey * ey - 1n) * inverse(1n + D * mod(ey * ey))));
    if (ex === null) continue;
    const t = mul(N, [ey, ex]);
    if (!same(mul(4n, t), IDENTITY)) return t;
  }
}

const ORDER_8 = order8();
const ORDER_4 = add(ORDER_8, ORDER_8);
const TORSION = Array.from({ length: 8 }, (_, i) => mul(BigInt(i), ORDER_8));

const eighthOf = (key: Point): Point => mul(inverse(8n, N), key);
const honest = (key: Point, eighth: Point = eighthOf(key)) => ({
  compliance_pubkey_x_in: key[0],
  compliance_pubkey_y_in: key[1],
  compliance_pk_eighth: [...eighth],
});

const quotient = (a: bigint, b: bigint): bigint => mod(a * inverse(b));

/** Every wire of the circuit for any key and eighth, with the circuit's doubling formula and nothing checked. */
function wires(key: Point, eighth: Point): Forgery {
  const out: Forgery = {};
  const point = (name: string, p: Point): void => {
    out[`${name}[0]`] = p[0];
    out[`${name}[1]`] = p[1];
  };
  const squares = (name: string, [ey, ex]: Point): void => {
    out[`${name}.xx`] = mod(ex * ex);
    out[`${name}.yy`] = mod(ey * ey);
  };
  out["main.compliance_pubkey_x_in"] = out["main.compliance_pubkey_x"] = key[0];
  out["main.compliance_pubkey_y_in"] = out["main.compliance_pubkey_y"] = key[1];
  point("main.compliance_pk_eighth", eighth);
  point("main.key.p", key);
  point("main.key.out", key);
  point("main.key.eighth", eighth);
  point("main.key.oct.p", eighth);
  point("main.key.oct.on.p", eighth);
  squares("main.key.oct.on", eighth);
  let p = eighth;
  for (let i = 0; i < 3; i++) {
    const name = `main.key.oct.dbl[${i}]`;
    const [ey, ex] = p;
    const xx = mod(ex * ex);
    const yy = mod(ey * ey);
    point(`${name}.p`, p);
    squares(name, p);
    out[`${name}.sq`] = mod((ex + ey) * (ex + ey));
    p = [quotient(xx + yy, 2n - yy + xx), quotient(2n * ex * ey, yy - xx)];
    point(`${name}.out`, p);
  }
  point("main.key.oct.out", p);
  point("main.key.nz.p", key);
  out["main.key.nz.inv"] = inverse(key[1]);
  return out;
}

const SECRETS = [
  1n,
  2n,
  8n,
  N - 1n,
  (1n << 251n) + 1n,
  0x05c1d3b2a49687f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778n,
  0x0a9b8c7d6e5f40312233445566778899aabbccddeeff00112233445566778899n,
  pow(7n, 0x1234567890abcdefn, N),
];
const KEY = mul(SECRETS[5], G);
const OTHER = mul(SECRETS[6], G);

const BAD: [string, Point][] = [
  ["off the curve", [KEY[0], mod(KEY[1] + 1n)]],
  ["the identity", IDENTITY],
  ["of order 2", ORDER_2],
  ["of order 4", ORDER_4],
  ["of order 8", ORDER_8],
  ["G plus the point of order 2", add(G, ORDER_2)],
];

describe("Jubjub model", () => {
  it("has the generator in the prime-order subgroup and torsion points of the stated orders", () => {
    expect(onCurve(G)).toBe(true);
    expect(mul(N, G)).toEqual(IDENTITY);
    expect(TORSION.every(onCurve)).toBe(true);
    expect(mul(2n, ORDER_4)).toEqual(ORDER_2);
    expect(mul(4n, ORDER_8)).toEqual(ORDER_2);
    expect(new Set(TORSION.map(String)).size).toBe(8);
    expect(onCurve(BAD[0][1])).toBe(false);
    expect(same(mul(N, BAD[5][1]), IDENTITY)).toBe(false);
  });
});

describe("ComplianceKey", () => {
  let circuit: Tester;

  beforeAll(async () => {
    circuit = await tester("ComplianceKey", {
      file: "compliance_key",
      template: "ComplianceKey",
    });
  });

  it("publishes the key as words 1 and 2 of the witness, in order", async () => {
    for (const s of SECRETS) {
      const key = mul(s, G);
      await circuit.expectPass(honest(key), {
        compliance_pubkey_x: key[0],
        compliance_pubkey_y: key[1],
      });
      expect((await circuit.calculateWitness(honest(key))).slice(0, 3)).toEqual(
        [1n, ...key],
      );
    }
  });

  it("publishes the same words for each of the eight points Q with [8]Q = key", async () => {
    for (const t of TORSION) {
      await circuit.expectPass(honest(KEY, add(eighthOf(KEY), t)), {
        compliance_pubkey_x: KEY[0],
        compliance_pubkey_y: KEY[1],
      });
    }
  });

  it("accepts a full set of model wires for another valid key, so the forgeries below miss no wire", async () => {
    expect(
      await accepts(circuit, honest(KEY), wires(OTHER, eighthOf(OTHER))),
    ).toBe(true);
  });

  it.each(BAD)(
    "refuses a key %s with every wire forged, whatever the eighth point",
    async (_, key) => {
      for (const eighth of [eighthOf(KEY), eighthOf(G), ...TORSION])
        await forge(circuit, honest(KEY), wires(key, eighth));
    },
  );

  it("refuses a valid key with the eighth point of another key", async () => {
    await forge(circuit, honest(KEY), wires(KEY, eighthOf(OTHER)));
  });

  it("refuses an eighth point off the curve, with the key its doublings lead to", async () => {
    const eighth: Point = [2n, 3n];
    const w = wires(IDENTITY, eighth);
    const key: Point = [
      BigInt(w["main.key.oct.out[0]"]),
      BigInt(w["main.key.oct.out[1]"]),
    ];
    await forge(circuit, honest(KEY), wires(key, eighth));
  });

  it("refuses each forged hint", async () => {
    const hints = [
      "main.key.nz.inv",
      ...[0, 1, 2].flatMap((i) => [
        `main.key.oct.dbl[${i}].out[0]`,
        `main.key.oct.dbl[${i}].out[1]`,
      ]),
    ];
    const values = wires(KEY, eighthOf(KEY));
    for (const hint of hints) {
      await forge(circuit, honest(KEY), { [hint]: BigInt(values[hint]) + 1n });
      await forge(circuit, honest(KEY), { [hint]: 0n });
    }
  });

  it("refuses an output word that differs from the checked key", async () => {
    await forge(circuit, honest(KEY), {
      "main.compliance_pubkey_x": KEY[0] + 1n,
    });
    await forge(circuit, honest(KEY), { "main.compliance_pubkey_y": -KEY[1] });
  });
});

plantedFaults("compliance_key");
