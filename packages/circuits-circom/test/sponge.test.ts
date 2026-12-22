// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import budgets from "./budgets/sponge.json";
import {
  accepts,
  forge,
  mod,
  plantedFaults,
  R,
  type Tester,
  tester,
} from "./harness";
import vectors from "./vectors/hash.json";

const FILE = "lib/sponge";
const TAG = new Map(vectors.tags.map((t) => [t.fn, BigInt(t.value)]));
const TAG_FN: { [name: string]: string } = {
  ENC: "tagEnc",
  ENC_CORE: "tagEncCore",
  OWNER: "tagOwner",
  OWNER_ACCOUNT: "tagOwnerAccount",
};

function tag(name: string): bigint {
  const value = TAG.get(TAG_FN[name] ?? "");
  if (value === undefined) throw new Error(`no tag ${name}`);
  return value;
}

const hash = (t: bigint, n: number): Promise<Tester> =>
  tester("hash", { file: FILE, template: "Hash", params: [t, n] });

describe("Hash", () => {
  it("covers every length 0 to 9 with tag 0 and a real tag", () => {
    for (let n = 0; n <= 9; n++) {
      const tags = new Set(
        vectors.hash.filter((v) => v.n === n).map((v) => BigInt(v.tag)),
      );
      expect(tags.has(0n)).toBe(true);
      expect(tags.size).toBeGreaterThanOrEqual(2);
    }
  });

  for (const n of [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]) {
    it(`equals the second model for ${n} words`, async () => {
      for (const v of vectors.hash.filter((h) => h.n === n)) {
        await (
          await hash(BigInt(v.tag), n)
        ).expectPass({ in: v.in.map(BigInt) }, { out: BigInt(v.out) });
      }
    });
  }

  it("gives the known answers of the statement spec", async () => {
    const spec: [bigint, bigint[], bigint][] = [
      [
        0n,
        [1n, 2n, 3n],
        0x2d7646f06bef55390756551de81098ad1871b4a3362bc898c1e82bf3d3d7dbefn,
      ],
      [
        tag("OWNER"),
        [1n, 2n, 3n],
        0x3be55bc8f3e3c8498ac5bccc3600b7303c9ddcdf8a13991960ff6b7d9e194a8an,
      ],
      [
        0n,
        [],
        0x447e7f6236dfaf8f3ddf7f0cd38eae309b9bff95f4ea6ecf2a46d106abd0623cn,
      ],
    ];
    for (const [t, xs, out] of spec)
      await (await hash(t, xs.length)).expectPass({ in: xs }, { out });
  });

  it("refuses a forged output and a forged absorbed word", async () => {
    const v = vectors.hash.find((h) => h.n === 4 && h.tag_name !== "0")!;
    const t = await hash(BigInt(v.tag), 4);
    const input = { in: v.in.map(BigInt) };
    await forge(t, input, { "main.out": mod(BigInt(v.out) + 1n) });
    await forge(t, input, { "main.p[1].in[0]": 7n });
    await forge(t, input, { "main.p[0].in[3]": 1n });
  });

  it("refuses to compile with a tag of 2^64 or above", async () => {
    await expect(hash((1n << 64n) - 1n, 3)).resolves.toBeDefined();
    await expect(hash(1n << 64n, 3)).rejects.toThrow();
    await expect(hash(R - 1n, 3)).rejects.toThrow();
  });
});

describe("Hash3Or3", () => {
  const owner = (): Promise<Tester> =>
    tester("hash3or3", {
      file: FILE,
      template: "Hash3Or3",
      params: [tag("OWNER"), tag("OWNER_ACCOUNT")],
    });

  it("equals the tagged hash of the picked triple", async () => {
    const t = await owner();
    for (const v of vectors.hash3or3) {
      expect([v.tag_a, v.tag_b]).toEqual(["OWNER", "OWNER_ACCOUNT"]);
      await t.expectPass(
        { pick: BigInt(v.pick), a: v.a.map(BigInt), b: v.b.map(BigInt) },
        { out: BigInt(v.out) },
      );
    }
  });

  it("refuses a forged selected word, capacity word and output", async () => {
    const t = await owner();
    for (const v of vectors.hash3or3) {
      const input = {
        pick: BigInt(v.pick),
        a: v.a.map(BigInt),
        b: v.b.map(BigInt),
      };
      for (let i = 0; i < 3; i++)
        await forge(t, input, { [`main.w[${i}]`]: 9n });
      const other =
        3n * (1n << 64n) + (v.pick ? tag("OWNER") : tag("OWNER_ACCOUNT"));
      await forge(t, input, { "main.p.in[3]": other });
      await forge(t, input, { "main.out": mod(BigInt(v.out) + 1n) });
    }
  });

  it("leaves the boolean check of pick to the caller", async () => {
    const t = await owner();
    const [v] = vectors.hash3or3;
    const w = await t.calculateWitness({
      pick: 2n,
      a: v.a.map(BigInt),
      b: v.b.map(BigInt),
    });
    await t.expectConstraintPass(w);
  });
});

describe("Keystream and Encrypt", () => {
  for (const n of [5, 7]) {
    it(`Keystream(TAG, ${n}) equals the second model`, async () => {
      for (const v of vectors.keystream.filter((k) => k.n === n)) {
        const t = await tester("keystream", {
          file: FILE,
          template: "Keystream",
          params: [tag(v.tag), n],
        });
        await t.expectPass(
          { cek: BigInt(v.cek), seed: BigInt(v.seed) },
          { out: v.out.map(BigInt) },
        );
      }
    });

    it(`Encrypt(TAG, ${n}) equals the second model`, async () => {
      for (const v of vectors.encrypt.filter((k) => k.n === n)) {
        const t = await tester("encrypt", {
          file: FILE,
          template: "Encrypt",
          params: [tag(v.tag), n],
        });
        await t.expectPass(
          { cek: BigInt(v.cek), seed: BigInt(v.seed), pt: v.pt.map(BigInt) },
          { ct: v.ct.map(BigInt) },
        );
      }
    });
  }

  it("gives the keystream known answers of the statement spec", async () => {
    const t = await tester("keystream", {
      file: FILE,
      template: "Keystream",
      params: [tag("ENC"), 7],
    });
    const w = await t.calculateWitness({ cek: 0x1234n, seed: 0x5678n });
    const { out } = await t.readWitnessSignals(w, ["out"]);
    if (!Array.isArray(out)) throw new Error("out is not an array signal");
    expect([out[0], out[3], out[6]]).toEqual([
      0x227e2dbaa88023402a54c72cba701623a724e373d9e10decb6675e40fcfdbc9cn,
      0x056ffe21dbe70aa1bc3bf1596ad8551ee21d872883b6ecf79a82efde880253c2n,
      0x4c67c82c5ff471fa598d8de7b2f1be29a82b80041cfd7631203460af5d395cfen,
    ]);
  });

  it("refuses a forged keystream word, state word and ciphertext word", async () => {
    const v = vectors.encrypt.find((e) => e.n === 7)!;
    const t = await tester("encrypt", {
      file: FILE,
      template: "Encrypt",
      params: [tag(v.tag), 7],
    });
    const input = {
      cek: BigInt(v.cek),
      seed: BigInt(v.seed),
      pt: v.pt.map(BigInt),
    };
    for (let i = 0; i < 7; i++) {
      await forge(t, input, { [`main.ct[${i}]`]: mod(BigInt(v.ct[i]) + 1n) });
      await forge(t, input, { [`main.ks[${i}]`]: 3n });
    }
    await forge(t, input, { "main.pt[6]": mod(BigInt(v.pt[6]) + 1n) });
  });

  it("refuses a hash capacity word in the keystream", async () => {
    const k = await tester("keystream", {
      file: FILE,
      template: "Keystream",
      params: [tag("ENC"), 5],
    });
    expect(
      await accepts(
        k,
        { cek: 1n, seed: 2n },
        { "main.p[0].in[3]": tag("ENC") },
      ),
    ).toBe(true);
    await forge(
      k,
      { cek: 1n, seed: 2n },
      { "main.p[0].in[3]": (1n << 64n) + tag("ENC") },
    );
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template}(${b.params.join(", ")}) is ${b.nonlinear} + ${b.linear}`, async () => {
      const t = await tester("count", {
        file: FILE,
        template: b.template,
        params: b.params.map(BigInt),
        opt: 2,
      });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }
});

plantedFaults("sponge");
