// SPDX-License-Identifier: Apache-2.0
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/poseidon2.json";
import { forge, mod, plantedFaults, type Tester, tester } from "./harness";
import vectors from "./vectors/hash.json";

const FILE = "lib/poseidon2";
const REFERENCE_KNOWN_ANSWER = [
  0x28ff6c4edf9768c08ae26290487e93449cc8bc155fc2fad92a344adceb3ada6dn,
  0x0e56f2b6fad25075aa93560185b70e2b180ed7e269159c507c288b6747a0db2dn,
  0x6d8196f28da6006bb89b3df94600acdc03d0ba7c2b0f3f4409a54c1db6bf30d0n,
  0x07cfb49540ee456cce38b8a7d1a930a57ffc6660737f6589ef184c5e15334e36n,
];

describe("Poseidon2Perm", () => {
  let perm: Tester;

  beforeAll(async () => {
    perm = await tester("perm", { file: FILE, template: "Poseidon2Perm" });
  });

  it("gives the published known answer for [0, 1, 2, 3]", async () => {
    await perm.expectPass(
      { in: [0n, 1n, 2n, 3n] },
      { out: REFERENCE_KNOWN_ANSWER },
    );
  });

  it("equals the second model on edge and random states", async () => {
    expect(vectors.perm.length).toBeGreaterThanOrEqual(5);
    for (const v of vectors.perm)
      await perm.expectPass(
        { in: v.in.map(BigInt) },
        { out: v.out.map(BigInt) },
      );
  });

  it("refuses a forged value in every power of every S-box and in every output word", async () => {
    const input = { in: [0n, 1n, 2n, 3n] };
    for (let k = 0; k < 88; k++) {
      for (const power of ["x2", "x4", "x5"])
        await forge(perm, input, { [`main.${power}[${k}]`]: 5n });
    }
    for (let i = 0; i < 4; i++)
      await forge(perm, input, {
        [`main.out[${i}]`]: mod(REFERENCE_KNOWN_ANSWER[i] + 1n),
      });
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template} is ${b.nonlinear} + ${b.linear}`, async () => {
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

plantedFaults("poseidon2");
