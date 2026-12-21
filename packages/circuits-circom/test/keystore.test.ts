// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/keystore.json";
import {
  forge,
  mod,
  PKG,
  plantedFaults,
  R,
  type Tester,
  tester,
} from "./harness";
import { type KsLeaf, liveSpendCommit, TWO_64 } from "./model/keystore";

type Vectors = {
  accounts: { slot: string; acc_secret: string; out: string }[];
  keys: {
    account_id: string;
    key: string[];
    spend: string;
    recovery: string;
  }[];
  leaves: { leaf: string[]; out: string }[];
};

const vectors: Vectors = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "vectors", "keystore.json"), "utf8"),
);
const ETA_MAX = TWO_64 - 1n;

const words = (xs: readonly string[]): bigint[] => xs.map(BigInt);
const leafWith = (pendingCommit: bigint, pendingEta: bigint): KsLeaf => [
  11n,
  3n,
  22n,
  33n,
  pendingCommit,
  pendingEta,
];
const signals = (leaf: KsLeaf, now: bigint) => ({ leaf: [...leaf], now });

describe("KsAccountId", () => {
  let t: Tester;
  beforeAll(async () => {
    t = await tester("account_id", {
      file: "lib/keystore",
      template: "KsAccountId",
    });
  });

  it("matches the second opinion", async () => {
    for (const v of vectors.accounts) {
      await t.expectPass(
        { slot: BigInt(v.slot), acc_secret: BigInt(v.acc_secret) },
        { out: BigInt(v.out) },
      );
    }
  });

  it("refuses a forged output and a forged input word", async () => {
    const [, one, swapped] = vectors.accounts;
    const input = {
      slot: BigInt(one.slot),
      acc_secret: BigInt(one.acc_secret),
    };
    await forge(t, input, { "main.out": BigInt(swapped.out) });
    await forge(t, input, { "main.slot": 3n });
    await forge(t, input, { "main.acc_secret": 3n });
  });
});

describe.each([
  { template: "KsKeyCommit", expected: "spend", other: "recovery" },
  { template: "KsRecoveryCommit", expected: "recovery", other: "spend" },
] as const)("$template", ({ template, expected, other }) => {
  let t: Tester;
  beforeAll(async () => {
    t = await tester(template, { file: "lib/keystore", template });
  });

  it("matches the second opinion", async () => {
    for (const v of vectors.keys) {
      expect(v.spend).not.toBe(v.recovery);
      await t.expectPass(
        { account_id: BigInt(v.account_id), key: words(v.key) },
        { out: BigInt(v[expected]) },
      );
    }
  });

  it("refuses the other commitment kind and every forged input word", async () => {
    const v = vectors.keys[3];
    const input = { account_id: BigInt(v.account_id), key: words(v.key) };
    await forge(t, input, { "main.out": BigInt(v[other]) });
    for (const name of ["main.account_id", "main.key[0]", "main.key[1]"])
      await forge(t, input, { [name]: 9n });
  });
});

describe("KsLeafHash", () => {
  let t: Tester;
  beforeAll(async () => {
    t = await tester("leaf_hash", {
      file: "lib/keystore",
      template: "KsLeafHash",
    });
  });

  it("matches the second opinion", async () => {
    for (const v of vectors.leaves)
      await t.expectPass({ leaf: words(v.leaf) }, { out: BigInt(v.out) });
  });

  it("refuses a forged output and every forged leaf word", async () => {
    const input = { leaf: words(vectors.leaves[1].leaf) };
    await forge(t, input, { "main.out": BigInt(vectors.leaves[2].out) });
    for (let i = 0; i < 6; i++)
      await forge(t, input, { [`main.leaf[${i}]`]: 9n });
  });
});

describe("KsLiveSpendCommit", () => {
  let t: Tester;
  beforeAll(async () => {
    t = await tester("live_commit", {
      file: "lib/keystore",
      template: "KsLiveSpendCommit",
    });
  });

  it("switches to the pending commitment exactly at its eta", async () => {
    const cases: [KsLeaf, bigint, bigint][] = [
      [leafWith(44n, 1000n), 999n, 22n],
      [leafWith(44n, 1000n), 1000n, 44n],
      [leafWith(44n, 1000n), 1001n, 44n],
      [leafWith(44n, 0n), 0n, 44n],
      [leafWith(44n, 1n), 0n, 22n],
      [leafWith(1n, 5n), 5n, 1n],
      [leafWith(R - 1n, 5n), 5n, R - 1n],
      [leafWith(44n, ETA_MAX), 0n, 22n],
      [leafWith(44n, ETA_MAX), ETA_MAX - 1n, 22n],
      [leafWith(44n, ETA_MAX), ETA_MAX, 44n],
      [leafWith(44n, 0n), ETA_MAX, 44n],
      [leafWith(0n, 0n), 0n, 22n],
      [leafWith(0n, 0n), ETA_MAX, 22n],
      [leafWith(0n, 1000n), 999n, 22n],
      [leafWith(0n, 1000n), 1000n, 22n],
      [leafWith(0n, 1000n), 1001n, 22n],
    ];
    for (const [leaf, now, live] of cases) {
      expect(liveSpendCommit(leaf, now)).toBe(live);
      await t.expectPass(signals(leaf, now), { live });
    }
  });

  it("matches the model around the eta of pseudo-random leaves", async () => {
    let state = 0x9e3779b97f4a7c15n;
    const next = (): bigint =>
      (state = (state * 0x5851f42d4c957f2dn + 0x14057b7ef767814fn) % TWO_64);
    for (let i = 0; i < 20; i++) {
      const eta = 1n + (next() % (TWO_64 - 2n));
      const leaf: KsLeaf = [
        next(),
        next(),
        mod(next() ** 4n),
        next(),
        i % 5 === 0 ? 0n : mod(next() ** 4n),
        eta,
      ];
      for (const now of [eta - 1n, eta, eta + 1n, next()]) {
        await t.expectPass(signals(leaf, now), {
          live: liveSpendCommit(leaf, now),
        });
      }
    }
  });

  it("refuses an eta of 2^64 or more", async () => {
    for (const eta of [TWO_64, TWO_64 + 1n, R - 1n]) {
      expect(() => liveSpendCommit(leafWith(44n, eta), 0n)).toThrow(RangeError);
      await t.expectFail(signals(leafWith(44n, eta), 0n));
      await t.expectFail(signals(leafWith(0n, eta), 0n));
    }
  });

  it("refuses an out-of-range eta that keeps the honest comparison", async () => {
    await forge(t, signals(leafWith(44n, ETA_MAX), ETA_MAX - 1n), {
      "main.now": ETA_MAX,
      "main.leaf[5]": TWO_64,
    });
    await forge(t, signals(leafWith(44n, 0n), 1n), {
      "main.now": 0n,
      "main.leaf[5]": R - 1n,
    });
  });

  it("refuses a forged selector in both directions, a non-boolean selector and a forged result", async () => {
    const early = signals(leafWith(44n, 1000n), 999n);
    const due = signals(leafWith(44n, 1000n), 1000n);
    const none = signals(leafWith(0n, 0n), 1000n);
    await forge(t, early, { "main.pending_live": 1n, "main.live": 44n });
    await forge(t, due, { "main.pending_live": 0n, "main.live": 22n });
    await forge(t, none, { "main.pending_live": 1n, "main.live": 0n });
    await forge(t, early, { "main.pending_live": 2n, "main.live": 66n });
    await forge(t, early, { "main.pending_live": R - 1n, "main.live": 0n });
    await forge(t, early, { "main.live": 44n });
  });

  it("refuses a comparison or a zero test forged with everything after it", async () => {
    await forge(t, signals(leafWith(44n, 1000n), 999n), {
      "main.due.out": 1n,
      "main.pending_live": 1n,
      "main.live": 44n,
    });
    await forge(t, signals(leafWith(44n, 1000n), 1000n), {
      "main.due.out": 0n,
      "main.pending_live": 0n,
      "main.live": 22n,
    });
    await forge(t, signals(leafWith(44n, 1000n), 1000n), {
      "main.empty.inv": 0n,
      "main.empty.out": 1n,
      "main.pending_live": 0n,
      "main.live": 22n,
    });
    await forge(t, signals(leafWith(0n, 0n), 1000n), {
      "main.empty.out": 0n,
      "main.pending_live": 1n,
      "main.live": 0n,
    });
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template} is ${b.nonlinear} + ${b.linear}`, async () => {
      const t = await tester("count", {
        file: "lib/keystore",
        template: b.template,
        opt: 2,
      });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }
});

plantedFaults("keystore");
