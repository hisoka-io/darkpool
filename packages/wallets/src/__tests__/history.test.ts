import { getAddress } from "ethers";
import { describe, expect, it } from "vitest";
import { fixedBase, FR_MODULUS } from "../note/grumpkin";
import {
  assertPoolHistory,
  ComplianceKeyError,
  ComplianceKeyRing,
  type PoolHistory,
  PoolHistoryError,
  poolHistoryFromJson,
  poolHistoryToJson,
} from "../state";
import { TEST_POOL } from "./helpers/pool";
import { offSubgroup } from "./helpers/torsion";

describe("compliance key history", () => {
  it("keeps every announced key and finds a note's key by C_mint.x", async () => {
    const k1 = await fixedBase(5n);
    const k2 = await fixedBase(6n);
    const ring = ComplianceKeyRing.from([
      { version: 1n, key: k1 },
      { version: 2n, key: k2 },
    ]);
    expect(ring.byX(k1.x)).toEqual(k1);
    expect(ring.current()).toEqual({ version: 2n, key: k2 });
    expect(() => ring.byX(7n)).toThrow(ComplianceKeyError);
  });

  it("refuses a gap or reorder in versions, a point that is no key, a repeated x and an empty history", async () => {
    const k1 = await fixedBase(5n);
    const k2 = await fixedBase(6n);
    expect(() => ComplianceKeyRing.from([])).toThrow(ComplianceKeyError);
    expect(() => ComplianceKeyRing.from([{ version: 2n, key: k1 }])).toThrow(
      /missing or out of order/,
    );
    expect(() =>
      ComplianceKeyRing.from([
        { version: 1n, key: k1 },
        { version: 3n, key: k2 },
      ]),
    ).toThrow(/missing or out of order/);
    expect(() =>
      ComplianceKeyRing.from([{ version: 1n, key: { x: 0n, y: 0n } }]),
    ).toThrow(/not on Jubjub/);
    expect(() =>
      ComplianceKeyRing.from([{ version: 1n, key: { x: 1n, y: 0n } }]),
    ).toThrow(/is the identity/);
    expect(() =>
      ComplianceKeyRing.from([{ version: 1n, key: offSubgroup(k1) }]),
    ).toThrow(/outside the prime-order subgroup/);
    expect(() =>
      ComplianceKeyRing.from([
        { version: 1n, key: k1 },
        { version: 2n, key: { x: k1.x, y: FR_MODULUS - k1.y } },
      ]),
    ).toThrow(/repeats the x/);
  });
});

describe("pool history", () => {
  async function minimal(): Promise<PoolHistory> {
    const word = (i: number) => BigInt(i + 1);
    return {
      chainId: 1n,
      pool: TEST_POOL,
      complianceKeys: [{ version: 1n, key: await fixedBase(5n) }],
      actions: [
        {
          circuit: "deposit",
          nullifiers: [],
          record: [1n, 2n],
          outputs: [
            {
              kind: "self",
              position: 0n,
              leafIndex: 1n,
              leaf: 3n,
              ephX: 4n,
              ciphertext: [0, 1, 2, 3, 4].map(word),
            },
          ],
        },
        {
          circuit: "transfer",
          nullifiers: [9n],
          record: [1n, 2n],
          outputs: [
            {
              kind: "payment",
              position: 0n,
              leafIndex: 2n,
              leaf: 5n,
              tag: 6n,
              ephX: 7n,
              cekWrap: 8n,
              ciphertext: [0, 1, 2, 3, 4, 5, 6].map(word),
            },
            {
              kind: "self",
              position: 1n,
              leafIndex: 3n,
              leaf: 10n,
              ephX: 11n,
              ciphertext: [0, 1, 2, 3, 4].map(word),
            },
          ],
        },
      ],
      keystore: {
        address: getAddress("0x00000000000000000000000000000000000000a5"),
        root: 0x5n,
        events: [],
      },
    };
  }

  it("round-trips through its JSON form", async () => {
    const h = await minimal();
    const back = poolHistoryFromJson(poolHistoryToJson(h));
    expect(back).toEqual(h);
  });

  it("refuses a missing or reordered output, a wrong circuit shape, a short ciphertext and a non-canonical word", async () => {
    const h = await minimal();
    const [dep, tr] = h.actions;
    const withAction = (
      i: number,
      a: PoolHistory["actions"][number],
    ): PoolHistory => ({
      ...h,
      actions: h.actions.map((x, j) => (j === i ? a : x)),
    });
    expect(() => assertPoolHistory({ ...h, actions: [tr] })).toThrow(
      /expected 1/,
    );
    expect(() =>
      assertPoolHistory(
        withAction(1, { ...tr, outputs: [tr.outputs[1], tr.outputs[0]] }),
      ),
    ).toThrow(PoolHistoryError);
    expect(() =>
      assertPoolHistory(
        withAction(1, {
          ...tr,
          outputs: [
            { ...tr.outputs[1], position: 0n, leafIndex: 2n },
            { ...tr.outputs[1], leafIndex: 3n },
          ],
        }),
      ),
    ).toThrow(/transfer mints a payment output at position 0/);
    expect(() =>
      assertPoolHistory(withAction(1, { ...tr, nullifiers: [] })),
    ).toThrow(/0 nullifiers, which no transfer spends/);
    expect(() =>
      assertPoolHistory(withAction(0, { ...dep, outputs: [] })),
    ).toThrow(/0 outputs, which no deposit mints/);
    expect(() =>
      assertPoolHistory(
        withAction(0, {
          ...dep,
          outputs: [{ ...dep.outputs[0], ciphertext: [1n] }],
        }),
      ),
    ).toThrow(/carries 1 words/);
    expect(() =>
      assertPoolHistory(withAction(0, { ...dep, record: [FR_MODULUS, 0n] })),
    ).toThrow(/canonical/);
    expect(() =>
      assertPoolHistory(
        withAction(1, { ...tr, nullifiers: [FR_MODULUS + 9n] }),
      ),
    ).toThrow(/canonical/);
  });

  it("refuses JSON words that are not minimal lowercase hex and unknown kinds", async () => {
    const text = poolHistoryToJson(await minimal());
    expect(() =>
      poolHistoryFromJson(
        text.replace('"chainId": "0x1"', '"chainId": "0x01"'),
      ),
    ).toThrow(/minimal lowercase/);
    expect(() =>
      poolHistoryFromJson(text.replace('"chainId": "0x1"', '"chainId": 1')),
    ).toThrow(/minimal lowercase/);
    expect(() =>
      poolHistoryFromJson(text.replace('"kind": "self"', '"kind": "memo"')),
    ).toThrow(/self, payment, completed or fee/);
    expect(() =>
      poolHistoryFromJson(
        text.replace('"circuit": "deposit"', '"circuit": "claim"'),
      ),
    ).toThrow(/circuit is not one of/);
    expect(() => poolHistoryFromJson("{")).toThrow(PoolHistoryError);
  });
});
