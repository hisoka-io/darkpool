import { describe, it, expect } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import {
  FR_MODULUS,
  RULE_CARRY,
  RULE_KIND,
  RULE_KIND_CARRY,
  RULE_WORDS,
  RuleFormatError,
  RuleKind,
  TAG,
  ruleHash,
  taggedHash,
} from "../note/index.js";

// Same vectors in Noir shared rule.nr and evm note-lib.test.ts.
const KAT_TIMELOCK =
  0x1403beee5af1d04509a9463e56d956a64b11b420d52cff8e062410828d6ccc29n;
const KAT_FULL_WIDTH =
  0x266d1d0f3e6f9cb0c7d9c32a2504ea7b38a9d9690d73953a5570bd0ca557eae0n;
const KAT_HTLC =
  0x2f25c6e44f5f27a145c49a310c0bec9db620a0502bb332716b11f9c5375811e7n;

describe("rule slot", () => {
  it("hashes a kind and eight words under the RULE tag, unused words zero", async () => {
    expect(RULE_WORDS).toBe(8);
    const timelock = await ruleHash(RULE_KIND.TIMELOCK, [1_900_000_000n]);
    expect(timelock).toBe(KAT_TIMELOCK);
    expect(
      (
        await taggedHash(
          TAG.RULE,
          [1n, 1_900_000_000n, 0n, 0n, 0n, 0n, 0n, 0n, 0n].map(
            (v) => new Fr(v),
          ),
        )
      ).toBigInt(),
    ).toBe(timelock);
    expect(await ruleHash(RULE_KIND.TIMELOCK, [1_900_000_000n, 0n, 0n])).toBe(
      timelock,
    );
    expect(await ruleHash(RULE_KIND.HTLC, [0x0an, 0x0bn, 1_900_000_000n])).toBe(
      KAT_HTLC,
    );
    expect(
      await ruleHash(RULE_KIND.ESCROW, [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n]),
    ).toBe(KAT_FULL_WIDTH);
  });

  it("gives every registered kind a distinct non-zero slot", async () => {
    const slots = await Promise.all(
      Object.values(RULE_KIND).map((k) => ruleHash(k, [])),
    );
    expect(slots).not.toContain(0n);
    expect(new Set(slots).size).toBe(slots.length);
    expect(Object.values(RULE_KIND)).not.toContain(10n);
    expect(Object.values(RULE_KIND)).not.toContain(11n);
  });

  it("refuses a kind outside the registry, a ninth word and a non-canonical word", async () => {
    for (const held of [0n, 10n, 11n, 13n]) {
      await expect(ruleHash(held as RuleKind, [])).rejects.toBeInstanceOf(
        RuleFormatError,
      );
    }
    await expect(
      ruleHash(RULE_KIND.TIMELOCK, Array<bigint>(9).fill(1n)),
    ).rejects.toThrow("at most 8 words");
    await expect(ruleHash(RULE_KIND.TIMELOCK, [FR_MODULUS])).rejects.toThrow(
      "not a canonical field element",
    );
  });

  it("pins every kind's carry rule, the same table as Noir rule.nr", () => {
    expect(RULE_CARRY).toEqual({
      CONSUMED: 1,
      KEPT: 2,
      UPDATED: 3,
      PER_PART: 4,
    });
    expect([...RULE_KIND_CARRY]).toEqual([
      [1n, 1],
      [2n, 1],
      [3n, 1],
      [4n, 1],
      [5n, 3],
      [6n, 2],
      [7n, 2],
      [8n, 1],
      [9n, 3],
      [12n, 4],
    ]);
  });

  it("pins every kind number; a number is never reused", () => {
    expect(RULE_KIND).toEqual({
      TIMELOCK: 1n,
      HTLC: 2n,
      INHERIT: 3n,
      CLAWBACK: 4n,
      VESTING: 5n,
      POLICY: 6n,
      CIRCLE: 7n,
      ESCROW: 8n,
      ORDER: 9n,
      ALL_OF: 12n,
    });
  });
});
