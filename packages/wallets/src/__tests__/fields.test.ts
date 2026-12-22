import { describe, expect, it } from "vitest";
import { Fr, addressToFr, toFr, toReducedFr } from "../crypto/fields";
import { BASE_VECTORS } from "./helpers/baseVectors";

const R = Fr.MODULUS;

describe("Fr over the BLS12-381 scalar field", () => {
  it("pins the modulus", () => {
    expect(R).toBe(BigInt(BASE_VECTORS.field.modulus));
    expect(R.toString(2).length).toBe(255);
  });

  it("accepts [0, r) and refuses the modulus, larger values, negatives and non-integers", () => {
    expect(new Fr(0n).toBigInt()).toBe(0n);
    expect(new Fr(R - 1n).toBigInt()).toBe(R - 1n);
    expect(new Fr(7).toBigInt()).toBe(7n);
    expect(new Fr(true).toBigInt()).toBe(1n);
    expect(() => new Fr(R)).toThrow(
      `Value 0x${R.toString(16)} is greater or equal to field modulus.`,
    );
    expect(() => new Fr(R + 1n)).toThrow(/greater or equal to field modulus/);
    expect(() => new Fr(1n << 256n)).toThrow(
      /greater or equal to field modulus/,
    );
    expect(() => new Fr(-1n)).toThrow("Value 0x-1 is negative.");
    expect(() => new Fr(1.5)).toThrow(RangeError);
    expect(() => new Fr("5" as unknown as bigint)).toThrow(
      /Type 'string' with value '5'/,
    );
  });

  it("formats as 0x and 64 lowercase hex digits, in strings and in JSON", () => {
    expect(new Fr(0n).toString()).toBe(`0x${"0".repeat(64)}`);
    expect(new Fr(0xabcn).toString()).toBe(`0x${"0".repeat(61)}abc`);
    expect(new Fr(R - 1n).toString()).toBe(`0x${(R - 1n).toString(16)}`);
    expect(new Fr(R - 1n).toString()).toHaveLength(2 + 2 * 32);
    expect(`${new Fr(1n)}`).toBe(`0x${"0".repeat(63)}1`);
    expect(new Fr(255n).toJSON()).toBe(`0x${"0".repeat(62)}ff`);
    expect(JSON.stringify({ leaf: new Fr(255n) })).toBe(
      `{"leaf":"0x${"0".repeat(62)}ff"}`,
    );
  });

  it("adds, subtracts, multiplies and negates mod r", () => {
    const top = new Fr(R - 1n);
    const five = new Fr(5n);
    expect(top.add(five).toBigInt()).toBe(4n);
    expect(five.sub(top).toBigInt()).toBe(6n);
    expect(new Fr(3n).sub(five).toBigInt()).toBe(R - 2n);
    expect(top.mul(top).toBigInt()).toBe(1n);
    expect(top.mul(five).toBigInt()).toBe(R - 5n);
    expect(five.negate().toBigInt()).toBe(R - 5n);
    expect(Fr.ZERO.negate().toBigInt()).toBe(0n);
    expect(five.add(five.negate()).isZero()).toBe(true);
  });

  it("compares by value", () => {
    expect(new Fr(9n).equals(new Fr(9))).toBe(true);
    expect(new Fr(9n).equals(new Fr(10n))).toBe(false);
    expect(Fr.ZERO.isZero()).toBe(true);
    expect(new Fr(1n).isZero()).toBe(false);
    expect(new Fr(9n)).toEqual(new Fr(9n));
  });

  it("takes square roots and reports a non-square", async () => {
    expect([2n, R - 2n]).toContain((await new Fr(4n).sqrt())?.toBigInt());
    expect((await Fr.ZERO.sqrt())?.toBigInt()).toBe(0n);
    expect(await new Fr(7n).sqrt()).toBeNull();
    for (const v of [3n, R - 1n, 0x1234567890abcdefn]) {
      const square = new Fr(v).mul(new Fr(v));
      const root = await square.sqrt();
      expect(root).not.toBeNull();
      expect(root!.mul(root!).equals(square)).toBe(true);
    }
  });

  it("converts integers, strings and addresses, and reduces only where asked", () => {
    expect(toFr(123n).toBigInt()).toBe(123n);
    expect(toFr("0x10").toBigInt()).toBe(16n);
    expect(() => toFr(R)).toThrow(/greater or equal to field modulus/);
    expect(toReducedFr(R + 5n).toBigInt()).toBe(5n);
    expect(toReducedFr(1n << 300n).toBigInt()).toBe((1n << 300n) % R);
    expect(() => toReducedFr(-1n)).toThrow(/negative/);
    const address = "0x59D7B8bf8A85BC8439088746f9fad8A05924e847";
    expect(addressToFr(address).toBigInt()).toBe(BigInt(address));
    expect(() => addressToFr("0x123")).toThrow();
  });
});
