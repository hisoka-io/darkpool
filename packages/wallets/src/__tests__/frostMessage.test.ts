import { describe, expect, it } from "vitest";
import { BASE8, IDENTITY } from "../tss/index.js";
import {
  bjjCiphersuite as cs,
  encodeMessage,
  FrostMessageError,
} from "../frost/index.js";

const P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const M = 0x1234567890abcdefn;

function bytesOf(v: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

// Each is an encoding of the same field element as M that a mod-p decoder would accept.
const ALIASES: [string, Uint8Array, FrostMessageError["reason"]][] = [
  ["m with a leading zero byte (33 bytes)", bytesOf(M, 33), "LENGTH"],
  ["m in 31 bytes", bytesOf(M, 31), "LENGTH"],
  ["m in 64 bytes", bytesOf(M, 64), "LENGTH"],
  ["m + p in 32 bytes", bytesOf(M + P, 32), "NON_CANONICAL"],
];

describe("FROST BabyJubJub message is exactly 32 canonical bytes", () => {
  it("encodes a canonical message as 32 big-endian bytes", () => {
    expect(encodeMessage(M)).toEqual(bytesOf(M, 32));
    expect(encodeMessage(P - 1n)).toEqual(bytesOf(P - 1n, 32));
  });

  it("refuses to encode a value outside [0, p)", () => {
    for (const bad of [-1n, P, P + M, 1n << 256n]) {
      expect(() => encodeMessage(bad)).toThrow(FrostMessageError);
    }
  });

  for (const [name, msg, reason] of ALIASES) {
    it(`challenge and binding factor reject ${name}`, async () => {
      await expect(cs.challenge(BASE8, BASE8, msg)).rejects.toMatchObject({
        name: "FrostMessageError",
        reason,
      });
      await expect(
        cs.bindingFactor(BASE8, msg, [{ id: 1n, D: BASE8, E: IDENTITY }], 1n),
      ).rejects.toMatchObject({ name: "FrostMessageError", reason });
    });
  }

  it("the canonical encoding still produces a challenge", async () => {
    const c = await cs.challenge(BASE8, BASE8, encodeMessage(M));
    expect(c < 1n << 248n).toBe(true);
  });
});
