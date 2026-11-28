import { describe, it, expect } from "vitest";
import { Point, packPoint, r } from "@zk-kit/baby-jubjub";
import bs58check from "bs58check";
import {
  AddressDecodeError,
  encodeHisokaAddress,
  decodeHisokaAddress,
  HisokaAddress,
} from "../address";

const IN_PUB: Point<bigint> = [
  0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8n,
  0x02d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdcn,
];

const GOLDEN_POINT_ONLY =
  "hiso_zdDpProYkPwP4JAZ3MMwPDQqHYQzCuzB3m2N8bTLuQsDE7Uov";
// Issued by the older encoder for IN_PUB at index 7: point || index.
const GOLDEN_LEGACY_INDEX_7 =
  "hiso_J7r8N21fic2nnmZYYpBNmjbPwByABYhJQL6i6WjLXBzGTwRXEgAPJg3ZFSbtngaEaQVeskV1ghGR3pcBgurVAr3XzrsSe";

function be32(value: bigint): Buffer {
  return Buffer.from(value.toString(16).padStart(64, "0"), "hex");
}

function hiso(...fields: bigint[]): string {
  return `hiso_${bs58check.encode(Buffer.concat(fields.map(be32)))}`;
}

function decodeFailure(address: string): string {
  try {
    decodeHisokaAddress(address);
  } catch (e) {
    if (e instanceof AddressDecodeError) return e.reason;
    if (e instanceof Error) return `Error: ${e.message}`;
  }
  return "accepted";
}

describe("Hisoka payment address (in_pub_j only)", () => {
  const addr: HisokaAddress = { inPub: IN_PUB };

  it("round-trips encode/decode without loss", () => {
    const decoded = decodeHisokaAddress(encodeHisokaAddress(addr));
    expect(decoded).toEqual({ inPub: IN_PUB });
  });

  it("encodes the point alone, pinned by a golden string", () => {
    const encoded = encodeHisokaAddress(addr);
    expect(encoded).toBe(GOLDEN_POINT_ONLY);
    expect(bs58check.decode(encoded.slice("hiso_".length)).length).toBe(32);
  });

  it("still decodes an older address that carries the index, and drops the index", () => {
    expect(hiso(packPoint(IN_PUB), 7n)).toBe(GOLDEN_LEGACY_INDEX_7);
    expect(decodeHisokaAddress(GOLDEN_LEGACY_INDEX_7)).toEqual({
      inPub: IN_PUB,
    });
  });

  it("uses the hiso_ prefix", () => {
    expect(encodeHisokaAddress(addr).startsWith("hiso_")).toBe(true);
  });

  it("rejects a wrong prefix", () => {
    const tampered = encodeHisokaAddress(addr).replace("hiso_", "invalid_");
    expect(() => decodeHisokaAddress(tampered)).toThrow(/prefix/);
  });

  it("rejects a corrupted checksum", () => {
    const parts = encodeHisokaAddress(addr).split("_");
    const last = parts[1].slice(-1);
    const flipped = last === "A" ? "B" : "A";
    const corrupted = `${parts[0]}_${parts[1].slice(0, -1)}${flipped}`;
    expect(() => decodeHisokaAddress(corrupted)).toThrow(/checksum/i);
    expect(decodeFailure(corrupted)).toBe("CHECKSUM");
  });

  it("rejects an off-curve point on encode", () => {
    expect(() =>
      encodeHisokaAddress({ inPub: [1n, 2n] as Point<bigint> }),
    ).toThrow(/curve/);
  });
});

describe("strict canonical decoding: reject, never normalise", () => {
  const lengthCases: readonly [string, string][] = [
    ["an empty payload", hiso()],
    ["a 16-byte payload", `hiso_${bs58check.encode(Buffer.alloc(16, 1))}`],
    ["a 96-byte payload", hiso(packPoint(IN_PUB), 7n, 0n)],
  ];
  for (const [label, address] of lengthCases) {
    it(`rejects ${label} by length`, () => {
      expect(decodeFailure(address)).toBe("LENGTH");
    });
  }

  it("rejects the identity point carrying a sign bit on x = 0", () => {
    const signedIdentity = packPoint([0n, 1n] as Point<bigint>) | (1n << 255n);
    expect(decodeFailure(hiso(signedIdentity))).toBe("NON_CANONICAL");
  });

  it("rejects a y coordinate equal to the field modulus", () => {
    expect(decodeFailure(hiso(r))).toBe("NON_CANONICAL");
  });

  it("rejects a mixed-case prefix rather than folding it", () => {
    const encoded = encodeHisokaAddress({ inPub: IN_PUB });
    expect(decodeFailure(encoded.replace("hiso_", "HISO_"))).toBe("PREFIX");
  });

  it("rejects whitespace around an otherwise valid address", () => {
    const encoded = encodeHisokaAddress({ inPub: IN_PUB });
    expect(decodeFailure(`${encoded} `)).toBe("CHECKSUM");
    expect(decodeFailure(` ${encoded}`)).toBe("PREFIX");
  });

  it("accepts exactly what the encoder emits for both forms", () => {
    expect(decodeFailure(encodeHisokaAddress({ inPub: IN_PUB }))).toBe(
      "accepted",
    );
    expect(decodeFailure(hiso(packPoint(IN_PUB), (1n << 256n) - 1n))).toBe(
      "accepted",
    );
  });
});
