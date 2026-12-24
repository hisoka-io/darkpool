import { describe, expect, it } from "vitest";
import { getAddress, keccak256, toBeHex } from "ethers";
import { fixedBase, FR_MODULUS } from "../note/grumpkin";
import {
  AddressDecodeError,
  assertPayable,
  decodeAddress,
  decodeBech32m,
  encodeAddress,
  encodeBech32m,
  type PaymentAddress,
  throwawayPayee,
} from "../keys";
import {
  assertSwapOrder,
  decodeSwapOrder,
  encodeSwapOrder,
  SWAP_ORDER_BYTES,
  SWAP_ORDER_PREFIX,
  type SwapOrder,
  SwapOrderDecodeError,
  type SwapOrderDecodeFailure,
  SwapOrderError,
} from "../tx/settle";
import { offSubgroup } from "./helpers/torsion";

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CASES = 48;

/** A reproducible stream of words: keccak256 over a seed and a counter, so a failing case names its index. */
class Stream {
  #counter = 0n;

  constructor(private readonly seed: string) {}

  word(): bigint {
    return BigInt(
      keccak256(
        toBeHex(
          BigInt(keccak256(Buffer.from(this.seed))) ^ this.#counter++,
          32,
        ),
      ),
    );
  }

  below(limit: bigint): bigint {
    return this.word() % limit;
  }

  /** In [1, limit). */
  positive(limit: bigint): bigint {
    return 1n + this.below(limit - 1n);
  }

  index(length: number): number {
    return Number(this.below(BigInt(length)));
  }

  pool(): string {
    return getAddress(toBeHex(this.positive(1n << 160n), 20));
  }
}

const TWO_POW_64 = 1n << 64n;

async function randomOrder(r: Stream): Promise<SwapOrder> {
  const giveAssetId = r.positive(1n << 232n);
  return {
    giveAssetId,
    giveValue: r.positive(1n << 128n),
    wantAssetId: giveAssetId === 1n ? 2n : giveAssetId - 1n,
    wantValue: r.positive(1n << 128n),
    salt: r.positive(FR_MODULUS),
    expiry: r.positive(TWO_POW_64),
    takerNullifier: r.positive(FR_MODULUS),
    complianceX: (await fixedBase(r.positive(FR_MODULUS))).x,
  };
}

const VENUE = {
  chainId: 1n,
  pool: getAddress("0x00000000000000000000000000000000000000b1"),
};

const venue = (r: Stream) => ({
  chainId: r.positive(TWO_POW_64),
  pool: r.pool(),
});

async function orderRefusal(
  text: string,
  at: { chainId: bigint; pool: string; now: bigint },
): Promise<SwapOrderDecodeFailure | "accepted"> {
  try {
    await decodeSwapOrder(text, at);
  } catch (err) {
    if (err instanceof SwapOrderDecodeError) return err.reason;
    throw err;
  }
  return "accepted";
}

// Byte offsets of the order's words in its payload.
const AT = {
  version: 0,
  chainId: 1,
  pool: 9,
  giveAssetId: 29,
  giveValue: 61,
  wantAssetId: 77,
  wantValue: 109,
  salt: 125,
  expiry: 157,
  takerNullifier: 165,
  complianceX: 197,
} as const;

function withWord(
  payload: Uint8Array,
  at: number,
  bytes: number,
  value: bigint,
): Uint8Array {
  const out = Uint8Array.from(payload);
  let v = value;
  for (let i = at + bytes - 1; i >= at; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

const orderText = (payload: Uint8Array) =>
  encodeBech32m(SWAP_ORDER_PREFIX, payload);

describe("encoded swap order", () => {
  it("pins the layout: prefix, version, chain id, pool and the eight words at fixed widths", async () => {
    const order: SwapOrder = {
      giveAssetId: 0xa1n,
      giveValue: 58n,
      wantAssetId: 0xa2n,
      wantValue: 40n,
      salt: 0x5a17n,
      expiry: 1_800_003_600n,
      takerNullifier: 0x0fn,
      complianceX: (await fixedBase(0xc0ffeen)).x,
    };
    const at = {
      chainId: 31337n,
      pool: "0x00000000000000000000000000000000000000b1",
    };
    const text = await encodeSwapOrder(order, at);
    expect(text.startsWith("hisoswap1")).toBe(true);
    const { hrp, payload } = decodeBech32m(text);
    expect(hrp).toBe("hisoswap");
    expect(payload.length).toBe(SWAP_ORDER_BYTES);
    expect(SWAP_ORDER_BYTES).toBe(229);
    const hex = (v: bigint, bytes: number) =>
      v.toString(16).padStart(2 * bytes, "0");
    expect(Buffer.from(payload).toString("hex")).toBe(
      "01" +
        hex(31337n, 8) +
        hex(0xb1n, 20) +
        hex(0xa1n, 32) +
        hex(58n, 16) +
        hex(0xa2n, 32) +
        hex(40n, 16) +
        hex(0x5a17n, 32) +
        hex(1_800_003_600n, 8) +
        hex(0x0fn, 32) +
        hex(order.complianceX, 32),
    );
    expect(await decodeSwapOrder(text, { ...at, now: 1_800_000_000n })).toEqual(
      order,
    );
  });

  it("round-trips every order the side statement takes, reads its one lower-case spelling only, and its decoder's output passes the order check", async () => {
    const r = new Stream("order round trip");
    for (let i = 0; i < CASES; i++) {
      const order = await randomOrder(r);
      const at = venue(r);
      const now = order.expiry - 1n;
      const text = await encodeSwapOrder(order, at);
      expect(text, `case ${i}`).toBe(text.toLowerCase());
      const decoded = await decodeSwapOrder(text, { ...at, now });
      expect(decoded, `case ${i}`).toEqual(order);
      expect(() => assertSwapOrder(decoded, now)).not.toThrow();
      expect(await orderRefusal(text.toUpperCase(), { ...at, now })).toBe(
        "ENCODING",
      );
      expect(await encodeSwapOrder(decoded, at)).toBe(text);
    }
  });

  it("refuses every single-character change and every mixed-case form of a string", async () => {
    const r = new Stream("order characters");
    const order = await randomOrder(r);
    const at = { ...venue(r), now: order.expiry - 1n };
    const text = await encodeSwapOrder(order, at);
    const data = text.indexOf("1") + 1;
    for (let i = data; i < text.length; i++) {
      const other = CHARSET[(CHARSET.indexOf(text[i]) + 1 + r.index(31)) % 32];
      expect(other).not.toBe(text[i]);
      const changed = text.slice(0, i) + other + text.slice(i + 1);
      expect(await orderRefusal(changed, at), `character ${i}`).toBe(
        "CHECKSUM",
      );
    }
    expect(
      await orderRefusal(text.slice(0, 40).toUpperCase() + text.slice(40), at),
    ).toBe("ENCODING");
    for (const cut of [text.slice(0, -1), text + "q", "hisoswap", ""])
      expect(["CHECKSUM", "ENCODING"]).toContain(await orderRefusal(cut, at));
  });

  it("accepts a payload only if it is the one encoding of the order it decodes to: any changed byte is refused or decodes to another order that encodes back to it", async () => {
    const r = new Stream("order payload bytes");
    let refused = 0;
    let accepted = 0;
    for (let i = 0; i < CASES; i++) {
      const order = await randomOrder(r);
      const at = { ...venue(r), now: 0n };
      const payload = decodeBech32m(await encodeSwapOrder(order, at)).payload;
      for (let k = 0; k < 6; k++) {
        const changed = Uint8Array.from(payload);
        const byte = r.index(changed.length);
        changed[byte] ^= 1 << r.index(8);
        const text = orderText(changed);
        let decoded: SwapOrder;
        try {
          decoded = await decodeSwapOrder(text, at);
        } catch (err) {
          expect(err, `case ${i}, byte ${byte}`).toBeInstanceOf(
            SwapOrderDecodeError,
          );
          expect(err).toBeInstanceOf(SwapOrderError);
          refused++;
          continue;
        }
        accepted++;
        expect(byte, `case ${i}`).toBeGreaterThanOrEqual(AT.giveAssetId);
        expect(decoded).not.toEqual(order);
        expect(await encodeSwapOrder(decoded, at)).toBe(text);
      }
    }
    expect(refused).toBeGreaterThan(0);
    expect(accepted).toBeGreaterThan(0);
  });

  it("refuses another length, another version and another prefix, whatever follows", async () => {
    const r = new Stream("order length");
    for (let i = 0; i < CASES; i++) {
      const order = await randomOrder(r);
      const at = { ...venue(r), now: 0n };
      const payload = decodeBech32m(await encodeSwapOrder(order, at)).payload;
      const extra = 1 + r.index(40);
      const longer = Uint8Array.from([
        ...payload,
        ...Array.from({ length: extra }, () => r.index(256)),
      ]);
      expect(await orderRefusal(orderText(longer), at)).toBe("LENGTH");
      const shorter = payload.slice(0, r.index(payload.length - 1) + 1);
      expect(await orderRefusal(orderText(shorter), at)).toBe("LENGTH");
      expect(await orderRefusal(orderText(new Uint8Array(0)), at)).toBe(
        "LENGTH",
      );
      const version = withWord(
        payload,
        AT.version,
        1,
        BigInt(2 + r.index(254)),
      );
      expect(await orderRefusal(orderText(version), at)).toBe("VERSION");
      expect(
        await orderRefusal(orderText(withWord(payload, AT.version, 1, 0n)), at),
      ).toBe("VERSION");
      for (const prefix of ["hiso", "hisoinv", "hisoswap2", "hisoswa"])
        expect(await orderRefusal(encodeBech32m(prefix, payload), at)).toBe(
          "PREFIX",
        );
    }
  });

  it("refuses an order for another chain or pool, and one that has expired", async () => {
    const r = new Stream("order venue");
    for (let i = 0; i < CASES; i++) {
      const order = await randomOrder(r);
      const at = venue(r);
      const now = order.expiry - 1n;
      const text = await encodeSwapOrder(order, at);
      const elsewhere = venue(r);
      expect(
        await orderRefusal(text, { ...at, chainId: elsewhere.chainId, now }),
      ).toBe("WRONG_CHAIN");
      expect(
        await orderRefusal(text, { ...at, pool: elsewhere.pool, now }),
      ).toBe("WRONG_POOL");
      expect(await orderRefusal(text, { ...at, now: order.expiry })).toBe(
        "EXPIRED",
      );
      expect(
        await orderRefusal(text, {
          ...at,
          now: order.expiry + r.below(1n << 32n),
        }),
      ).toBe("EXPIRED");
      expect(
        await orderRefusal(text, { ...at, pool: at.pool.toLowerCase(), now }),
      ).toBe("accepted");
    }
    const expired = await encodeSwapOrder(
      { ...(await randomOrder(r)), expiry: 5n },
      VENUE,
    );
    expect(await orderRefusal(expired, { ...VENUE, now: 100n })).toBe(
      "EXPIRED",
    );
    const live = await randomOrder(r);
    const liveText = await encodeSwapOrder(live, VENUE);
    for (const now of [undefined, null, NaN, 100, "100", -1n, TWO_POW_64]) {
      const untyped = now as unknown as bigint;
      for (const text of [expired, liveText])
        await expect(
          decodeSwapOrder(text, { ...VENUE, now: untyped }),
          `now ${String(now)}`,
        ).rejects.toThrow(/the proof time .* must be a uint64/);
      expect(
        () => assertSwapOrder(live, untyped),
        `now ${String(now)}`,
      ).toThrow(SwapOrderError);
    }
    const payload = decodeBech32m(
      await encodeSwapOrder(await randomOrder(r), venue(r)),
    ).payload;
    const here = { ...venue(r), now: 0n };
    for (const [at, bytes] of [
      [AT.chainId, 8],
      [AT.pool, 20],
    ] as const)
      expect(
        await orderRefusal(orderText(withWord(payload, at, bytes, 0n)), here),
      ).toBe("NON_CANONICAL");
  });

  it("refuses a word outside its range, and a compliance key x that names no key of the prime-order subgroup", async () => {
    const r = new Stream("order ranges");
    for (let i = 0; i < CASES; i++) {
      const order = await randomOrder(r);
      const at = { ...venue(r), now: 0n };
      const payload = decodeBech32m(await encodeSwapOrder(order, at)).payload;
      const set = (word: keyof typeof AT, bytes: number, value: bigint) =>
        orderRefusal(orderText(withWord(payload, AT[word], bytes, value)), at);
      const pastField = FR_MODULUS + r.below((1n << 256n) - FR_MODULUS);
      for (const word of ["salt", "takerNullifier", "complianceX"] as const) {
        expect(await set(word, 32, 0n), word).toBe("NON_CANONICAL");
        expect(await set(word, 32, FR_MODULUS), word).toBe("NON_CANONICAL");
        expect(await set(word, 32, pastField), word).toBe("NON_CANONICAL");
      }
      for (const word of ["giveAssetId", "wantAssetId"] as const) {
        expect(await set(word, 32, 0n), word).toBe("NON_CANONICAL");
        expect(await set(word, 32, 1n << 232n), word).toBe("NON_CANONICAL");
        expect(
          await set(word, 32, (1n << 232n) + r.below(1n << 250n)),
          word,
        ).toBe("NON_CANONICAL");
      }
      for (const word of ["giveValue", "wantValue"] as const)
        expect(await set(word, 16, 0n), word).toBe("NON_CANONICAL");
      expect(await set("wantAssetId", 32, order.giveAssetId)).toBe(
        "NON_CANONICAL",
      );
      const key = await fixedBase(r.positive(FR_MODULUS));
      expect(await set("complianceX", 32, key.x)).toBe("accepted");
      expect(await set("complianceX", 32, offSubgroup(key).x)).toBe("POINT");
    }
    // Half of all field elements are the x of no curve point: find one.
    let noPoint = 0n;
    const order = await randomOrder(r);
    const at = { ...venue(r), now: 0n };
    for (
      let x = r.positive(FR_MODULUS);
      noPoint === 0n;
      x = r.positive(FR_MODULUS)
    )
      if ((await orderRefusal(await textWithX(order, at, x), at)) === "POINT")
        noPoint = x;
    await expect(
      encodeSwapOrder({ ...order, complianceX: noPoint }, at),
    ).rejects.toThrow(SwapOrderDecodeError);
    await expect(
      encodeSwapOrder({ ...order, salt: FR_MODULUS }, at),
    ).rejects.toThrow(SwapOrderError);
    await expect(
      encodeSwapOrder(order, { ...at, pool: "0x" + "00".repeat(20) }),
    ).rejects.toThrow(/zero address/);
    await expect(
      encodeSwapOrder(order, { ...at, chainId: 0n }),
    ).rejects.toThrow(/non-zero uint64/);
  });
});

async function textWithX(
  order: SwapOrder,
  at: { chainId: bigint; pool: string },
  x: bigint,
): Promise<string> {
  const payload = decodeBech32m(await encodeSwapOrder(order, at)).payload;
  return orderText(withWord(payload, AT.complianceX, 32, x));
}

async function randomAddress(r: Stream): Promise<PaymentAddress> {
  const base = await throwawayPayee(r.positive(TWO_POW_64), r.pool());
  return {
    ...base,
    handle: r.index(2) === 0 ? null : r.positive(FR_MODULUS),
    expiry: r.index(2) === 0 ? null : r.positive(TWO_POW_64),
  };
}

async function addressRefusal(text: string): Promise<string> {
  try {
    await decodeAddress(text);
  } catch (err) {
    if (err instanceof AddressDecodeError) return err.reason;
    throw err;
  }
  return "accepted";
}

describe("payment address string, by property", () => {
  it("round-trips key and account addresses with and without an expiry, and each names its chain and pool", async () => {
    const r = new Stream("address round trip");
    for (let i = 0; i < CASES; i++) {
      const address = await randomAddress(r);
      const text = await encodeAddress(address);
      const decoded = await decodeAddress(text);
      expect(decoded, `case ${i}`).toEqual(address);
      expect(await encodeAddress(decoded)).toBe(text);
      expect(await decodeAddress(text.toUpperCase())).toEqual(address);
      const now = (address.expiry ?? 1n) - 1n;
      expect(() =>
        assertPayable(decoded, address.chainId, address.pool, now),
      ).not.toThrow();
      expect(() =>
        assertPayable(decoded, address.chainId, r.pool(), now),
      ).toThrow(/address is for pool/);
      expect(() =>
        assertPayable(decoded, address.chainId + 1n, address.pool, now),
      ).toThrow(/address is for chain/);
    }
  });

  it("refuses every single-character change of a string", async () => {
    const r = new Stream("address characters");
    const text = await encodeAddress(await randomAddress(r));
    const data = text.indexOf("1") + 1;
    for (let i = data; i < text.length; i++) {
      const other = CHARSET[(CHARSET.indexOf(text[i]) + 1 + r.index(31)) % 32];
      const changed = text.slice(0, i) + other + text.slice(i + 1);
      expect(await addressRefusal(changed), `character ${i}`).toBe("CHECKSUM");
    }
  });

  it("accepts a payload only if it is the one encoding of the address it decodes to: any changed, dropped or added byte is refused or encodes back to itself", async () => {
    const r = new Stream("address payload bytes");
    let refused = 0;
    for (let i = 0; i < CASES; i++) {
      const address = await randomAddress(r);
      const payload = decodeBech32m(await encodeAddress(address)).payload;
      const variants: Uint8Array[] = [];
      for (let k = 0; k < 6; k++) {
        const changed = Uint8Array.from(payload);
        changed[r.index(changed.length)] ^= 1 << r.index(8);
        variants.push(changed);
      }
      variants.push(payload.slice(0, r.index(payload.length)));
      variants.push(Uint8Array.from([...payload, r.index(256)]));
      for (const variant of variants) {
        const text = encodeBech32m("hiso", variant);
        let decoded: PaymentAddress;
        try {
          decoded = await decodeAddress(text);
        } catch (err) {
          expect(err, `case ${i}`).toBeInstanceOf(AddressDecodeError);
          refused++;
          continue;
        }
        expect(await encodeAddress(decoded), `case ${i}`).toBe(text);
        expect(BigInt(decoded.pool)).not.toBe(0n);
        expect(decoded.chainId).not.toBe(0n);
      }
    }
    expect(refused).toBeGreaterThan(0);
  });

  it("refuses a string without its pool item or with a zero pool", async () => {
    const r = new Stream("address pool item");
    for (let i = 0; i < CASES; i++) {
      const address = await randomAddress(r);
      const payload = decodeBech32m(await encodeAddress(address)).payload;
      const poolItem = payload.length - 22;
      expect(Array.from(payload.slice(poolItem, poolItem + 2))).toEqual([
        0x82, 20,
      ]);
      expect(
        await addressRefusal(encodeBech32m("hiso", payload.slice(0, poolItem))),
      ).toBe("MISSING_ITEM");
      const zero = Uint8Array.from(payload);
      zero.fill(0, poolItem + 2);
      expect(await addressRefusal(encodeBech32m("hiso", zero))).toBe(
        "NON_CANONICAL",
      );
    }
  });
});
