import { describe, expect, it } from "vitest";
import { FR_MODULUS, fixedBase } from "../note/grumpkin";
import { deriveAddress } from "../keys/account";
import {
  ADDRESS_ITEM,
  AddressDecodeError,
  AddressEncodeError,
  addressGenerationKey,
  addressOwner,
  addressTag,
  assertPayable,
  decodeAddress,
  decodeBech32m,
  encodeAddress,
  encodeBech32m,
  incomingViewingKey,
  isGrumpkinX,
  type PaymentAddress,
  SpendingKey,
} from "../keys";
import { TEST_POOL } from "./helpers/pool";

const SK_ROOT =
  0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001n;
const CHAIN = 1n;
const ACCOUNT_ID =
  0x0a11ce000000000000000000000000000000000000000000000000000000000dn;

// base58check strings under the `hiso_` and `hisopub_` prefixes, which no current wallet issues: a point-only private
// form, a point-and-index form and a public receiving address. Each is refused before any parse.
const REMOVED = [
  "hiso_zdDpProYkPwP4JAZ3MMwPDQqHYQzCuzB3m2N8bTLuQsDE7Uov",
  "hiso_J7r8N21fic2nnmZYYpBNmjbPwByABYhJQL6i6WjLXBzGTwRXEgAPJg3ZFSbtngaEaQVeskV1ghGR3pcBgurVAr3XzrsSe",
  "hisopub_J7r8N21fic2nnmZYYpBNmjbPwByABYhJQL6i6WjLXBzGTwRXEgAPJg3ZFSbtngaEaQVeskV1ghGR3pcBgurVAr3XzrsSe",
];

const GOLDEN_KEY_ADDRESS =
  "hiso1qyqqqqqqqqqqqqgpyz92r3wq44sv7wkmf47aqu7w0hmk6m9ef8zqptyzqem4ynznecvd5q3qrx7mm5gewpagqetgem6d8zgj5zlgkky0eq2umy5c284rhga0u0zsxgqak7nlapcn54dq9xyfgps69t0d9jqn3zuclwd4kae2jmwp6edz0zqjqtyqjavef06tf2wdr0542m0cww6ced5knqlhjr6cl0pqafd5uhnjsg2qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzcsdc4a7p";
// The same address assembled by hand from the key tree's golden vectors: version 1, chain id 1, then AK_d.x with its
// odd y in the top bit, NK_d.x, V_d.x and the recovery word R_d (item 0x81), each behind a type and a 32-byte length,
// then the pool the recovery word belongs to (item 0x82, 20 bytes).
const GOLDEN_KEY_PAYLOAD =
  "01" +
  "0000000000000001" +
  "0120" +
  "8aa1c5c0ad60cf3adb4d7dd073ce7df76d6cb949c400ac820677524c53ce18da" +
  "0220" +
  "19bdbdd119707a806568cef4d38912a0be8b588fc815cd929851ea3ba3afe3c5" +
  "0320" +
  "1db7a7fe8713a55a0298894061a2aded2c81388b98fb9b5b772a96dc1d65a278" +
  "8120" +
  "2c80975994bf4b4a9cd1be9556df873b58cb696983f790f58fbc20ea5b4e5e72" +
  "8214" +
  "00000000000000000000000000000000000000b1";

async function issuer() {
  const spending = await SpendingKey.derive(SK_ROOT, 0n);
  const gen = addressGenerationKey(
    await incomingViewingKey(spending.fullViewingKey),
  );
  return { gen, spending };
}

async function reason(text: string): Promise<string> {
  try {
    await decodeAddress(text);
  } catch (e) {
    if (e instanceof AddressDecodeError) return e.reason;
    throw e;
  }
  return "accepted";
}

function payloadOf(text: string): Uint8Array {
  return decodeBech32m(text).payload;
}

function withPayload(payload: Uint8Array): string {
  return encodeBech32m("hiso", payload);
}

function item(type: number, value: Uint8Array): number[] {
  return [type, value.length, ...value];
}

describe("payment address string", () => {
  it("round-trips key and account addresses, pinned by a golden string", async () => {
    const { gen, spending } = await issuer();
    const key = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const account = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      0n,
      {
        accountId: ACCOUNT_ID,
      },
    );
    const keyText = await encodeAddress(key.address);
    expect(keyText).toBe(GOLDEN_KEY_ADDRESS);
    expect(Buffer.from(payloadOf(keyText)).toString("hex")).toBe(
      GOLDEN_KEY_PAYLOAD,
    );
    expect(keyText.startsWith("hiso1")).toBe(true);
    expect(await decodeAddress(keyText)).toEqual(key.address);
    const accountText = await encodeAddress(account.address);
    const decoded = await decodeAddress(accountText);
    expect(decoded).toEqual(account.address);
    expect(await addressOwner(decoded)).toBe(account.owner);
    expect(await addressOwner(await decodeAddress(keyText))).toBe(key.owner);
    expect(addressTag(decoded)).toBe(account.address.viewX);
    expect(await decodeAddress(accountText.toUpperCase())).toEqual(
      account.address,
    );
    // version, chain id, four 32-byte items with 2-byte headers (AK, NK, V, recovery word) and the 20-byte pool, plus
    // the handle for an account: 167 and 201 bytes, 279 and 333 characters
    expect(payloadOf(keyText).length).toBe(1 + 8 + 4 * 34 + 22);
    expect(payloadOf(accountText).length).toBe(1 + 8 + 5 * 34 + 22);
    expect(keyText.length).toBe(279);
    expect(accountText.length).toBe(333);
  });

  it("refuses every string of the removed format, before parsing it as anything", async () => {
    for (const text of REMOVED) {
      expect(await reason(text)).toBe("REMOVED_FORMAT");
      expect(await reason(text.toUpperCase())).toBe("REMOVED_FORMAT");
    }
    // Without the early refusal the bech32 split would still never yield the 'hiso' prefix.
    const body = REMOVED[1].slice("hiso_".length);
    expect(body).toContain("1");
    expect(["PREFIX", "ENCODING", "CHECKSUM"]).toContain(
      await reason(`hiso${body}`),
    );
  });

  it("refuses a wrong prefix, a corrupted checksum and mixed case", async () => {
    const text = GOLDEN_KEY_ADDRESS;
    expect(await reason(encodeBech32m("hisx", payloadOf(text)))).toBe("PREFIX");
    const flipped =
      text.slice(0, 20) + (text[20] === "q" ? "p" : "q") + text.slice(21);
    expect(await reason(flipped)).toBe("CHECKSUM");
    expect(await reason(text.slice(0, 10).toUpperCase() + text.slice(10))).toBe(
      "ENCODING",
    );
    expect(await reason("hiso")).toBe("ENCODING");
  });

  it("refuses an unknown version and an unknown must-understand item, and skips an unknown optional item", async () => {
    const base = payloadOf(GOLDEN_KEY_ADDRESS);
    const v2 = Uint8Array.from(base);
    v2[0] = 2;
    expect(await reason(withPayload(v2))).toBe("VERSION");
    const mustUnderstand = Uint8Array.from([
      ...base,
      ...item(0x83, Uint8Array.of(1)),
    ]);
    expect(await reason(withPayload(mustUnderstand))).toBe("MUST_UNDERSTAND");
    const optional = Uint8Array.from([
      ...base.slice(0, 9 + 3 * 34),
      ...item(0x05, Uint8Array.of(7, 7)),
      ...base.slice(9 + 3 * 34),
    ]);
    const decoded = await decodeAddress(withPayload(optional));
    expect(decoded.ignoredItems).toEqual([
      { type: 0x05, value: Uint8Array.of(7, 7) },
    ]);
    expect(await encodeAddress(decoded)).toBe(withPayload(optional));
  });

  it("refuses out-of-order, repeated, short and missing items", async () => {
    const base = payloadOf(GOLDEN_KEY_ADDRESS);
    const head = base.slice(0, 9);
    const [ak, nk, v, rec] = [0, 1, 2, 3].map((i) =>
      Array.from(base.slice(9 + 34 * i, 9 + 34 * (i + 1))),
    );
    expect(
      await reason(withPayload(Uint8Array.from([...head, ...nk, ...ak, ...v]))),
    ).toBe("ITEM_ORDER");
    expect(
      await reason(
        withPayload(Uint8Array.from([...head, ...ak, ...ak, ...nk, ...v])),
      ),
    ).toBe("ITEM_ORDER");
    expect(
      await reason(withPayload(Uint8Array.from([...head, ...ak, ...nk]))),
    ).toBe("MISSING_ITEM");
    expect(
      await reason(
        withPayload(
          Uint8Array.from([...head, ...ak, ...nk, ...v.slice(0, 20)]),
        ),
      ),
    ).toBe("LENGTH");
    const shortExpiry = [ADDRESS_ITEM.EXPIRY, 4, 0, 0, 0, 1];
    expect(
      await reason(
        withPayload(
          Uint8Array.from([
            ...head,
            ...ak,
            ...nk,
            ...v,
            ...shortExpiry,
            ...rec,
          ]),
        ),
      ),
    ).toBe("LENGTH");
    expect(
      await reason(withPayload(Uint8Array.from([...head, ...ak, ...nk, ...v]))),
    ).toBe("MISSING_ITEM");
    expect(
      await reason(
        withPayload(
          Uint8Array.from([...head, ...ak, ...nk, ...v, ...rec, ...rec]),
        ),
      ),
    ).toBe("ITEM_ORDER");
    const pool = Array.from(base.slice(9 + 4 * 34));
    expect(pool.slice(0, 2)).toEqual([ADDRESS_ITEM.POOL, 20]);
    expect(
      await reason(
        withPayload(Uint8Array.from([...head, ...ak, ...nk, ...v, ...rec])),
      ),
    ).toBe("MISSING_ITEM");
    expect(
      await reason(
        withPayload(
          Uint8Array.from([...head, ...ak, ...nk, ...v, ...rec, ...pool]),
        ),
      ),
    ).toBe("accepted");
    expect(
      await reason(
        withPayload(
          Uint8Array.from([
            ...head,
            ...ak,
            ...nk,
            ...v,
            ...rec,
            ...pool.slice(0, 12),
          ]),
        ),
      ),
    ).toBe("LENGTH");
    expect(await reason(withPayload(base.slice(0, 5)))).toBe("LENGTH");
  });

  it("refuses an NK.x or V.x that names no Grumpkin point, for both owner kinds, on decode and encode", async () => {
    const { gen, spending } = await issuer();
    let offCurve = 5n;
    while (await isGrumpkinX(offCurve)) offCurve++;
    for (const account of [undefined, { accountId: ACCOUNT_ID }]) {
      const { address } = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        CHAIN,
        4n,
        account,
      );
      for (const bad of [
        { ...address, nkX: offCurve },
        { ...address, viewX: offCurve },
      ]) {
        await expect(encodeAddress(bad)).rejects.toThrow(AddressEncodeError);
        await expect(
          addressOwner({ ...address, nkX: offCurve }),
        ).rejects.toThrow(/not the x of a Grumpkin point/);
      }
      const text = await encodeAddress(address);
      const payload = payloadOf(text);
      const nkAt = 9 + 34 + 2;
      const swapped = Uint8Array.from(payload);
      swapped.set(
        Uint8Array.from(
          offCurve
            .toString(16)
            .padStart(64, "0")
            .match(/../g)!
            .map((h) => parseInt(h, 16)),
        ),
        nkAt,
      );
      expect(await reason(withPayload(swapped))).toBe("POINT");
    }
  });

  it("refuses an authority x of p or more, a zero or non-canonical field and a zero chain id", async () => {
    const base = payloadOf(GOLDEN_KEY_ADDRESS);
    const bigX = Uint8Array.from(base);
    // p + 1 names the generator's x modulo p, so only the range check refuses it.
    bigX.set(
      Uint8Array.from(
        (FR_MODULUS + 1n)
          .toString(16)
          .padStart(64, "0")
          .match(/../g)!
          .map((h) => parseInt(h, 16)),
      ),
      9 + 2,
    );
    expect(await reason(withPayload(bigX))).toBe("POINT");
    const zeroNk = Uint8Array.from(base);
    zeroNk.fill(0, 9 + 34 + 2, 9 + 68);
    expect(await reason(withPayload(zeroNk))).toBe("NON_CANONICAL");
    const zeroChain = Uint8Array.from(base);
    zeroChain.fill(0, 1, 9);
    expect(await reason(withPayload(zeroChain))).toBe("NON_CANONICAL");
    const zeroExpiry = Uint8Array.from([
      ...base.slice(0, 9 + 3 * 34),
      ...item(ADDRESS_ITEM.EXPIRY, new Uint8Array(8)),
      ...base.slice(9 + 3 * 34),
    ]);
    expect(await reason(withPayload(zeroExpiry))).toBe("NON_CANONICAL");
    const zeroRecovery = Uint8Array.from(base);
    zeroRecovery.fill(0, 9 + 3 * 34 + 2, 9 + 4 * 34);
    expect(await reason(withPayload(zeroRecovery))).toBe("NON_CANONICAL");
    const zeroPool = Uint8Array.from(base);
    zeroPool.fill(0, 9 + 4 * 34 + 2);
    expect(await reason(withPayload(zeroPool))).toBe("NON_CANONICAL");
  });

  it("a payer refuses an address for another chain, another pool or past its expiry", async () => {
    const { gen, spending } = await issuer();
    const { address } = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      6n,
    );
    const expiring: PaymentAddress = { ...address, expiry: 1_000n };
    const decoded = await decodeAddress(await encodeAddress(expiring));
    expect(decoded.expiry).toBe(1_000n);
    expect(decoded.pool).toBe(TEST_POOL);
    expect(() => assertPayable(decoded, CHAIN, TEST_POOL, 999n)).not.toThrow();
    expect(() => assertPayable(decoded, CHAIN, TEST_POOL, 1_000n)).toThrow(
      /expired/,
    );
    expect(() => assertPayable(decoded, 2n, TEST_POOL, 0n)).toThrow(/chain 1/);
    expect(() =>
      assertPayable(address, CHAIN, TEST_POOL.toLowerCase(), 1n << 60n),
    ).not.toThrow();
    expect(() =>
      assertPayable(
        address,
        CHAIN,
        "0x00000000000000000000000000000000000000b2",
        0n,
      ),
    ).toThrow(
      expect.objectContaining({
        reason: "WRONG_POOL",
        message: expect.stringMatching(
          /ask the payee for an address on this pool/,
        ),
      }),
    );
    await expect(
      encodeAddress({ ...address, authority: { x: 1n, y: 1n } }),
    ).rejects.toThrow(/not on Grumpkin/);
    await expect(encodeAddress({ ...address, chainId: 0n })).rejects.toThrow(
      /chain id/,
    );
    await expect(
      encodeAddress({
        ...address,
        pool: "0x0000000000000000000000000000000000000000",
      }),
    ).rejects.toThrow(/zero address/);
    await expect(encodeAddress({ ...address, pool: "0x1234" })).rejects.toThrow(
      /not an EVM address/,
    );
    expect((await fixedBase(1n)).x).toBe(1n);
  });

  it("the encoder refuses an ignored item that is known, must-understand or repeated", async () => {
    const { gen, spending } = await issuer();
    const { address } = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      8n,
    );
    for (const type of [ADDRESS_ITEM.VIEW_X, 0x81, 0x00]) {
      await expect(
        encodeAddress({
          ...address,
          ignoredItems: [{ type, value: Uint8Array.of(1) }],
        }),
      ).rejects.toThrow(/cannot ride as an ignored item/);
    }
    await expect(
      encodeAddress({
        ...address,
        ignoredItems: [
          { type: 0x05, value: Uint8Array.of(1) },
          { type: 0x05, value: Uint8Array.of(2) },
        ],
      }),
    ).rejects.toThrow(/appears twice/);
  });

  it("bech32m refuses a data part whose padding bits are not zero", () => {
    // BIP 350 checksum, computed here independently of the codec.
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    const polymod = (values: number[]) => {
      let chk = 1;
      for (const v of values) {
        const top = chk >>> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
      }
      return chk >>> 0;
    };
    const hrp = "hiso";
    const expand = [
      ...Array.from(hrp, (c) => c.charCodeAt(0) >> 5),
      0,
      ...Array.from(hrp, (c) => c.charCodeAt(0) & 31),
    ];
    const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const withData = (data: number[]) => {
      const mod = polymod([...expand, ...data, 0, 0, 0, 0, 0, 0]) ^ 0x2bc830a3;
      const sum = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
      return `${hrp}1${[...data, ...sum].map((d) => charset[d]).join("")}`;
    };
    // One byte 0xff is 11111 111(00): the second group carries two padding bits.
    expect(decodeBech32m(withData([31, 28])).payload).toEqual(
      Uint8Array.of(0xff),
    );
    expect(() => decodeBech32m(withData([31, 29]))).toThrow(/zero padding/);
  });

  it("bech32m matches the BIP 350 test vectors", () => {
    for (const valid of [
      "A1LQFN3A",
      "a1lqfn3a",
      "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
      "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
      "?1v759aa",
    ]) {
      const { hrp, payload } = decodeBech32m(valid);
      expect(encodeBech32m(hrp, payload)).toBe(valid.toLowerCase());
    }
    for (const invalid of [
      "qyrz8wqd2c9m",
      "1qyrz8wqd2c9m",
      "y1b0jsk6g",
      "lt1igcx5c0",
      "in1muywd",
      "mm1crxm3i",
      "au1s5cgom",
      "M1VUXWEZ",
      "16plkw9",
      "1p2gdwpf",
      "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryy",
    ]) {
      expect(() => decodeBech32m(invalid)).toThrow();
    }
  });
});
