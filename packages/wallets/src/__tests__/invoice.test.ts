import { Fr } from "@aztec/foundation/fields";
import { describe, expect, it } from "vitest";
import { TAG } from "../note/tags";
import { taggedHash } from "../note/sponge";
import { FR_MODULUS } from "../note/grumpkin";
import { deriveAddress } from "../keys/account";
import {
  addressGenerationKey,
  addressOwner,
  decodeAddress,
  decodeInvoice,
  encodeAddress,
  encodeInvoice,
  incomingViewingKey,
  INVOICE_PREFIX,
  invoiceMemo,
  invoiceMessage,
  InvoiceError,
  KEY_LABELS,
  matchInvoice,
  type InvoicePayment,
  signInvoice,
  SpendingKey,
  verifyInvoice,
} from "../keys";
import { decodeBech32m, encodeBech32m } from "../keys/bech32m";
import { TEST_POOL } from "./helpers/pool";

const OTHER_POOL = "0x00000000000000000000000000000000000000b2";

const CHAIN = 31337n;
const ACCOUNT_ID = 0x0a11ce5n;
const TERMS = {
  assetId: 0x1234n + CHAIN * (1n << 160n),
  value: 1_000n,
  expiry: 2_000_000n,
};

async function payee(seed: bigint) {
  const spending = await SpendingKey.derive(seed, 0n);
  const gen = addressGenerationKey(
    await incomingViewingKey(spending.fullViewingKey),
  );
  return { spending, gen };
}

const reason = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
  } catch (err) {
    if (err instanceof InvoiceError) return err.reason;
    throw err;
  }
  return "ACCEPTED";
};

describe("invoices", () => {
  it("a payee signs an invoice at a key or account address, and a payer reads and verifies it from its string", async () => {
    const { spending, gen } = await payee(5n);
    for (const account of [undefined, { accountId: ACCOUNT_ID }]) {
      const issued = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        CHAIN,
        2n,
        account,
      );
      const signed = await signInvoice(spending, issued, TERMS);
      const text = await encodeInvoice(signed);
      expect(text.startsWith(`${INVOICE_PREFIX}1`)).toBe(true);
      const read = await decodeInvoice(text);
      expect(read).toEqual(signed);
      expect(await decodeInvoice(text.toUpperCase())).toEqual(signed);
      await expect(
        verifyInvoice(read, CHAIN, TEST_POOL, 1_000n),
      ).resolves.toBeUndefined();
      expect(invoiceMemo(read.invoice, 7n)).toEqual([signed.invoice.id, 7n]);
    }
  });

  it("refuses altered terms, a swapped address item, another payee's key, an expired invoice or address and another chain", async () => {
    const { spending, gen } = await payee(5n);
    const key = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const onAccount = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      4n,
      {
        accountId: ACCOUNT_ID,
      },
    );
    const other = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      3n,
    );
    const signed = await signInvoice(spending, key, TERMS);
    const byAccount = await signInvoice(spending, onAccount, TERMS);
    const verify = (s: typeof signed, now = 0n) =>
      reason(verifyInvoice(s, CHAIN, TEST_POOL, now));
    const altered = (patch: Partial<typeof signed.invoice>) =>
      verify({ ...signed, invoice: { ...signed.invoice, ...patch } });
    expect(await altered({ assetId: TERMS.assetId + 1n })).toBe("SIGNATURE");
    expect(await altered({ value: TERMS.value - 1n })).toBe("SIGNATURE");
    expect(await altered({ id: signed.invoice.id + 1n })).toBe("SIGNATURE");
    expect(await altered({ expiry: TERMS.expiry + 1n })).toBe("SIGNATURE");
    expect(
      await altered({
        address: { ...key.address, viewX: other.address.viewX },
      }),
    ).toBe("SIGNATURE");
    expect(
      await altered({ address: { ...key.address, nkX: other.address.nkX } }),
    ).toBe("SIGNATURE");
    const handle = onAccount.address.handle;
    if (handle === null) throw new Error("an account address carries a handle");
    expect(
      await verify({
        ...byAccount,
        invoice: {
          ...byAccount.invoice,
          address: { ...onAccount.address, handle: handle + 1n },
        },
      }),
    ).toBe("SIGNATURE");
    expect(await altered({ address: other.address })).toBe("SIGNATURE");
    expect(await verify(signed, TERMS.expiry)).toBe("EXPIRED");
    expect(await verify(signed, TERMS.expiry - 1n)).toBe("ACCEPTED");
    expect(await altered({ address: { ...key.address, expiry: 5n } })).toBe(
      "SIGNATURE",
    );
    const short = await signInvoice(
      spending,
      { ...key, address: { ...key.address, expiry: 5n } },
      TERMS,
    );
    expect(await verify(short, 5n)).toBe("EXPIRED");
    expect(await verify(short, 4n)).toBe("ACCEPTED");
    expect(await reason(verifyInvoice(signed, CHAIN + 1n, TEST_POOL, 0n))).toBe(
      "WRONG_CHAIN",
    );
    expect(await reason(verifyInvoice(signed, CHAIN, OTHER_POOL, 0n))).toBe(
      "WRONG_POOL",
    );
    expect(
      await reason(
        verifyInvoice(
          {
            ...signed,
            invoice: {
              ...signed.invoice,
              address: { ...key.address, pool: OTHER_POOL },
            },
          },
          CHAIN,
          OTHER_POOL,
          0n,
        ),
      ),
    ).toBe("SIGNATURE");
    const stranger = await payee(6n);
    expect(await reason(signInvoice(stranger.spending, key, TERMS))).toBe(
      "SIGNATURE",
    );
    expect(
      await reason(signInvoice(spending, key, { ...TERMS, value: 0n })),
    ).toBe("NON_CANONICAL");
    expect(
      await reason(
        invoiceMessage({ ...signed.invoice, id: 0n }).then(() => undefined),
      ),
    ).toBe("NON_CANONICAL");
    const ids = new Set<bigint>();
    for (let i = 0; i < 8; i++)
      ids.add((await signInvoice(spending, key, TERMS)).invoice.id);
    expect(ids.size).toBe(8);
    for (const bad of [
      { assetId: 0n },
      { assetId: 1n << 232n },
      { value: 1n << 128n },
      { expiry: 1n << 64n },
    ])
      expect(
        await reason(signInvoice(spending, key, { ...TERMS, ...bad })),
      ).toBe("NON_CANONICAL");
    expect(() => invoiceMemo(signed.invoice, FR_MODULUS)).toThrow(
      /memo word 1 must be a field element/,
    );
  });

  it("decodes only the encoder's string: a wrong prefix, version or length, an off-curve R, a z out of range or a broken address is refused", async () => {
    const { spending, gen } = await payee(5n);
    const signed = await signInvoice(
      spending,
      await deriveAddress(gen, spending.recovery(TEST_POOL), CHAIN, 2n),
      TERMS,
    );
    const payload = decodeBech32m(await encodeInvoice(signed)).payload;
    const withBytes = (edit: (b: Uint8Array) => Uint8Array) =>
      reason(
        decodeInvoice(
          encodeBech32m(INVOICE_PREFIX, edit(Uint8Array.from(payload))),
        ),
      );
    const R_AT = 1 + 32 + 16 + 32 + 8;
    expect(await reason(decodeInvoice(encodeBech32m("hiso", payload)))).toBe(
      "PREFIX",
    );
    expect(await reason(decodeInvoice("hisoinv1qqqq"))).toBe("ENCODING");
    expect(
      await withBytes((b) => {
        b[0] = 2;
        return b;
      }),
    ).toBe("VERSION");
    expect(await withBytes((b) => b.subarray(0, R_AT + 64))).toBe("LENGTH");
    expect(
      await withBytes((b) => {
        b.fill(0xff, R_AT, R_AT + 32);
        b[R_AT] = 0x7f;
        return b;
      }),
    ).toBe("POINT");
    expect(
      await withBytes((b) => {
        b.fill(0, R_AT + 32, R_AT + 64);
        return b;
      }),
    ).toBe("NON_CANONICAL");
    expect(
      await withBytes((b) => {
        b.fill(0xff, R_AT + 32, R_AT + 64);
        return b;
      }),
    ).toBe("NON_CANONICAL");
    expect(
      await withBytes((b) => {
        b.fill(0, 1 + 32, 1 + 32 + 16);
        return b;
      }),
    ).toBe("NON_CANONICAL");
    expect(
      await withBytes((b) => {
        b[R_AT + 64] = 9;
        return b;
      }),
    ).toBe("ADDRESS");
  });

  it("counts an invoice paid only for its id, address, asset, at least its amount and before its expiry, so a dust payment never pays it", async () => {
    const { spending, gen } = await payee(5n);
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const { invoice } = await signInvoice(spending, issued, TERMS);
    const paid: InvoicePayment = {
      owner: await addressOwner(issued.address),
      assetId: TERMS.assetId,
      value: TERMS.value,
      memo: invoiceMemo(invoice),
      landedAt: TERMS.expiry - 1n,
    };
    const other = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      3n,
    );
    expect(await matchInvoice(invoice, paid)).toBe("PAID");
    expect(
      await matchInvoice(invoice, { ...paid, value: TERMS.value + 1n }),
    ).toBe("PAID");
    expect(await matchInvoice(invoice, { ...paid, value: 1n })).toBe("SHORT");
    expect(
      await matchInvoice(invoice, { ...paid, value: TERMS.value - 1n }),
    ).toBe("SHORT");
    expect(
      await matchInvoice(invoice, { ...paid, memo: [invoice.id + 1n, 0n] }),
    ).toBe("OTHER_ID");
    expect(
      await matchInvoice(invoice, {
        ...paid,
        owner: await addressOwner(other.address),
      }),
    ).toBe("OTHER_ADDRESS");
    expect(
      await matchInvoice(invoice, { ...paid, assetId: TERMS.assetId + 1n }),
    ).toBe("OTHER_ASSET");
    expect(
      await matchInvoice(invoice, { ...paid, landedAt: TERMS.expiry }),
    ).toBe("LATE");
  });

  it("the invoice message has its own tag, apart from payment requests and every spend message", async () => {
    const { spending, gen } = await payee(5n);
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const { invoice } = await signInvoice(spending, issued, TERMS);
    const words = [
      CHAIN,
      await addressOwner(issued.address),
      issued.address.viewX,
      0n,
      TERMS.assetId,
      TERMS.value,
      TERMS.expiry,
      invoice.id,
      BigInt(issued.address.pool),
    ].map((w) => new Fr(w));
    const m = await invoiceMessage(invoice);
    expect(m).toBe(
      (await taggedHash(KEY_LABELS.INVOICE.tag, words)).toBigInt(),
    );
    for (const tag of [
      KEY_LABELS.REQUEST.tag,
      TAG.MSG_WITHDRAW,
      TAG.MSG_TRANSFER,
      TAG.MSG_SPLIT,
      TAG.MSG_JOIN,
      TAG.MSG_KEYSTORE,
    ])
      expect(m).not.toBe((await taggedHash(tag, words)).toBigInt());
    expect(await decodeAddress(await encodeAddress(issued.address))).toEqual(
      issued.address,
    );
  });
});
