import { describe, expect, it } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { taggedHash } from "../note/sponge";
import { TAG } from "../note/tags";
import { FR_MODULUS } from "../note/grumpkin";
import { deriveAddress } from "../keys/account";
import {
  addressGenerationKey,
  addressOwner,
  encodeAddress,
  decodeAddress,
  incomingViewingKey,
  KEY_LABELS,
  type PaymentRequest,
  PaymentRequestError,
  requestMessage,
  signPaymentRequest,
  SpendingKey,
  verifyPaymentRequest,
} from "../keys";
import { TEST_POOL } from "./helpers/pool";

const CHAIN = 31337n;
const ACCOUNT_ID = 0x0a11ce5n;
const TERMS: Omit<PaymentRequest, "id"> = {
  chainId: CHAIN,
  core: 0x1c0de5n,
  assetId: 0x1234n + CHAIN * (1n << 160n),
  minValue: 1_000n,
  refundTo: "0x00000000000000000000000000000000000000f0",
  expiry: 2_000_000n,
};
const REQUEST: PaymentRequest = { ...TERMS, id: 42n };

async function payee(seed: bigint) {
  const spending = await SpendingKey.derive(seed, 0n);
  const gen = addressGenerationKey(
    await incomingViewingKey(spending.fullViewingKey),
  );
  return { spending, gen };
}

describe("payment requests", () => {
  it("a payee signs a request under its address's AK_d, for either owner kind, and a payer verifies it from the string", async () => {
    const { spending, gen } = await payee(5n);
    for (const account of [undefined, { accountId: ACCOUNT_ID }]) {
      const issued = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        CHAIN,
        2n,
        account,
      );
      const signed = await signPaymentRequest(spending, issued, TERMS);
      const address = await decodeAddress(await encodeAddress(issued.address));
      await expect(
        verifyPaymentRequest(address, signed, 1_000n),
      ).resolves.toBeUndefined();
    }
  });

  it("refuses altered terms, an expired request, another chain and another payee's signature", async () => {
    const { spending, gen } = await payee(5n);
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const signed = await signPaymentRequest(spending, issued, TERMS);
    const r = signed.request;
    for (const altered of [
      { ...r, core: r.core + 1n },
      { ...r, assetId: r.assetId + 1n },
      { ...r, minValue: 999n },
      { ...r, refundTo: "0x00000000000000000000000000000000000000f1" },
      { ...r, expiry: r.expiry + 1n },
      { ...r, id: r.id + 1n },
    ]) {
      await expect(
        verifyPaymentRequest(
          issued.address,
          { ...signed, request: altered },
          0n,
        ),
      ).rejects.toThrow(/not signed by this address's authority key/);
    }
    await expect(
      verifyPaymentRequest(issued.address, signed, TERMS.expiry),
    ).rejects.toThrow(/expired/);
    await expect(
      verifyPaymentRequest({ ...issued.address, chainId: 1n }, signed, 0n),
    ).rejects.toThrow(/chain/);
    const other = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      3n,
    );
    await expect(
      verifyPaymentRequest(other.address, signed, 0n),
    ).rejects.toBeInstanceOf(PaymentRequestError);
    const stranger = await payee(6n);
    await expect(
      signPaymentRequest(stranger.spending, issued, TERMS),
    ).rejects.toThrow(/not issued by this spending key/);
    await expect(
      signPaymentRequest(spending, issued, { ...TERMS, chainId: 1n }),
    ).rejects.toThrow(/differs from the address's chain/);
  });

  it("binds the owner, tag and expiry against replay; a rewritten account authority item changes the owner", async () => {
    const victim = await payee(5n);
    const attacker = await payee(6n);
    const theirs = await deriveAddress(
      victim.gen,
      victim.spending.recovery(TEST_POOL),
      CHAIN,
      2n,
      {
        accountId: ACCOUNT_ID,
      },
    );
    const mine = await deriveAddress(
      attacker.gen,
      attacker.spending.recovery(TEST_POOL),
      CHAIN,
      7n,
    );
    const rewritten = await decodeAddress(
      await encodeAddress({
        ...theirs.address,
        authority: mine.address.authority,
      }),
    );
    expect(rewritten.viewX).toBe(theirs.address.viewX);
    expect(await addressOwner(rewritten)).not.toBe(theirs.owner);
    const honest = await signPaymentRequest(victim.spending, theirs, TERMS);
    await expect(
      verifyPaymentRequest(theirs.address, honest, 0n),
    ).resolves.toBeUndefined();
    await expect(
      verifyPaymentRequest(rewritten, honest, 0n),
    ).rejects.toBeInstanceOf(PaymentRequestError);
    const handle = theirs.address.handle;
    if (handle === null) throw new Error("an account address carries a handle");
    await expect(
      verifyPaymentRequest(
        { ...theirs.address, handle: handle + 1n },
        honest,
        0n,
      ),
    ).rejects.toBeInstanceOf(PaymentRequestError);
    await expect(
      verifyPaymentRequest(
        { ...theirs.address, viewX: mine.address.viewX },
        honest,
        0n,
      ),
    ).rejects.toBeInstanceOf(PaymentRequestError);
    await expect(
      verifyPaymentRequest({ ...theirs.address, expiry: 9n }, honest, 0n),
    ).rejects.toBeInstanceOf(PaymentRequestError);
    // The limit for a payer that pins only V_d.x: whoever rewrote the authority item signs over the rewritten string
    // and the request verifies, but the owner it names is no longer the victim's, so a payer that pinned the victim's
    // owner refuses the string before it pays.
    const forged = await signPaymentRequest(
      attacker.spending,
      { ...mine, address: rewritten },
      { ...TERMS, core: 0xbadn },
    );
    await expect(
      verifyPaymentRequest(rewritten, forged, 0n),
    ).resolves.toBeUndefined();
    expect(await addressOwner(rewritten)).not.toBe(theirs.owner);
    const keyForm = await deriveAddress(
      victim.gen,
      victim.spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    expect(
      await addressOwner({
        ...keyForm.address,
        authority: mine.address.authority,
      }),
    ).not.toBe(keyForm.owner);
  });

  it("the signer draws the request id: uniform below p, never the caller's", async () => {
    const { spending, gen } = await payee(5n);
    const issued = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const ids = [];
    for (let i = 0; i < 8; i++)
      ids.push((await signPaymentRequest(spending, issued, TERMS)).request.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id > 0n && id < FR_MODULUS).toBe(true);
    expect(ids.some((id) => id >> 200n !== 0n)).toBe(true);
  });

  it("the request message has its own tag, so no request signature is a spend signature", async () => {
    const { gen, spending } = await payee(5n);
    const { address } = await deriveAddress(
      gen,
      spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const m = await requestMessage(address, REQUEST);
    const words = [
      REQUEST.chainId,
      await addressOwner(address),
      address.viewX,
      0n,
      REQUEST.core,
      REQUEST.assetId,
      REQUEST.minValue,
      BigInt(REQUEST.refundTo),
      REQUEST.expiry,
      REQUEST.id,
    ].map((w) => new Fr(w));
    expect(m).toBe(
      (await taggedHash(KEY_LABELS.REQUEST.tag, words)).toBigInt(),
    );
    for (const spendTag of [
      TAG.MSG_WITHDRAW,
      TAG.MSG_TRANSFER,
      TAG.MSG_SPLIT,
      TAG.MSG_JOIN,
      TAG.MSG_KEYSTORE,
    ])
      expect(m).not.toBe((await taggedHash(spendTag, words)).toBigInt());
    await expect(
      requestMessage(address, { ...REQUEST, expiry: 0n }),
    ).rejects.toThrow(/expiry/);
    await expect(
      requestMessage(address, { ...REQUEST, id: 0n }),
    ).rejects.toThrow(/request id/);
  });
});
