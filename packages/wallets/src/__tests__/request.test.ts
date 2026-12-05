import { describe, expect, it } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { taggedHash } from "../note/sponge";
import { TAG } from "../note/tags";
import {
  addressGenerationKey,
  deriveAddress,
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

const CHAIN = 31337n;
const ACCOUNT_ID = 0x0a11ce5n;
const REQUEST: PaymentRequest = {
  chainId: CHAIN,
  core: 0x1c0de5n,
  assetId: 0x1234n + CHAIN * (1n << 160n),
  minValue: 1_000n,
  refundTo: "0x00000000000000000000000000000000000000f0",
  expiry: 2_000_000n,
  id: 42n,
};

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
      const issued = await deriveAddress(gen, CHAIN, 2n, account);
      const signed = await signPaymentRequest(spending, issued, REQUEST);
      const address = await decodeAddress(await encodeAddress(issued.address));
      await expect(
        verifyPaymentRequest(address, signed, 1_000n),
      ).resolves.toBeUndefined();
    }
  });

  it("refuses altered terms, an expired request, another chain and another payee's signature", async () => {
    const { spending, gen } = await payee(5n);
    const issued = await deriveAddress(gen, CHAIN, 2n);
    const signed = await signPaymentRequest(spending, issued, REQUEST);
    for (const altered of [
      { ...REQUEST, core: REQUEST.core + 1n },
      { ...REQUEST, assetId: REQUEST.assetId + 1n },
      { ...REQUEST, minValue: 999n },
      { ...REQUEST, refundTo: "0x00000000000000000000000000000000000000f1" },
      { ...REQUEST, expiry: REQUEST.expiry + 1n },
      { ...REQUEST, id: 43n },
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
      verifyPaymentRequest(issued.address, signed, REQUEST.expiry),
    ).rejects.toThrow(/expired/);
    await expect(
      verifyPaymentRequest({ ...issued.address, chainId: 1n }, signed, 0n),
    ).rejects.toThrow(/chain/);
    const other = await deriveAddress(gen, CHAIN, 3n);
    await expect(
      verifyPaymentRequest(other.address, signed, 0n),
    ).rejects.toBeInstanceOf(PaymentRequestError);
    const stranger = await payee(6n);
    await expect(
      signPaymentRequest(stranger.spending, issued, REQUEST),
    ).rejects.toThrow(/not issued by this spending key/);
    await expect(
      signPaymentRequest(spending, issued, { ...REQUEST, chainId: 1n }),
    ).rejects.toThrow(/differs from the address's chain/);
  });

  it("the request message has its own tag, so no request signature is a spend signature", async () => {
    const m = await requestMessage(REQUEST);
    const words = [
      REQUEST.chainId,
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
    await expect(requestMessage({ ...REQUEST, expiry: 0n })).rejects.toThrow(
      /expiry/,
    );
  });
});
