import { describe, expect, it } from "vitest";
import { fixedBase } from "../note/grumpkin";
import { accountOwner, addressHandle, keyOwner } from "../note/note";
import { deriveAddress } from "../keys/account";
import {
  addressGenerationKey,
  changeBlind,
  incomingViewingKey,
  type PaymentAddress,
  SpendingKey,
  transactionSecrets,
} from "../keys";
import {
  holderOf,
  mintPaymentOutput,
  mintSelfOutput,
  OutputError,
  type OwnedNote,
  ownedNullifier,
  selfOutputOf,
} from "../tx/outputs";

// The Noir mint fixtures (shared/src/mint.nr, standard circuit tests), as note.test.ts pins them.
const C_SECRET = 0x0c0ffeen;
const ASSET = 0x11234567890123456789012345678901234567890n;
const CHANGE_EPH = 0x0e0en;
const PAYMENT_EPH = 0x0f0fn;
const MEMO: [bigint, bigint] = [
  0x1686900000000000000000000000000000000000000000000000000000000n,
  0n,
];

describe("outputs minted off circuit", () => {
  it("a payment output reproduces the Noir transfer KAT: leaf, wrap, tag and ciphertext", async () => {
    const C = await fixedBase(C_SECRET);
    const payee: PaymentAddress = {
      chainId: 1n,
      authority: await fixedBase(11n),
      nkX: (await fixedBase(13n)).x,
      viewX: (await fixedBase(17n)).x,
      handle: null,
      expiry: null,
      ignoredItems: [],
    };
    const paid = await mintPaymentOutput(
      PAYMENT_EPH,
      C,
      payee,
      { assetId: ASSET, value: 40n },
      MEMO,
    );
    expect(paid.leaf).toBe(
      0x19d577e4b52c55ff4b6a781d516651e69fd8370dcbca9c505ecb53d9016e1ef8n,
    );
    expect(paid.cekWrap).toBe(
      0x06968438cfa3b83f544af27f20bd8b27fe1d68e3b2a5a0c197cd4af19117b576n,
    );
    expect([paid.ciphertext[0], paid.ciphertext[6]]).toEqual([
      0x0c13d2487fe66eb3ee1cb1bdf0404e58c28ebf9466ff35c6d02d9b1e7df50082n,
      0x19e3209b86c95b1026d73f933dd2bf84c02faf9840aa7d8336279d987b6694e1n,
    ]);
    expect(paid.tag).toBe(payee.viewX);
    await expect(
      mintPaymentOutput(
        PAYMENT_EPH,
        C,
        payee,
        { assetId: ASSET, value: 0n },
        MEMO,
      ),
    ).rejects.toBeInstanceOf(OutputError);
  });

  it("a self output reproduces the Noir deposit KAT and refuses a zero owner", async () => {
    const C = await fixedBase(C_SECRET);
    const nkX = (await fixedBase(8n)).x;
    const owner = await keyOwner(await fixedBase(1n), nkX);
    const minted = await mintSelfOutput(CHANGE_EPH, C, owner, nkX, 0n, {
      assetId: ASSET,
      value: 100n,
    });
    expect(minted.leaf).toBe(
      0x144d98653117687bc9751dc7b040d562f550d4bdbb8aa45bced31b012e458cb9n,
    );
    expect([minted.ciphertext[0], minted.ciphertext[4]]).toEqual([
      0x1833e5427fc1a1dd29ec61f5fcdd694ec3eb415da049cadde4e1cd3fe49b18afn,
      0x2163a7e4e29b514870485bfe3ea17f0ab6b12ad0759ff1bf5b0ef619e6f83044n,
    ]);
    await expect(
      mintSelfOutput(CHANGE_EPH, C, 0n, nkX, 0n, { assetId: ASSET, value: 1n }),
    ).rejects.toThrow(/owner must be non-zero/);
  });

  it("a self output keeps a key holder's owner and gives an account holder a fresh seed-derived blind", async () => {
    const spending = await SpendingKey.derive(7n, 0n);
    const fvk = spending.fullViewingKey;
    const gen = addressGenerationKey(await incomingViewingKey(fvk));
    const C = await fixedBase(C_SECRET);
    const nf0 = 0x99n;
    for (const account of [undefined, { accountId: 0xacc0n }]) {
      const issued = await deriveAddress(gen, 1n, 3n, account);
      const input: OwnedNote = {
        note: (
          await mintSelfOutput(
            CHANGE_EPH,
            C,
            issued.owner,
            issued.address.nkX,
            0n,
            {
              assetId: ASSET,
              value: 10n,
            },
          )
        ).note,
        leaf: 1n,
        leafIndex: 4n,
        d: 3n,
        nkX: issued.address.nkX,
        holder: holderOf(issued),
      };
      const { output, holder } = await selfOutputOf(
        fvk,
        nf0,
        1n,
        input,
        C,
        4n,
        {
          assetId: ASSET,
          value: 10n,
        },
      );
      if (account === undefined) {
        expect(holder).toEqual({ kind: "key" });
        expect(output.note.owner).toBe(issued.owner);
      } else {
        const blind = await changeBlind(await transactionSecrets(fvk, nf0), 1n);
        expect(holder).toEqual({ kind: "account", accountId: 0xacc0n, blind });
        expect(output.note.owner).toBe(
          await accountOwner(
            await addressHandle(0xacc0n, blind),
            issued.address.nkX,
          ),
        );
        expect(output.note.owner).not.toBe(issued.owner);
      }
      await expect(
        ownedNullifier(fvk, 1n, input, await fixedBase(C_SECRET + 1n)),
      ).rejects.toThrow(/not the note's C_mint.x/);
    }
  });
});
