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
import { TEST_POOL } from "./helpers/pool";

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
      recovery: 0x5e0002n,
      pool: TEST_POOL,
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
      0x6d0d72b532639412d9b40f5dc98e630e19a4ed0954f049fc87a0f81e1d9c2c5fn,
    );
    expect(paid.cekWrap).toBe(
      0x6413231757465ed3dd8cce3527a8b7650e6e7e9f515f77ca3aab06cf027e4604n,
    );
    expect([paid.ciphertext[0], paid.ciphertext[6]]).toEqual([
      0x3340a31b043f813b0b436680a6eed51f084d7957cb8715e827461fc71f7f7cf5n,
      0x5e13bc31dcbb63fa9b5d6243858398ff86f0f3ef76e7e27509ba0840764de297n,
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
    const owner = await keyOwner(await fixedBase(1n), nkX, 0x5e0001n);
    const minted = await mintSelfOutput(CHANGE_EPH, C, owner, nkX, 0n, {
      assetId: ASSET,
      value: 100n,
    });
    expect(minted.leaf).toBe(
      0x5bba06c2ebfe9de4be006d995b5e5b040d682755dcf5b2d4f43adaf252a0f232n,
    );
    expect([minted.ciphertext[0], minted.ciphertext[4]]).toEqual([
      0x17c68dd07f6d0058f5a7c36012a691164b1b08c2e8f102cd00a674fb75b4a2cen,
      0x2088770fd24f4d1278a760d08c1096c04a1059f47aeb097528796fef6d719ce9n,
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
      const issued = await deriveAddress(
        gen,
        spending.recovery(TEST_POOL),
        1n,
        3n,
        account,
      );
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
        expect(holder).toEqual({
          kind: "account",
          accountId: 0xacc0n,
          blind,
          ownerTag: issued.ownerTag,
        });
        expect(output.note.owner).toBe(
          await accountOwner(
            await addressHandle(0xacc0n, blind),
            issued.address.nkX,
            issued.ownerTag,
          ),
        );
        expect(output.note.owner).not.toBe(issued.owner);
      }
      await expect(
        ownedNullifier(
          fvk,
          { chainId: 1n, pool: TEST_POOL },
          input,
          await fixedBase(C_SECRET + 1n),
        ),
      ).rejects.toThrow(/not the note's C_mint.x/);
    }
  });
});
