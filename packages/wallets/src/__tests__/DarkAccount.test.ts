import { describe, it, expect, vi, beforeAll, afterEach } from "vitest";
import { inspect } from "node:util";
import { Wallet } from "ethers";
import { Base8, mulPointEscalar, subOrder } from "@zk-kit/baby-jubjub";
import {
  DarkAccount,
  SIGNER_LOGIN_DOMAIN,
  SIGNER_LOGIN_MESSAGE,
  SIGNER_LOGIN_TYPES,
  SignerLoginError,
  type TypedDataSigner,
} from "../keys/DarkAccount";
import { Kdf } from "../crypto/Kdf";
import { isEvenY } from "../note/keys";

const MNEMONIC = "test test test test test test test test test test test junk";
// The first well-known Hardhat development key: public, so the vector is reproducible anywhere.
const LOGIN_TEST_KEY =
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const LOGIN_SIGNATURE_KAT =
  "0xb6ed025820234cd7c6724b12dc28c6df76805b043be2e66da21c2ca65b6e34004a006cc9b743b0ce4981df35c9ac1ea0ffee9e0a807dcba269f852484c72ab5b1c";
const LOGIN_VIEW_KEY_KAT =
  "0x1ec2fe120c03cd56c928a58b987a5084943160ca988aa00ace972a21c87cc98a";
// Checked-in vector. pss-client turns these 32 bytes into an Ed25519 key and then into accountId, which
// is a server-side primary key, so a silent change here would orphan every stored blob.
const PSS_STATE_KEY_KAT =
  "0x0a8af92fddacb7bf30c09f0159261e469e3ab454a04cfe7071d76b00bee08eda";

describe("DarkAccount (Option A)", () => {
  afterEach(() => vi.restoreAllMocks());

  describe("root derivation", () => {
    it("derives one account deterministically from a mnemonic", async () => {
      const a = await DarkAccount.fromMnemonic(MNEMONIC);
      const b = await DarkAccount.fromMnemonic(MNEMONIC);
      expect((await a.getViewKey()).equals(await b.getViewKey())).toBe(true);
    });

    it("collapses case and whitespace variants of one mnemonic to one account", async () => {
      const canonical = await (
        await DarkAccount.fromMnemonic(MNEMONIC)
      ).getViewKey();
      const variants = [
        MNEMONIC.toUpperCase(),
        "Test test test test test test test test test test test junk",
        MNEMONIC.replace(/ /g, "  "),
      ];
      for (const variant of variants) {
        const view = await (
          await DarkAccount.fromMnemonic(variant)
        ).getViewKey();
        expect(view.equals(canonical)).toBe(true);
      }
    });

    it("derives one account from the EIP-712 login signature, pinned by a golden vector", async () => {
      const signer = new Wallet(LOGIN_TEST_KEY);
      expect(
        await signer.signTypedData(
          SIGNER_LOGIN_DOMAIN,
          SIGNER_LOGIN_TYPES,
          SIGNER_LOGIN_MESSAGE,
        ),
      ).toBe(LOGIN_SIGNATURE_KAT);
      const a = await DarkAccount.fromSigner(signer);
      const b = await DarkAccount.fromSigner(signer);
      expect((await a.getViewKey()).toString()).toBe(LOGIN_VIEW_KEY_KAT);
      expect((await a.getViewKey()).equals(await b.getViewKey())).toBe(true);
    });

    it("asks the signer twice, always for the pinned Hisoka domain", async () => {
      const signer = new Wallet(LOGIN_TEST_KEY);
      const spy = vi.spyOn(signer, "signTypedData");
      await DarkAccount.fromSigner(signer);
      expect(spy).toHaveBeenCalledTimes(2);
      for (const call of spy.mock.calls) {
        expect(call[0]).toEqual({ name: "Hisoka", version: "1" });
        expect(call[1]).toEqual(SIGNER_LOGIN_TYPES);
      }
    });

    it("refuses a signer that signs the same message differently twice", async () => {
      const randomised: TypedDataSigner = {
        signTypedData: (domain, types, value) =>
          Wallet.createRandom().signTypedData(domain, types, value),
      };
      const failure = await DarkAccount.fromSigner(randomised).catch(
        (e: unknown) => e,
      );
      expect(failure).toBeInstanceOf(SignerLoginError);
      expect((failure as SignerLoginError).reason).toBe(
        "NON_DETERMINISTIC_SIGNER",
      );
    });

    it("reports a signer that refuses as a typed failure", async () => {
      const refusing: TypedDataSigner = {
        signTypedData: () => Promise.reject(new Error("user rejected")),
      };
      const failure = await DarkAccount.fromSigner(refusing).catch(
        (e: unknown) => e,
      );
      expect(failure).toBeInstanceOf(SignerLoginError);
      expect((failure as SignerLoginError).reason).toBe("SIGNER_FAILED");
    });

    it("rejects an invalid mnemonic", async () => {
      await expect(
        DarkAccount.fromMnemonic("not a valid mnemonic phrase at all"),
      ).rejects.toThrow(/mnemonic/i);
    });
  });

  describe("key-material redaction", () => {
    it("refuses JSON serialization and redacts on inspect", async () => {
      const account = await DarkAccount.fromMnemonic(MNEMONIC);
      await account.getViewKey();
      await account.getSelfSpendKey();

      expect(() => JSON.stringify(account)).toThrow();

      const printed = inspect(account);
      expect(printed).toContain("redacted");
      expect(printed).not.toMatch(/[0-9a-f]{16}/i);
    });
  });

  describe("view-key caching", () => {
    it("caches the view key after the first derivation", async () => {
      const account = await DarkAccount.fromMnemonic(MNEMONIC);
      const deriveSpy = vi.spyOn(Kdf, "derive");
      await account.getViewKey();
      await account.getViewKey();
      expect(deriveSpy).toHaveBeenCalledTimes(1);
    });
  });

  describe("Option A key surface", () => {
    let account: DarkAccount;
    beforeAll(async () => {
      account = await DarkAccount.fromMnemonic(MNEMONIC);
    });

    it("domain-separates view, self-spend, incoming, self-ephemeral and state keys", async () => {
      const keys = [
        await account.getViewKey(),
        await account.getSelfSpendKey(),
        await account.getIncomingKey(0n),
        await account.getSelfEphemeral(0n),
        await account.getStateKey(),
      ];
      const distinct = new Set(keys.map((k) => k.toString()));
      expect(distinct.size).toBe(keys.length);
      for (const k of keys.slice(1)) expect(k.isZero()).toBe(false);
    });

    it("pins the PSS state key, which seeds an off-package account identifier", async () => {
      const stateKey = await account.getStateKey();
      expect(stateKey.toString()).toBe(PSS_STATE_KEY_KAT);
      expect(stateKey.toBuffer().length).toBe(32);
      expect((await account.getStateKey()).equals(stateKey)).toBe(true);
    });

    it("derives the state key from the root, not from the view key", async () => {
      const stateKey = await account.getStateKey();
      const fromView = await Kdf.derive(
        "hisoka.pss.state",
        await account.getViewKey(),
      );
      expect(stateKey.equals(fromView)).toBe(false);
    });

    it("derives deterministic per-index incoming keys with matching public keys", async () => {
      const in1a = await account.getIncomingKey(1n);
      const in1b = await account.getIncomingKey(1n);
      const in2 = await account.getIncomingKey(2n);
      expect(in1a.equals(in1b)).toBe(true);
      expect(in1a.equals(in2)).toBe(false);

      const pub = await account.getIncomingPub(1n);
      const expected = mulPointEscalar(Base8, in1a.toBigInt());
      expect(pub[0]).toBe(expected[0]);
      expect(pub[1]).toBe(expected[1]);
    });

    it("derives deterministic per-index self ephemerals and a stable self-spend pub", async () => {
      const e1a = await account.getSelfEphemeral(1n);
      const e1b = await account.getSelfEphemeral(1n);
      const e2 = await account.getSelfEphemeral(2n);
      expect(e1a.equals(e1b)).toBe(true);
      expect(e1a.equals(e2)).toBe(false);

      const spendPub = await account.getSelfSpendPub();
      const expected = mulPointEscalar(
        Base8,
        (await account.getSelfSpendKey()).toBigInt(),
      );
      expect(spendPub[0]).toBe(expected[0]);
      expect(spendPub[1]).toBe(expected[1]);
    });

    it("keeps every derived scalar inside the prime-order subgroup", async () => {
      for (const i of [0n, 1n, 5n, 42n]) {
        const inKey = (await account.getIncomingKey(i)).toBigInt();
        const eph = (await account.getSelfEphemeral(i)).toBigInt();
        expect(inKey).toBeGreaterThan(0n);
        expect(inKey).toBeLessThan(subOrder);
        expect(eph).toBeGreaterThan(0n);
        expect(eph).toBeLessThan(subOrder);
      }
    });
  });

  describe("canonical even-y discovery tags", () => {
    it("rolls incoming and self tags to an even-y point", async () => {
      const account = await DarkAccount.fromMnemonic(MNEMONIC);
      const incoming = await account.canonicalIncomingAddress(0n);
      const self = await account.canonicalSelfTag(0n);

      expect(isEvenY(incoming.pub)).toBe(true);
      expect(isEvenY(self.pub)).toBe(true);
      expect(incoming.tag.toBigInt()).toBe(incoming.pub[0]);
      expect(self.tag.toBigInt()).toBe(self.pub[0]);
      expect(incoming.index).toBeGreaterThanOrEqual(0n);
      expect(self.index).toBeGreaterThanOrEqual(0n);
    });
  });
});
