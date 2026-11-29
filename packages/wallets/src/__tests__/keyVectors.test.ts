import { describe, it, expect, beforeAll } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { Signature, Wallet } from "ethers";
import { Base8, mulPointEscalar, subOrder } from "@zk-kit/baby-jubjub";
import {
  DarkAccount,
  SIGNER_LOGIN_DOMAIN,
  SIGNER_LOGIN_MESSAGE,
  SIGNER_LOGIN_TYPES,
} from "../keys/DarkAccount";
import { Poseidon } from "../crypto/Poseidon";
import { stringToFr } from "../crypto/fields";

// Golden vectors for the production key tree, signature path:
// EOA EIP-712 login signature -> sk_root ("hisoka.root") -> sk_view ("hisoka.view") -> in_key_j ("hisoka.inKey", j).
// Any other implementation of the tree (a wallet in another language, a recovery tool) must reproduce them.
const EOA_PRIVATE_KEY = "0x" + "11".repeat(32);
const SETUP_SIGNATURE =
  "0x08afb7cf4189513d38543375d3e3d7cee13c68bec8c22c65369406d4621c18fc5f66fc88e217b9c8fca83ef39a342ff8e21408a92aedf0ef67688d6caa687c3d1b";
const SK_VIEW =
  "0x11422083f4905c64b840cccdac3849518e28000a8abeae20f3157524d7730a7e";
const SELF_SPEND_KEY =
  "0x00ba5376dc0a109d752dbabf7ea918058420a6bf73d69ff020ab747d97ed3bba";
const IN_KEYS: { j: bigint; key: string; pub: [bigint, bigint] }[] = [
  {
    j: 0n,
    key: "0x0478bd703d12e1aefdde71cfdc5dca32fcb520a65b3d6a0ddc7d5639ce85ef23",
    pub: [
      0x16d2d393e3389e5dc6981b6bde47f2fb5fcc86f2ec1a99f923bd940213393ee8n,
      0x25979b88a464887f07fa37abb73601dd9f650ae73b8d0c363b536bbf96afae15n,
    ],
  },
  {
    j: 1n,
    key: "0x03615409f96405d801e96a403c365ebd2c7287992fe54859dee560139dfae4c4",
    pub: [
      0x0e71b1d9f7dda303c0e8dec9b2af2282234451f7851cf63c24278ce498fe12b0n,
      0x15c1fb9f30cb2e6a95ec1aeace81021245356f53d1ef8a9313b431b1eb995bc7n,
    ],
  },
  {
    j: 2n,
    key: "0x02936c5f8eff6b7e9f20ec4f4811c67f25111ff7d23d03d44b87b2fb1ada1d4a",
    pub: [
      0x2738dad5f65a0a89fd214f8f4d75b0a36795b31aad91b1bce550dbc2218f0461n,
      0x0c69875cfdf91a11a9e879b78669e8a40ef9106eaeca2a739e8fbcb0ba7d1cb3n,
    ],
  },
];
const PUBLIC_INCOMING_KEY_0 =
  "0x055dc8d54027bc4213f7268f45d9b8a7df94cd7203a14555a39d1a9f67e855d5";
const SELF_EPHEMERAL_0 =
  "0x04dea2b1595bc2dbcf39fe7f439e66bf7d50e49d8e9a72c19710f74cddcc0893";
const STATE_KEY =
  "0x0b85e3787092bb587709fe5d504b3f2b582e33d8ee0c681c740cf71bd04a90e9";

// Mnemonic path: BIP-39 seed (PBKDF2-SHA512, 2048 rounds) -> sk_root ("hisoka.mnemonic") -> same subtree.
const MNEMONIC = "test test test test test test test test test test test junk";
const MNEMONIC_SK_VIEW =
  "0x301651afd47c1ed87e2620f1163c891a093ea75c7b8affaec70ffb94fd4899a6";
const MNEMONIC_IN_KEY_0 =
  "0x01031b859fcd796179b64c6170bbe026ddac30252876ef7aa289b73932d1b304";

/** The KDF as specified, rebuilt from the hash: Poseidon2([master, Poseidon2([label bytes]), index?]). */
async function specKdf(label: string, master: Fr, index?: bigint): Promise<Fr> {
  const tag = await stringToFr(label);
  const inputs = [master, tag];
  if (index !== undefined && index !== 0n) inputs.push(new Fr(index));
  return Poseidon.hash(inputs);
}

describe("production key tree golden vectors", () => {
  let account: DarkAccount;
  beforeAll(async () => {
    account = await DarkAccount.fromSigner(new Wallet(EOA_PRIVATE_KEY));
  });

  it("the login signature of the fixed EOA is the pinned one (RFC 6979, so deterministic)", async () => {
    const eoa = new Wallet(EOA_PRIVATE_KEY);
    expect(
      await eoa.signTypedData(
        SIGNER_LOGIN_DOMAIN,
        SIGNER_LOGIN_TYPES,
        SIGNER_LOGIN_MESSAGE,
      ),
    ).toBe(SETUP_SIGNATURE);
  });

  it("the hisoka.root path rebuilt from its spec reproduces sk_view and every in_key_j", async () => {
    const sig = Signature.from(SETUP_SIGNATURE);
    const sigWord =
      BigInt(
        "0x" + sig.r.slice(2) + sig.s.slice(2) + (sig.yParity ? "01" : "00"),
      ) % Fr.MODULUS;
    const skRoot = await specKdf("hisoka.root", new Fr(sigWord));
    const skView = await specKdf("hisoka.view", skRoot);
    expect(skView.toString()).toBe(SK_VIEW);
    for (const { j, key } of IN_KEYS) {
      const inKey =
        (await specKdf("hisoka.inKey", skView, j)).toBigInt() % subOrder;
      expect(new Fr(inKey).toString(), `in_key_${j}`).toBe(key);
    }
  });

  it("DarkAccount derives the pinned sk_view, in_key_j and in_pub_j", async () => {
    expect((await account.getViewKey()).toString()).toBe(SK_VIEW);
    for (const { j, key, pub } of IN_KEYS) {
      expect((await account.getIncomingKey(j)).toString(), `in_key_${j}`).toBe(
        key,
      );
      const got = await account.getIncomingPub(j);
      expect(got, `in_pub_${j}`).toEqual(pub);
      expect(mulPointEscalar(Base8, BigInt(key)), `in_pub_${j}`).toEqual(pub);
    }
  });

  it("pins the sibling keys under the same root", async () => {
    expect((await account.getSelfSpendKey()).toString()).toBe(SELF_SPEND_KEY);
    expect((await account.getPublicIncomingKey(0n)).toString()).toBe(
      PUBLIC_INCOMING_KEY_0,
    );
    expect((await account.getSelfEphemeral(0n)).toString()).toBe(
      SELF_EPHEMERAL_0,
    );
    expect((await account.getStateKey()).toString()).toBe(STATE_KEY);
  });

  it("pins the mnemonic path", async () => {
    const m = await DarkAccount.fromMnemonic(MNEMONIC);
    expect((await m.getViewKey()).toString()).toBe(MNEMONIC_SK_VIEW);
    expect((await m.getIncomingKey(0n)).toString()).toBe(MNEMONIC_IN_KEY_0);
  });
});
