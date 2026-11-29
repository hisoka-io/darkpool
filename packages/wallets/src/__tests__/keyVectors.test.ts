import { describe, it, expect, beforeAll } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { Signature, Wallet } from "ethers";
import { Base8, mulPointEscalar, subOrder } from "@zk-kit/baby-jubjub";
import { DarkAccount } from "../keys/DarkAccount";
import { Poseidon } from "../crypto/Poseidon";
import { stringToFr } from "../crypto/fields";

// Golden vectors for the production key tree, signature path:
// EOA signature -> sk_root ("hisoka.root") -> sk_view ("hisoka.view") -> in_key_j ("hisoka.inKey", j).
// Any other implementation of the tree (a wallet in another language, a recovery tool) must reproduce them.
const EOA_PRIVATE_KEY = "0x" + "11".repeat(32);
const SETUP_MESSAGE = "Hisoka Dark Account Setup";
const SETUP_SIGNATURE =
  "0xb9ffe2ba51c3546487f0d5d4eca4edaed412e7427fdd9fe0a003354e2f35f7646c6033b2c18d59f9955c5b630c5478815b4ce6f5d959afe0223e8a35d7b7da031c";
const SK_VIEW =
  "0x2cbe75c39048113f452de9d5ec920a326ed255c171b865ea1e3c96b3591a9046";
const SELF_SPEND_KEY =
  "0x044f6acb8c0f076f891d17a22064b0810d6c1c1dd14f6e2ef9c3ae38cb602d65";
const IN_KEYS: { j: bigint; key: string; pub: [bigint, bigint] }[] = [
  {
    j: 0n,
    key: "0x03754ba22a5b02a895950d1b47af346aecb56c6c3d157b10a4c10c25bbf56547",
    pub: [
      0x1c64bd6d3662916d14282aad6b9194d088e333a7eb3924a740ed5712e0d06695n,
      0x233d35ed1d9b2ce8241d251a14e0e11162d69e8e267dff16d0b24fcf4ad22679n,
    ],
  },
  {
    j: 1n,
    key: "0x03373511f697a4893931ff46ebb2f4b3fe931f8a31b4137aff1f7b2aeaa75699",
    pub: [
      0x220eb7d4942ac1b6eea95c8b503ab41c07235281894143f6de59ea3e06acae41n,
      0x07d1ba6a9a0d0a5e6a18d0408e2b0778097491339c2e362e03b1ab706b6d036bn,
    ],
  },
  {
    j: 2n,
    key: "0x00ee8056c8e343d13afebabea6140db96c7c3d44dabb2a62bb01262a84958211",
    pub: [
      0x1dc36276083764337c195224b46c555da3c38060940ee833e4bc34549f9f4c5en,
      0x1289d2c857a05375134877a27bb118b13d4fb11e14c77d7c326b65bcd40998aan,
    ],
  },
];
const PUBLIC_INCOMING_KEY_0 =
  "0x0450910db50d2643525e4cdab5b620d758823ee1a3732e0d243b85f23efc29e2";
const SELF_EPHEMERAL_0 =
  "0x03213cce7f428c7cdcbef1c214d643eca4f1eb4187398767a6d4b1e1af7021a9";
const STATE_KEY =
  "0x0a9039da167e35a71c105375ec097cd1dd8bb96cd54b327e20744ae0014212a4";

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
    account = await DarkAccount.fromSignature(SETUP_SIGNATURE);
  });

  it("the setup signature of the fixed EOA is the pinned one (RFC 6979, so deterministic)", async () => {
    const eoa = new Wallet(EOA_PRIVATE_KEY);
    expect(await eoa.signMessage(SETUP_MESSAGE)).toBe(SETUP_SIGNATURE);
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
