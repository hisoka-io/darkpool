import { describe, it, expect } from "vitest";
import { poseidon2Hash } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  BoundParamsError,
  GENERATOR,
  GRUMPKIN_ORDER,
  FR_MODULUS,
  NoteV2,
  PARENTS_HIDDEN_V2,
  SCHNORR_DOMAIN,
  SpongeTagError,
  TAG,
  TAG_LABELS,
  TagName,
  assetIdV2,
  boundParamsHashV2,
  challenge,
  claimMemoIdV2,
  claimMessage,
  decryptWords,
  ecdhX,
  encryptWords,
  fixedBase,
  isOnCurve,
  joinMessage,
  keystream,
  leafV2,
  mintPsi,
  negate,
  nullifierV2,
  nullifierV2FromCompliance,
  ownerV2,
  packParentsV2,
  packedHead,
  paymentPlaintext,
  schnorrSign,
  schnorrVerify,
  selfPlaintext,
  splitMessage,
  taggedHash,
  transferMessage,
  unpackHead,
  unwrapCek,
  withdrawActionParamsV2,
  withdrawMessage,
  wrapCek,
} from "../notev2/index.js";

// Golden values pinned in Noir circuits/v2 (sponge.nr, note.nr, withdraw_v2/transfer_v2/join_v2 tests.nr).
const fr = (v: bigint): Fr => new Fr(v);
const COMPLIANCE_SECRET = 0x0c0ffeen;
const SPENDER_ASK = 1n;
const SPENDER_NK = 8n;
const PAYEE_ASK = 11n;
const PAYEE_NK = 13n;
const PAYEE_VIEW = 17n;
const ASSET = 0x11234567890123456789012345678901234567890n;
const BOUND = 0x0b0bn;
const NONCE = 0x0d0dn;
const INPUT_PSI = 0x0a11cen;
const CHANGE_EPH = 0x0e0en;
const PAYMENT_EPH = 0x0f0fn;
const SIBLING = 0x5151n;
const MEMO: [bigint, bigint] = [
  0x1686900000000000000000000000000000000000000000000000000000000n,
  0n,
];

function note(
  value: bigint,
  owner: bigint,
  psi: bigint,
  parents: bigint,
  cMintX: bigint,
): NoteV2 {
  return {
    noteVersion: 2n,
    assetId: ASSET,
    noteType: 0n,
    conditionsHash: 0n,
    value,
    owner,
    psi,
    parents,
    cMintX,
  };
}

async function node3(l: bigint, r: bigint, level: bigint): Promise<bigint> {
  return (await poseidon2Hash([fr(l), fr(r), fr(level)])).toBigInt();
}

describe("note v2 sponge and tags", () => {
  it("derives every tag from its keccak label", () => {
    for (const name of Object.keys(TAG) as TagName[]) {
      const top8 = BigInt(
        keccak256(toUtf8Bytes(TAG_LABELS[name])).slice(0, 18),
      );
      expect(TAG[name]).toBe(top8);
    }
    expect(SCHNORR_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin.v1"))) % FR_MODULUS,
    );
    expect(new Set(Object.values(TAG)).size).toBe(Object.keys(TAG).length);
  });

  it("equals plain Poseidon2 at tag zero for every length up to 9", async () => {
    for (let n = 1; n <= 9; n++) {
      const xs = Array.from({ length: n }, (_, i) => fr(BigInt(i + 1)));
      expect((await taggedHash(0n, xs)).toBigInt()).toBe(
        (await poseidon2Hash(xs)).toBigInt(),
      );
    }
    expect((await taggedHash(0n, [fr(1n), fr(2n), fr(3n)])).toBigInt()).toBe(
      0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n,
    );
  });

  it("reproduces the Noir tagged-hash and keystream KATs", async () => {
    expect(
      (await taggedHash(TAG.OWNER, [fr(1n), fr(2n), fr(3n)])).toBigInt(),
    ).toBe(0x1d5cc9df8f0eb76dec6b4b09134ee4763273ba9ed061e80b0b363f2bd8bd8cf3n);
    const nine = Array.from({ length: 9 }, (_, i) => fr(BigInt(i + 1)));
    expect((await taggedHash(TAG.LEAF, nine)).toBigInt()).toBe(
      0x0f3dd2e185516f9082f4ef34391f900741ad3c0c693170af1e84c767bf1f599dn,
    );
    expect((await taggedHash(TAG.PSI, [fr(7n)])).toBigInt()).toBe(
      0x0e4523bb805a431974862bbc93cd2e453538be7d116349742c6206cb0417e149n,
    );
    const ks = (await keystream(fr(0x1234n), 7)).map((k) => k.toBigInt());
    expect(ks[0]).toBe(
      0x14e0740d76a89a56c34ab3af4bef7aeceb4e8477daa5d4e9b0088cde22eac196n,
    );
    expect(ks[3]).toBe(
      0x055462a731d5ea53591229881b7ec7f1bf448912b780ac9ef8bf38b32d3ef5f1n,
    );
    expect(ks[6]).toBe(
      0x0ae3d11be045b97614b1b38588971dd6dca638e5639cb2fc591eaacba9a9c040n,
    );
  });

  it("refuses a tag at or above 2^64", async () => {
    await expect(taggedHash(1n << 64n, [fr(1n)])).rejects.toBeInstanceOf(
      SpongeTagError,
    );
  });

  it("round-trips the cipher and garbles under a wrong key", async () => {
    const pt = [1n, 2n, 3n, 4n, 5n, 6n, 7n];
    const ct = await encryptWords(0x1234n, pt);
    expect(await decryptWords(0x1234n, ct)).toEqual(pt);
    expect((await decryptWords(0x1235n, ct))[0]).not.toBe(1n);
  });
});

describe("note v2 leaf and packing", () => {
  const kat = note(100n, 0x11n, 0x22n, 0x400000002n, 0x33n);

  it("reproduces the Noir leaf and head KATs", async () => {
    expect(await leafV2(kat)).toBe(
      0x2d36196d70caa0a257a542a15cc0643ff5af79417662a7ae9f1d948ada516661n,
    );
    expect(packedHead(kat)).toEqual([
      0x2000000000000000000011234567890123456789012345678901234567890n,
      0x40000000200000000000000000000000000000064n,
    ]);
  });

  it("unpacks what it packs, including the hidden-parents sentinel", () => {
    for (const parents of [0n, 0x400000002n, PARENTS_HIDDEN_V2]) {
      const [w0, w1] = packedHead({
        ...kat,
        parents,
        noteType: 1n,
        value: (1n << 128n) - 1n,
      });
      expect(unpackHead(w0, w1)).toEqual({
        noteVersion: 2n,
        noteType: 1n,
        assetId: ASSET,
        value: (1n << 128n) - 1n,
        parents,
      });
    }
    expect(() => unpackHead(1n << 240n, 0n)).toThrow(
      "payload version 1 is not v2",
    );
    expect(() => packParentsV2(1n << 32n, 0n)).toThrow("u32");
    expect(() =>
      unpackHead(2n << 240n, (PARENTS_HIDDEN_V2 + 1n) << 128n),
    ).toThrow("packed parents exceed 2^64");
  });

  it("packs a chain id only from [1, 2^64)", () => {
    const token = ASSET & ((1n << 160n) - 1n);
    expect(assetIdV2(token, (1n << 64n) - 1n)).toBe(
      token + (((1n << 64n) - 1n) << 160n),
    );
    expect(() => assetIdV2(token, 0n)).toThrow("chain id must be in [1, 2^64)");
    expect(() => assetIdV2(token, 1n << 64n)).toThrow(
      "chain id must be in [1, 2^64)",
    );
  });
});

describe("note v2 Grumpkin keys and signatures", () => {
  it("matches the barretenberg generator and rejects the identity encoding", () => {
    expect(GENERATOR).toEqual({
      x: 1n,
      y: 17631683881184975370165255887551781615748388533673675138860n,
    });
    expect(isOnCurve({ x: 0n, y: 0n })).toBe(false);
    expect(GRUMPKIN_ORDER > FR_MODULUS).toBe(true);
  });

  it("computes one nullifier from the owner side and the compliance side, and the twin gives the same", async () => {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const nk = await fixedBase(SPENDER_NK);
    const byOwner = await nullifierV2(SPENDER_NK, c, 0x77n, 5n);
    expect(
      await nullifierV2FromCompliance(COMPLIANCE_SECRET, nk, 0x77n, 5n),
    ).toBe(byOwner);
    expect(
      await nullifierV2FromCompliance(COMPLIANCE_SECRET, negate(nk), 0x77n, 5n),
    ).toBe(byOwner);
    expect(await nullifierV2(SPENDER_NK, negate(c), 0x77n, 5n)).toBe(byOwner);
    expect(await nullifierV2(7n, negate(c), 0x77n, 5n)).toBe(
      await nullifierV2(7n, c, 0x77n, 5n),
    );
  });

  it("signs natively with ask = 1 exactly as the Noir fixture does", async () => {
    const m = 0x1234n;
    const sig = await schnorrSign(SPENDER_ASK, 5n, m);
    const e = await challenge(sig.r, GENERATOR, m);
    expect(sig.z).toBe(5n + e);
    expect(await schnorrVerify(GENERATOR, sig, m)).toBe(true);
  });

  it("rejects the z values that only an x-only comparison would accept", async () => {
    const m = 0x1234n;
    const k = 5n;
    const r = await fixedBase(k);
    const e = await challenge(r, GENERATOR, m);
    expect(await schnorrVerify(GENERATOR, { r, z: e - k }, m)).toBe(false);
    const zTwin = GRUMPKIN_ORDER - k - e;
    expect(zTwin < FR_MODULUS).toBe(true);
    expect(await schnorrVerify(GENERATOR, { r, z: zTwin }, m)).toBe(false);
  });

  it("verifies a general signature and rejects every tampering", async () => {
    const ask =
      0x2b9f4d7e61c3a5082f6e4d1c9b7a5e3f1d2c4b6a8e0f9d7c5b3a1e2f4d6c8b0an %
      FR_MODULUS;
    const ak = await fixedBase(ask);
    const m = 0x0abcn;
    const sig = await schnorrSign(ask, 0x5eedn, m);
    expect(await schnorrVerify(ak, sig, m)).toBe(true);
    expect(await schnorrVerify(ak, sig, m + 1n)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, z: sig.z + 1n }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, r: negate(sig.r) }, m)).toBe(
      false,
    );
    expect(await schnorrVerify(negate(ak), sig, m)).toBe(false);
    expect(sig).toEqual(TS_SIGNATURE);
  });
});

// Signed by the TS signer above; Noir fixtures.nr verifies these exact literals.
const TS_SIGNATURE = {
  r: {
    x: 0x22e54a7c1a5efb19e67dcdff2f7ba984022d228207b79572804432a58dab1a6n,
    y: 0x2eb8db9a3b266a86023434a0a2bb5c83d727138a8f22a0082f8e8c867795932an,
  },
  z: 0x48b2f83500626f7b1ee0657a47b7021524f329d56c2dc1badf882eb0d86c685n,
};

describe("note v2 circuit golden vectors", () => {
  async function spender() {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const ak = await fixedBase(SPENDER_ASK);
    const nk = await fixedBase(SPENDER_NK);
    return { c, ak, nkX: nk.x, owner: await ownerV2(ak, nk.x) };
  }

  async function changeNote(
    value: bigint,
    owner: bigint,
    parents: bigint,
    eph: bigint,
  ) {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const { leafPsi } = await mintPsi(eph, c);
    return note(value, owner, leafPsi, parents, c.x);
  }

  it("withdraw: nullifier, root, change leaf and ciphertext", async () => {
    const s = await spender();
    const old = note(100n, s.owner, INPUT_PSI, 0n, s.c.x);
    const nf = await nullifierV2(SPENDER_NK, s.c, INPUT_PSI, 1n);
    expect(nf).toBe(
      0x0b2e7b379a4da49516d39bc1249903a589459231e88b0f088075046e903fa27cn,
    );
    expect(await node3(SIBLING, await leafV2(old), 0n)).toBe(
      0x264c2ab3ec70764c8e4f9722fb31700b7dc9321fa8ca41ec6e5419d7f9e6f87cn,
    );
    const change = await changeNote(
      60n,
      s.owner,
      packParentsV2(1n, 0n),
      CHANGE_EPH,
    );
    const changeLeaf = await leafV2(change);
    expect(changeLeaf).toBe(
      0x14b5ad4c1b6f58cb35780fa544692d3d1eee10d2e7a798580dbf7f7c1180885an,
    );
    const cek = await ecdhX(CHANGE_EPH, s.c);
    const ct = await encryptWords(cek, selfPlaintext(change, s.nkX));
    expect(ct[0]).toBe(
      0x1058a0ffef07c0cce4abd4460b2a03993d695fb5e45d071fe484e7d5564e5be9n,
    );
    expect(ct[4]).toBe(
      0x1da9113450c1a7be1c3d7145f7a4580058b6b7f7f6bc3f5c33d956dbbd5d05aen,
    );
    const m = await withdrawMessage(nf, changeLeaf, 40n, ASSET, BOUND);
    const sig = await schnorrSign(SPENDER_ASK, NONCE, m);
    expect(await schnorrVerify(s.ak, sig, m)).toBe(true);
  });

  it("transfer: payment leaf, wrap, memo words and the payee's view", async () => {
    const s = await spender();
    const payeeAk = await fixedBase(PAYEE_ASK);
    const payeeNk = await fixedBase(PAYEE_NK);
    const view = await fixedBase(PAYEE_VIEW);
    const payment = await changeNote(
      40n,
      await ownerV2(payeeAk, payeeNk.x),
      PARENTS_HIDDEN_V2,
      PAYMENT_EPH,
    );
    const paymentLeaf = await leafV2(payment);
    expect(paymentLeaf).toBe(
      0x086b326b331eb30ff7059f7190454a020d290a95c980804352d9c8ee4c83b282n,
    );
    const cek = await ecdhX(PAYMENT_EPH, s.c);
    const wrap = await wrapCek(cek, PAYMENT_EPH, view);
    expect(wrap).toBe(
      0x03ccd1bafc8f6821b9cf803795b0409fda4d4a8d64aabbb24cba01aa8011bb6dn,
    );
    const ct = await encryptWords(
      cek,
      paymentPlaintext(payment, payeeNk.x, MEMO),
    );
    expect(ct[0]).toBe(
      0x0f1762d7b1aae1801f3cd903e1d261b4f2fffd2a15bfc7ac250d75544d9de9bfn,
    );
    expect(ct[6]).toBe(
      0x01feef1a8fef39a633f8fd33bfb0c51a287bccaa0faf5406b13d7904aa031788n,
    );
    const ephX = (await fixedBase(PAYMENT_EPH)).x;
    const recovered = await unwrapCek(wrap, PAYEE_VIEW, ephX);
    expect(recovered).toBe(cek);
    const pt = await decryptWords(recovered, ct);
    expect(pt.slice(5)).toEqual(MEMO);
    expect(pt[4]).toBe(payeeNk.x);
    expect(
      await leafV2({
        ...payment,
        ...unpackHead(pt[0], pt[1]),
        conditionsHash: pt[2],
        owner: pt[3],
      }),
    ).toBe(paymentLeaf);
    const change = await changeNote(
      60n,
      s.owner,
      packParentsV2(1n, 0n),
      CHANGE_EPH,
    );
    const m = await transferMessage(
      await nullifierV2(SPENDER_NK, s.c, INPUT_PSI, 1n),
      paymentLeaf,
      view.x,
      MEMO,
      await leafV2(change),
      BOUND,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });

  it("join across a compliance key rotation", async () => {
    const s = await spender();
    const cOld = await fixedBase(0x0c0ffefn);
    const a = note(30n, s.owner, 0x0a11cen, 0n, cOld.x);
    const b = note(70n, s.owner, 0x0b0b1en, 0n, s.c.x);
    const nfA = await nullifierV2(SPENDER_NK, cOld, a.psi, 1n);
    const nfB = await nullifierV2(SPENDER_NK, s.c, b.psi, 2n);
    expect(nfA).toBe(
      0x1df4c7bc037057166022f22678c89547349fe47f8a8eed45f5e79c38aad3c7c6n,
    );
    expect(nfB).toBe(
      0x10f989cc25cd64e327c0f75d7993074c2d9aa091df52ca26e79c250d43b57ff3n,
    );
    const n0 = await node3(SIBLING, await leafV2(a), 0n);
    expect(await node3(n0, await leafV2(b), 1n)).toBe(
      0x1225149f98dfe13d5b5c2f2b2134b1189bb605abf458cb7d10a3fb65d516ec02n,
    );
    const out = await changeNote(
      100n,
      s.owner,
      packParentsV2(1n, 2n),
      CHANGE_EPH,
    );
    expect(await leafV2(out)).toBe(
      0x2fa82b703ab138cd8f079a04a5e2c550a6ed70b849e9f89599f8e05de5381aa0n,
    );
    expect(await ecdhX(CHANGE_EPH, s.c)).toBe(
      0x0e4a6160bbcdd5e1dca7158a7c928f11dc8914765bedd73deb0f0f6d2ceceaf2n,
    );
    const m = await joinMessage(nfA, nfB, await leafV2(out), BOUND);
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });

  it("deposit and split: leaves match the Noir KATs", async () => {
    const s = await spender();
    const deposit = await changeNote(100n, s.owner, 0n, CHANGE_EPH);
    expect(await leafV2(deposit)).toBe(
      0x07a79e94e532f1b97d39dd61d115c4055970ac24b29ceafc08d4dfed2a7357d6n,
    );
    const out1 = await changeNote(
      30n,
      s.owner,
      packParentsV2(1n, 0n),
      CHANGE_EPH,
    );
    const out2 = await changeNote(
      70n,
      s.owner,
      packParentsV2(1n, 0n),
      PAYMENT_EPH,
    );
    expect(await leafV2(out1)).toBe(
      0x2db3a9f27e9a344cc4da19c5ad55c17ca7e59f56ba797a08d16da4bc806d86a7n,
    );
    expect(await leafV2(out2)).toBe(
      0x0dc2829e27c0da3009814200764592c17fe307ba81fe762529857e64e9508a99n,
    );
    const nf = await nullifierV2(SPENDER_NK, s.c, INPUT_PSI, 1n);
    const m = await splitMessage(
      nf,
      await leafV2(out1),
      await leafV2(out2),
      BOUND,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });
  it("public claim: memo id, output leaf and the owner's claim signature", async () => {
    const s = await spender();
    const memoId = await claimMemoIdV2(100n, ASSET, 1000n, s.owner, 0x5a17n);
    expect(memoId).toBe(KAT_CLAIM_MEMO_ID);
    const out = await changeNote(100n, s.owner, 0n, CHANGE_EPH);
    expect(await leafV2(out)).toBe(
      0x07a79e94e532f1b97d39dd61d115c4055970ac24b29ceafc08d4dfed2a7357d6n,
    );
    const m = await claimMessage(memoId, await leafV2(out), BOUND);
    expect(m).toBe(
      0x2cf1a225e35c15837654220fd6f30cec97a34231ba64eeaf68a995c1395df9f9n,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
    expect(await claimMessage(memoId, await leafV2(out), BOUND + 1n)).not.toBe(
      m,
    );
  });

  it("contract vectors: owner and bound params match NoteV2Lib", async () => {
    const s = await spender();
    expect(s.owner).toBe(KAT_SPENDER_OWNER);
    const params = {
      chainId: 1n,
      pool: "0x000000000000000000000000000000000000dEaD",
      circuitId: 7n,
      submitter: "0x00000000000000000000000000000000000000b0",
      expiry: 1_900_000_000n,
      actionParams: withdrawActionParamsV2(
        "0x00000000000000000000000000000000000000c0",
        `0x${"11".repeat(32)}`,
      ),
    };
    const h = boundParamsHashV2(params);
    expect(h).toBe(KAT_BOUND_PARAMS);
    expect(h < FR_MODULUS).toBe(true);
    expect(boundParamsHashV2({ ...params, circuitId: 8n })).not.toBe(h);
    expect(boundParamsHashV2({ ...params, chainId: 2n })).not.toBe(h);
    expect(() => boundParamsHashV2({ ...params, expiry: 1n << 64n })).toThrow(
      BoundParamsError,
    );
  });
});

const KAT_CLAIM_MEMO_ID =
  0x1b0d33a94552f1f24a31c45c9c1d70801d4fc91f4142e6f1d29b1d06c0bd290en;
const KAT_SPENDER_OWNER =
  0x08af366e1ff05462383d42fb3ade098c10c1440a6fd0e61259e269320b9019bfn;
const KAT_BOUND_PARAMS =
  0x085152bd0b483594cab59b2ec0a9dd0ae7006120f8729d622574db6baec691f1n;
