import { describe, it, expect } from "vitest";
import { poseidon2Hash } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  BoundParamsError,
  CORE_WIDTH,
  GENERATOR,
  GRUMPKIN_ORDER,
  FR_MODULUS,
  LEAF_WIDTH,
  Note,
  NoteFormatError,
  PARENTS_HIDDEN,
  SCHNORR_DOMAIN,
  SpongeTagError,
  TAG,
  TAG_LABELS,
  TagName,
  assetId,
  boundParamsHash,
  challenge,
  claimMemoId,
  claimMessage,
  corePreimage,
  decryptWords,
  ecdhX,
  encryptWords,
  fixedBase,
  isOnCurve,
  joinMessage,
  keystream,
  leafOf,
  noteCore,
  noteLeaf,
  mintPsi,
  negate,
  nullifier,
  nullifierFromCompliance,
  keyOwner,
  packParents,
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
  withdrawActionParams,
  withdrawMessage,
  wrapCek,
} from "../note/index.js";

// Golden values pinned in Noir (shared sponge.nr and note.nr, withdraw, transfer and join tests.nr).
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
): Note {
  return {
    noteVersion: 1n,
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

describe("note sponge and tags", () => {
  it("derives every tag from its keccak label", () => {
    for (const name of Object.keys(TAG) as TagName[]) {
      const top8 = BigInt(
        keccak256(toUtf8Bytes(TAG_LABELS[name])).slice(0, 18),
      );
      expect(TAG[name]).toBe(top8);
    }
    expect(SCHNORR_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.frost.grumpkin"))) % FR_MODULUS,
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
    ).toBe(0x2723b1593a32d96db4717f1dc00dce386bb20f0becaaa3c59d14c360663cdae3n);
    const nine = Array.from({ length: 9 }, (_, i) => fr(BigInt(i + 1)));
    expect((await taggedHash(TAG.LEAF, nine)).toBigInt()).toBe(
      0x169bc29474b1ae36ab4361da8cd70d66d9afa93ce2466cb08685f2feac2273b1n,
    );
    expect((await taggedHash(TAG.PSI, [fr(7n)])).toBigInt()).toBe(
      0x20c32287e7d68992157f9888eaaed4939a6a3a2198f2bac95f5c30c04ba2837cn,
    );
    const ks = (await keystream(fr(0x1234n), 7)).map((k) => k.toBigInt());
    expect(ks[0]).toBe(
      0x01671908a114ba7271bf194d5497d4cca943db382e0e72e84e1126c9e234fcccn,
    );
    expect(ks[3]).toBe(
      0x2c4b555e0a7a8e2849094c3b7065387b9ae37a80772251ac41b691edc7bf1c4an,
    );
    expect(ks[6]).toBe(
      0x262852c25cb1fc552aad043e1c296607b81b91a9e7f046f0aa3d1c2805bbbd68n,
    );
  });

  it("gives every Poseidon2 call site its own capacity word", () => {
    // [tag, input count] as in Noir tags.nr SITES; count 0 is a keyed stream (capacity = the bare tag); tag 0 rows
    // are the untagged Merkle node and the Schnorr challenge.
    const sites: [bigint, bigint][] = [
      [TAG.CORE, 7n],
      [TAG.LEAF, 3n],
      [TAG.OWNER, 3n],
      [TAG.NF, 3n],
      [TAG.PSI, 1n],
      [TAG.WRAP, 1n],
      [TAG.MSG_WITHDRAW, 5n],
      [TAG.MSG_TRANSFER, 7n],
      [TAG.MSG_JOIN, 4n],
      [TAG.MSG_SPLIT, 4n],
      [TAG.CLAIM, 5n],
      [TAG.MSG_CLAIM, 3n],
      [TAG.ENC, 0n],
      [TAG.RULE, 9n],
      [0n, 3n],
      [0n, 6n],
    ];
    const ivs = sites.map(([tag, n]) => n * (1n << 64n) + tag);
    expect(new Set(ivs).size).toBe(sites.length);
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

describe("note leaf and packing", () => {
  const kat = note(100n, 0x11n, 0x22n, 0x400000002n, 0x33n);

  it("reproduces the Noir core, leaf and head KATs", async () => {
    expect(await noteCore(kat)).toBe(KAT_CORE);
    expect(await noteLeaf(kat)).toBe(
      0x17eef6ad7d0372bddde44726362c8d7200746a5a3c3b38d52bae26eb8a65aaben,
    );
    expect(packedHead(kat)).toEqual([
      0x1000000000000000000011234567890123456789012345678901234567890n,
      0x40000000200000000000000000000000000000064n,
    ]);
  });

  it("pins the core at seven fields and the leaf at three", async () => {
    expect(CORE_WIDTH).toBe(7);
    expect(LEAF_WIDTH).toBe(3);
    expect(corePreimage(kat)).toEqual([
      1n,
      0n,
      0n,
      0x11n,
      0x22n,
      0x400000002n,
      0x33n,
    ]);
    expect(
      (
        await taggedHash(
          TAG.CORE,
          [1n, 0n, 0n, 0x11n, 0x22n, 0x400000002n, 0x33n].map(fr),
        )
      ).toBigInt(),
    ).toBe(KAT_CORE);
    expect(
      (await taggedHash(TAG.LEAF, [KAT_CORE, ASSET, 100n].map(fr))).toBigInt(),
    ).toBe(await noteLeaf(kat));
  });

  it("never gives a leaf equal to a Merkle node or a core", async () => {
    const core = await noteCore(kat);
    for (let level = 0n; level < 4n; level++) {
      const leaf = await leafOf(core, ASSET, level);
      expect(leaf).not.toBe(await node3(core, ASSET, level));
      expect(leaf).not.toBe(
        (
          await taggedHash(
            TAG.CORE,
            [core, ASSET, level, 0n, 0n, 0n, 0n].map(fr),
          )
        ).toBigInt(),
      );
    }
    expect(await noteLeaf(kat)).not.toBe(core);
    expect(await leafOf(1n, 2n, 3n)).not.toBe(await node3(1n, 2n, 3n));
  });

  it("refuses a leaf over a value or asset id no circuit can carry", async () => {
    const core = await noteCore(kat);
    await leafOf(core, (1n << 232n) - 1n, (1n << 128n) - 1n);
    await expect(leafOf(core, ASSET, 1n << 128n)).rejects.toThrow(
      NoteFormatError,
    );
    await expect(leafOf(core, ASSET, -1n)).rejects.toThrow(NoteFormatError);
    await expect(leafOf(core, 1n << 232n, 1n)).rejects.toThrow(
      "must be below 2^232",
    );
  });

  it("unpacks what it packs, including the hidden-parents sentinel", () => {
    for (const parents of [0n, 0x400000002n, PARENTS_HIDDEN]) {
      const [w0, w1] = packedHead({
        ...kat,
        parents,
        noteType: 1n,
        value: (1n << 128n) - 1n,
      });
      expect(unpackHead(w0, w1)).toEqual({
        noteVersion: 1n,
        noteType: 1n,
        assetId: ASSET,
        value: (1n << 128n) - 1n,
        parents,
      });
    }
    expect(() => unpackHead(2n << 240n, 0n)).toThrow(
      "unsupported note version 2 (expected 1)",
    );
    expect(() => packParents(1n << 32n, 0n)).toThrow("u32");
    expect(() => unpackHead(1n << 240n, (PARENTS_HIDDEN + 1n) << 128n)).toThrow(
      "packed parents exceed 2^64",
    );
  });

  it("packs a chain id only from [1, 2^64)", () => {
    const token = ASSET & ((1n << 160n) - 1n);
    expect(assetId(token, (1n << 64n) - 1n)).toBe(
      token + (((1n << 64n) - 1n) << 160n),
    );
    expect(() => assetId(token, 0n)).toThrow("chain id must be in [1, 2^64)");
    expect(() => assetId(token, 1n << 64n)).toThrow(
      "chain id must be in [1, 2^64)",
    );
  });
});

describe("note Grumpkin keys and signatures", () => {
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
    const byOwner = await nullifier(SPENDER_NK, c, 0x77n, 5n);
    expect(
      await nullifierFromCompliance(COMPLIANCE_SECRET, nk, 0x77n, 5n),
    ).toBe(byOwner);
    expect(
      await nullifierFromCompliance(COMPLIANCE_SECRET, negate(nk), 0x77n, 5n),
    ).toBe(byOwner);
    expect(await nullifier(SPENDER_NK, negate(c), 0x77n, 5n)).toBe(byOwner);
    expect(await nullifier(7n, negate(c), 0x77n, 5n)).toBe(
      await nullifier(7n, c, 0x77n, 5n),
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
  z: 0x10f685bbf0362095eeecd6b563e294c962648d8fd741c6eb055d959a9c3c10ebn,
};

describe("note circuit golden vectors", () => {
  async function spender() {
    const c = await fixedBase(COMPLIANCE_SECRET);
    const ak = await fixedBase(SPENDER_ASK);
    const nk = await fixedBase(SPENDER_NK);
    return { c, ak, nkX: nk.x, owner: await keyOwner(ak, nk.x) };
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
    expect(await ecdhX(SPENDER_NK, s.c)).toBe(
      0x0e6e4bcbb2eb51b119313ed5b8f81c0d22b1a67c915b50bb23a4170dc04732c2n,
    );
    const nf = await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n);
    expect(nf).toBe(
      0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n,
    );
    expect(await node3(SIBLING, await noteLeaf(old), 0n)).toBe(
      0x0df081879bbbf7f1a5aa45bc76db7648ad64977c21637df7fb02f63021af15fdn,
    );
    const change = await changeNote(
      60n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const changeLeaf = await noteLeaf(change);
    expect(changeLeaf).toBe(
      0x05dbd9f1f3cefa3347499b3af0df0af8e4e751be1deec72ae21fe7e443384e8dn,
    );
    const cek = await ecdhX(CHANGE_EPH, s.c);
    const ct = await encryptWords(cek, selfPlaintext(change, s.nkX));
    expect(ct[0]).toBe(
      0x0efcd63636f003a38857107a79f5a6250f202d45a71927abefea88cc71063163n,
    );
    expect(ct[4]).toBe(
      0x175cc1065e6471c55146124b65c9e2fae5edee8ec0135573ec6573843c1b55b2n,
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
      await keyOwner(payeeAk, payeeNk.x),
      PARENTS_HIDDEN,
      PAYMENT_EPH,
    );
    const paymentLeaf = await noteLeaf(payment);
    expect(paymentLeaf).toBe(
      0x19d577e4b52c55ff4b6a781d516651e69fd8370dcbca9c505ecb53d9016e1ef8n,
    );
    const cek = await ecdhX(PAYMENT_EPH, s.c);
    const wrap = await wrapCek(cek, PAYMENT_EPH, view);
    expect(wrap).toBe(
      0x06968438cfa3b83f544af27f20bd8b27fe1d68e3b2a5a0c197cd4af19117b576n,
    );
    const ct = await encryptWords(
      cek,
      paymentPlaintext(payment, payeeNk.x, MEMO),
    );
    expect(ct[0]).toBe(
      0x1bda650e1f02491dc0cda09641d7ce09a5e030fb585ffdd66d98d9388acf1ad0n,
    );
    expect(ct[6]).toBe(
      0x1739ba408b79485fd1b6dc6c6a3e0486dbdaee7fcb3cd8290ea845cefa41f1efn,
    );
    const ephX = (await fixedBase(PAYMENT_EPH)).x;
    const recovered = await unwrapCek(wrap, PAYEE_VIEW, ephX);
    expect(recovered).toBe(cek);
    const pt = await decryptWords(recovered, ct);
    expect(pt.slice(5)).toEqual(MEMO);
    expect(pt[4]).toBe(payeeNk.x);
    expect(
      await noteLeaf({
        ...payment,
        ...unpackHead(pt[0], pt[1]),
        conditionsHash: pt[2],
        owner: pt[3],
      }),
    ).toBe(paymentLeaf);
    const change = await changeNote(
      60n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const m = await transferMessage(
      await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n),
      paymentLeaf,
      view.x,
      MEMO,
      await noteLeaf(change),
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
    const nfA = await nullifier(SPENDER_NK, cOld, a.psi, 1n);
    const nfB = await nullifier(SPENDER_NK, s.c, b.psi, 2n);
    expect(nfA).toBe(
      0x0b28012017b0de9ad700c4b92752ea7c92f3b010fae56aa61b6d3deccd21e7adn,
    );
    expect(nfB).toBe(
      0x0090adae1941ac0605a397aad74e032f8a6f81ddcf72890b4bbd07fa706ba2a4n,
    );
    const n0 = await node3(SIBLING, await noteLeaf(a), 0n);
    expect(await node3(n0, await noteLeaf(b), 1n)).toBe(
      0x3053ced297e9574210c1a04254ec6bab8162945f1753712af86f9b6d5fde0280n,
    );
    const out = await changeNote(
      100n,
      s.owner,
      packParents(1n, 2n),
      CHANGE_EPH,
    );
    expect(await noteLeaf(out)).toBe(
      0x2fdd5b69e09afa3cb4357a7c4d424235f6c75c8e50756c37600a58b84abd94b5n,
    );
    expect(await ecdhX(CHANGE_EPH, s.c)).toBe(
      0x0e4a6160bbcdd5e1dca7158a7c928f11dc8914765bedd73deb0f0f6d2ceceaf2n,
    );
    const m = await joinMessage(nfA, nfB, await noteLeaf(out), BOUND);
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });

  it("deposit and split: leaves match the Noir KATs", async () => {
    const s = await spender();
    const deposit = await changeNote(100n, s.owner, 0n, CHANGE_EPH);
    expect(await noteLeaf(deposit)).toBe(
      0x144d98653117687bc9751dc7b040d562f550d4bdbb8aa45bced31b012e458cb9n,
    );
    const out1 = await changeNote(
      30n,
      s.owner,
      packParents(1n, 0n),
      CHANGE_EPH,
    );
    const out2 = await changeNote(
      70n,
      s.owner,
      packParents(1n, 0n),
      PAYMENT_EPH,
    );
    expect(await noteLeaf(out1)).toBe(
      0x2f6a7f6684d8f71ea0a39d6688f6a901fabd0d13f73e9b847a0d7fc04bd25f84n,
    );
    expect(await noteLeaf(out2)).toBe(
      0x2c758595db801b8a0c40d24a427239ed4f1c8e8948649db336b419cb4c20d253n,
    );
    const nf = await nullifier(SPENDER_NK, s.c, INPUT_PSI, 1n);
    const m = await splitMessage(
      nf,
      await noteLeaf(out1),
      await noteLeaf(out2),
      BOUND,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
  });
  it("public claim: memo id, output leaf and the owner's claim signature", async () => {
    const s = await spender();
    const memoId = await claimMemoId(100n, ASSET, 1000n, s.owner, 0x5a17n);
    expect(memoId).toBe(KAT_CLAIM_MEMO_ID);
    const out = await changeNote(100n, s.owner, 0n, CHANGE_EPH);
    expect(await noteLeaf(out)).toBe(
      0x144d98653117687bc9751dc7b040d562f550d4bdbb8aa45bced31b012e458cb9n,
    );
    const m = await claimMessage(memoId, await noteLeaf(out), BOUND);
    expect(m).toBe(
      0x1ef3bb99f16fcc9fbe55d90a9f3813b7d2a00417a3f883303e1bbcd1abf4c8b1n,
    );
    expect(
      await schnorrVerify(s.ak, await schnorrSign(SPENDER_ASK, NONCE, m), m),
    ).toBe(true);
    expect(
      await claimMessage(memoId, await noteLeaf(out), BOUND + 1n),
    ).not.toBe(m);
  });

  it("contract vectors: owner and bound params match NoteLib", async () => {
    const s = await spender();
    expect(s.owner).toBe(KAT_SPENDER_OWNER);
    const params = {
      chainId: 1n,
      pool: "0x000000000000000000000000000000000000dEaD",
      circuitId: 7n,
      submitter: "0x00000000000000000000000000000000000000b0",
      expiry: 1_900_000_000n,
      actionParams: withdrawActionParams(
        "0x00000000000000000000000000000000000000c0",
        `0x${"11".repeat(32)}`,
      ),
    };
    const h = boundParamsHash(params);
    expect(h).toBe(KAT_BOUND_PARAMS);
    expect(h < FR_MODULUS).toBe(true);
    expect(boundParamsHash({ ...params, circuitId: 8n })).not.toBe(h);
    expect(boundParamsHash({ ...params, chainId: 2n })).not.toBe(h);
    expect(() => boundParamsHash({ ...params, expiry: 1n << 64n })).toThrow(
      BoundParamsError,
    );
  });
});

const KAT_CORE =
  0x15a902478071f70c9d4a62584831a0c955e50d6abc2570830179d8a5f4227ad4n;
const KAT_CLAIM_MEMO_ID =
  0x043134f11eafc9ec95c329419ceec2250f5b094d9c8c4bbb2290ef4ebc6c8f9bn;
const KAT_SPENDER_OWNER =
  0x2f35088193b9a464f26346ef451b61a71666082d2fd6fd9b1d231e5bcd9238c8n;
const KAT_BOUND_PARAMS =
  0x1bafd00cd2e4b42f0a3c447a2ba02a49a4e16d4eb312a73471191950b0cbee1cn;
