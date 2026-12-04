import { expect } from "chai";
import { ethers } from "hardhat";
import {
  NoteLibHarness,
  NoteLibHarness__factory,
  Poseidon2Harness,
  Poseidon2Harness__factory,
} from "../typechain-types";

// Golden values pinned in the Noir circuits and wallets note.test.ts.
const FR = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const G = { x: 1n, y: 0x2cf135e7506a45d632d270d45f1181294833fc48d823f272cn };
const NK8 = {
  x: 0x259a6ddd9348fb5332b09c7bc0b9b840d7f6669f143c2f6c1ee17278f3e2a139n,
  y: 0x2e9519702bc81432441f53c82cf1dc3971cbdab9e0734ac87e7470dfbd03acb4n,
};
const TAG = {
  CORE: 0xa9d4f7b128b7a98an,
  OWNER: 0x665812e0bacdba9an,
  LEAF: 0x450c025ae6a1c343n,
  NF: 0xf70de79c250c01e8n,
  PSI: 0x210fd2280b370d7en,
};
const TOKEN = "0x1234567890123456789012345678901234567890";
const ASSET = 0x11234567890123456789012345678901234567890n;
const SPENDER_OWNER =
  0x2f35088193b9a464f26346ef451b61a71666082d2fd6fd9b1d231e5bcd9238c8n;
const CLAIM_MEMO_ID =
  0x043134f11eafc9ec95c329419ceec2250f5b094d9c8c4bbb2290ef4ebc6c8f9bn;
const WITHDRAW_ACTION_PARAMS =
  "0x47208e102a07584417353b3add0bd05864ac302ecd63ba24d0df464c63b17b6b";
const BOUND_PARAMS =
  0x1bafd00cd2e4b42f0a3c447a2ba02a49a4e16d4eb312a73471191950b0cbee1cn;
const ZERO = ethers.ZeroHash;
// The Noir note.nr KAT note: version 1, type 0, no rule, owner 0x11, psi 0x22, parents 0x400000002, c_mint_x 0x33.
const KAT_CORE_PREIMAGE = [
  1n,
  0n,
  0n,
  0x11n,
  0x22n,
  0x400000002n,
  0x33n,
] as const;
const KAT_CORE =
  0x15a902478071f70c9d4a62584831a0c955e50d6abc2570830179d8a5f4227ad4n;
const KAT_LEAF =
  0x17eef6ad7d0372bddde44726362c8d7200746a5a3c3b38d52bae26eb8a65aaben;

describe("NoteLib (note format, contract side)", () => {
  let lib: NoteLibHarness;
  let poseidon: Poseidon2Harness;

  before(async () => {
    const F = (await ethers.getContractFactory(
      "NoteLibHarness",
    )) as unknown as NoteLibHarness__factory;
    lib = await F.deploy();
    const P = (await ethers.getContractFactory(
      "Poseidon2Harness",
    )) as unknown as Poseidon2Harness__factory;
    poseidon = await P.deploy();
  });

  it("accepts Grumpkin points and rejects off-curve, identity and non-canonical encodings", async () => {
    expect(await lib.isOnGrumpkin(G.x, G.y)).to.equal(true);
    expect(await lib.isOnGrumpkin(G.x, FR - G.y)).to.equal(true);
    expect(await lib.isOnGrumpkin(NK8.x, NK8.y)).to.equal(true);
    expect(await lib.isOnGrumpkin(G.x, G.y + 1n)).to.equal(false);
    expect(await lib.isOnGrumpkin(0n, 0n)).to.equal(false);
    expect(await lib.isOnGrumpkin(G.x + FR, G.y)).to.equal(false);
    expect(await lib.isOnGrumpkin(G.x, G.y + FR)).to.equal(false);
  });

  it("equals plain Poseidon2 at tag zero for every length up to 9", async () => {
    for (let n = 1; n <= 9; n++) {
      const xs = Array.from({ length: n }, (_, i) => BigInt(i + 1));
      expect(await lib.taggedHash(0n, xs)).to.equal(
        await poseidon.hashArray(xs),
        `length ${n}`,
      );
    }
    expect(await lib.taggedHash(0n, [1n, 2n, 3n])).to.equal(
      0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n,
    );
  });

  it("reproduces the Noir and TS tagged-hash KATs", async () => {
    expect(await lib.taggedHash(TAG.OWNER, [1n, 2n, 3n])).to.equal(
      0x2723b1593a32d96db4717f1dc00dce386bb20f0becaaa3c59d14c360663cdae3n,
    );
    expect(
      await lib.taggedHash(
        TAG.LEAF,
        Array.from({ length: 9 }, (_, i) => BigInt(i + 1)),
      ),
    ).to.equal(
      0x169bc29474b1ae36ab4361da8cd70d66d9afa93ce2466cb08685f2feac2273b1n,
    );
    expect(await lib.taggedHash(TAG.PSI, [7n])).to.equal(
      0x20c32287e7d68992157f9888eaaed4939a6a3a2198f2bac95f5c30c04ba2837cn,
    );
  });

  it("computes the note core and leaf the circuits and the wallet commit", async () => {
    expect(await lib.noteCore([...KAT_CORE_PREIMAGE])).to.equal(KAT_CORE);
    expect(await lib.taggedHash(TAG.CORE, [...KAT_CORE_PREIMAGE])).to.equal(
      KAT_CORE,
    );
    expect(await lib.noteLeaf(KAT_CORE, ASSET, 100n)).to.equal(KAT_LEAF);
    expect(await lib.taggedHash(TAG.LEAF, [KAT_CORE, ASSET, 100n])).to.equal(
      KAT_LEAF,
    );
  });

  it("never gives a leaf equal to a Merkle node or a core", async () => {
    for (let level = 0n; level < 4n; level++) {
      const leaf = await lib.noteLeaf(KAT_CORE, ASSET, level);
      expect(leaf).to.not.equal(
        await poseidon.hashArray([KAT_CORE, ASSET, level]),
      );
      expect(leaf).to.not.equal(
        await lib.noteCore([KAT_CORE, ASSET, level, 0n, 0n, 0n, 0n]),
      );
    }
    expect(KAT_LEAF).to.not.equal(KAT_CORE);
  });

  it("refuses a leaf over a value or asset id no circuit can carry", async () => {
    const max128 = (1n << 128n) - 1n;
    const max232 = (1n << 232n) - 1n;
    await lib.noteLeaf(KAT_CORE, max232, max128);
    await expect(lib.noteLeaf(KAT_CORE, ASSET, max128 + 1n))
      .to.be.revertedWithCustomError(lib, "NoteValueOutOfRange")
      .withArgs(max128 + 1n);
    await expect(lib.noteLeaf(KAT_CORE, max232 + 1n, 1n))
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(max232 + 1n);
    await expect(lib.noteLeaf(FR, ASSET, 1n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("completes a partial ciphertext head into the completed note's", async () => {
    // The transfer fixture's payment output as a partial note: encrypted under its core with asset and value at
    // zero (Noir mint.nr, wallets note.test.ts).
    const partial = [
      0x1a5fd6b1a71fb784d0eafc9ea61e76e6b3fb062e3c197901f230adff36b3e476n,
      0x15dac3595bb800f0c7b8b965228f77b22142de1b98c5e16297a179a13dd741cfn,
    ] as const;
    const full = [
      0x1a5fd6b1a71fb784d0eafc9fb852cd5f440d3a84b4a98b3648a93e116b0a5d06n,
      0x15dac3595bb800f0c7b8b965228f77b22142de1b98c5e16297a179a13dd741f7n,
    ];
    expect(
      await lib.completeCiphertextHead(partial[0], partial[1], ASSET, 40n),
    ).to.deep.equal(full);
    expect(
      await lib.completeCiphertextHead(FR - 1n, FR - 2n, 1n, 3n),
    ).to.deep.equal([0n, 1n]);
    await expect(lib.completeCiphertextHead(FR, partial[1], ASSET, 40n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(lib.completeCiphertextHead(partial[0], FR, ASSET, 40n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(
      lib.completeCiphertextHead(partial[0], partial[1], ASSET, 1n << 128n),
    )
      .to.be.revertedWithCustomError(lib, "NoteValueOutOfRange")
      .withArgs(1n << 128n);
    await expect(
      lib.completeCiphertextHead(partial[0], partial[1], 1n << 232n, 40n),
    )
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(1n << 232n);
  });

  it("hashes a rule slot the circuits and the wallet compute", async () => {
    // A timelock until 1,900,000,000 and an HTLC (Noir rule.nr, wallets rule.test.ts).
    const pad = (w: bigint[]) => [
      ...w,
      ...Array<bigint>(8 - w.length).fill(0n),
    ];
    expect(await lib.ruleHash(1n, pad([1_900_000_000n]))).to.equal(
      0x1403beee5af1d04509a9463e56d956a64b11b420d52cff8e062410828d6ccc29n,
    );
    expect(
      await lib.ruleHash(2n, pad([0x0an, 0x0bn, 1_900_000_000n])),
    ).to.equal(
      0x2f25c6e44f5f27a145c49a310c0bec9db620a0502bb332716b11f9c5375811e7n,
    );
    expect(await lib.ruleHash(8n, [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n])).to.equal(
      0x266d1d0f3e6f9cb0c7d9c32a2504ea7b38a9d9690d73953a5570bd0ca557eae0n,
    );
    await expect(lib.ruleHash(1n, pad([FR])))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("hashes the sender record the wallet writes into data_hash", async () => {
    // ovk 0x0a0b, anchor = the withdraw fixture's nullifier, out_leaf = the transfer fixture's payment leaf, payee
    // V = 17 * G (Noir sponge.nr, wallets record.test.ts).
    const record = [
      0x2f53708a143c4188d3e0a0ff9d55120e0de25a48ba1557408df7d093a55406aen,
      0x05d0beb4eb1a7ad5df0bab8df7ff66a7ac27763d5a7157bcb13f5abe596e0c52n,
    ] as const;
    const filler = [
      record[0],
      0x27ad5f3c87ce4859d40e798dca3a760d9eea0cdcdec28887c58c48f04a5419a6n,
    ] as const;
    expect(await lib.dataHash(record[0], record[1])).to.equal(
      "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2",
    );
    expect(await lib.dataHash(filler[0], filler[1])).to.equal(
      "0x437966bd3eda9fe780888822265ad27c89e69905411eef85ee63178ef984790f",
    );
    await expect(lib.dataHash(FR, record[1]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
    await expect(lib.dataHash(record[0], FR + record[1]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR + record[1]);
  });

  it("hashes the nullifier the circuits and the wallet derive", async () => {
    // nf = H_NF([(nk * C_mint).x, psi, leaf_index]) for nk = 8, C = 0x0c0ffee * G, psi 0x0a11ce, index 1; the
    // shared x comes from the Grumpkin multiplication the contract never performs.
    const sharedX =
      0x0e6e4bcbb2eb51b119313ed5b8f81c0d22b1a67c915b50bb23a4170dc04732c2n;
    expect(await lib.taggedHash(TAG.NF, [sharedX, 0x0a11cen, 1n])).to.equal(
      0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4n,
    );
  });

  it("rejects a non-canonical sponge input", async () => {
    await expect(lib.taggedHash(TAG.OWNER, [1n, FR + 2n, 3n]))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR + 2n);
  });

  it("computes the owner hash from validated keys", async () => {
    expect(await lib.owner(G.x, G.y, NK8.x, NK8.y)).to.equal(SPENDER_OWNER);
    expect(await lib.owner(G.x, G.y, NK8.x, FR - NK8.y)).to.equal(
      SPENDER_OWNER,
    );
    await expect(lib.owner(G.x, G.y + 1n, NK8.x, NK8.y))
      .to.be.revertedWithCustomError(lib, "InvalidGrumpkinPoint")
      .withArgs(G.x, G.y + 1n);
    await expect(lib.owner(G.x, G.y, NK8.x, NK8.y + 1n))
      .to.be.revertedWithCustomError(lib, "InvalidGrumpkinPoint")
      .withArgs(NK8.x, NK8.y + 1n);
  });

  it("recomputes the public_claim memo id", async () => {
    expect(
      await lib.claimMemoIdFor(TOKEN, 1n, 100n, 1000n, SPENDER_OWNER, 0x5a17n),
    ).to.equal(CLAIM_MEMO_ID);
    expect(
      await lib.claimMemoIdFor(TOKEN, 1n, 100n, 1000n, SPENDER_OWNER, 0x5a18n),
    ).to.not.equal(CLAIM_MEMO_ID);
    const chainId = (await ethers.provider.getNetwork()).chainId;
    expect(
      await lib.claimMemoId(TOKEN, 100n, 1000n, SPENDER_OWNER, 0x5a17n),
    ).to.equal(
      await lib.claimMemoIdFor(
        TOKEN,
        chainId,
        100n,
        1000n,
        SPENDER_OWNER,
        0x5a17n,
      ),
    );
  });

  it("rejects a claim memo public_claim could never open", async () => {
    const max128 = (1n << 128n) - 1n;
    const max64 = (1n << 64n) - 1n;
    await lib.claimMemoId(TOKEN, max128, max64, SPENDER_OWNER, 1n);
    await expect(lib.claimMemoId(TOKEN, 0n, 1000n, SPENDER_OWNER, 1n))
      .to.be.revertedWithCustomError(lib, "ClaimValueOutOfRange")
      .withArgs(0n);
    await expect(lib.claimMemoId(TOKEN, max128 + 1n, 1000n, SPENDER_OWNER, 1n))
      .to.be.revertedWithCustomError(lib, "ClaimValueOutOfRange")
      .withArgs(max128 + 1n);
    await expect(lib.claimMemoId(TOKEN, 100n, max64 + 1n, SPENDER_OWNER, 1n))
      .to.be.revertedWithCustomError(lib, "ClaimTimelockOutOfRange")
      .withArgs(max64 + 1n);
    await expect(
      lib.claimMemoId(ethers.ZeroAddress, 100n, 1000n, SPENDER_OWNER, 1n),
    ).to.be.revertedWithCustomError(lib, "TokenZero");
    await expect(lib.claimMemoId(TOKEN, 100n, 1000n, FR, 1n))
      .to.be.revertedWithCustomError(lib, "NonCanonicalField")
      .withArgs(FR);
  });

  it("packs the asset id and rejects a zero token or an out-of-range chain id", async () => {
    expect(await lib.assetId(TOKEN, 1n)).to.equal(ASSET);
    await expect(
      lib.assetId(ethers.ZeroAddress, 1n),
    ).to.be.revertedWithCustomError(lib, "TokenZero");
    await expect(lib.assetId(TOKEN, 0n))
      .to.be.revertedWithCustomError(lib, "ChainIdOutOfRange")
      .withArgs(0n);
    await expect(lib.assetId(TOKEN, 1n << 64n))
      .to.be.revertedWithCustomError(lib, "ChainIdOutOfRange")
      .withArgs(1n << 64n);
  });

  it("decodes only an ERC-20 asset id of this chain", async () => {
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const local = await lib.assetId(TOKEN, chainId);
    expect(await lib.localToken(local)).to.equal(TOKEN);
    await expect(lib.localToken(ASSET))
      .to.be.revertedWithCustomError(lib, "AssetChainMismatch")
      .withArgs(1n, chainId);
    await expect(lib.localToken(local + (1n << 224n)))
      .to.be.revertedWithCustomError(lib, "AssetKindUnsupported")
      .withArgs(1n);
    await expect(lib.localToken(local + (1n << 232n)))
      .to.be.revertedWithCustomError(lib, "AssetIdOutOfRange")
      .withArgs(local + (1n << 232n));
    await expect(lib.localToken(chainId << 160n)).to.be.revertedWithCustomError(
      lib,
      "TokenZero",
    );
  });

  it("recomputes the bound params hash the TS wallet signs", async () => {
    const action = await lib.withdrawActionParams(
      "0x00000000000000000000000000000000000000c0",
      `0x${"11".repeat(32)}`,
    );
    expect(action).to.equal(WITHDRAW_ACTION_PARAMS);
    const args = [
      7n,
      "0x00000000000000000000000000000000000000b0",
      1_900_000_000n,
      ZERO,
      action,
    ] as const;
    expect(
      await lib.boundParamsHashFor(
        1n,
        "0x000000000000000000000000000000000000dEaD",
        ...args,
      ),
    ).to.equal(BOUND_PARAMS);
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const pool = await lib.getAddress();
    expect(await lib.boundParamsHash(...args)).to.equal(
      await lib.boundParamsHashFor(chainId, pool, ...args),
    );
    expect(
      await lib.boundParamsHash(8n, args[1], args[2], args[3], args[4]),
    ).to.not.equal(await lib.boundParamsHash(...args));
  });

  it("enforces the bound submitter and expiry", async () => {
    const [me, other] = await ethers.getSigners();
    const now = BigInt(
      (await ethers.provider.getBlock("latest"))?.timestamp ?? 0,
    );
    await lib.requireBoundContext(ethers.ZeroAddress, 0n);
    await lib.connect(me).requireBoundContext(me.address, now + 1000n);
    await expect(lib.connect(other).requireBoundContext(me.address, 0n))
      .to.be.revertedWithCustomError(lib, "SubmitterMismatch")
      .withArgs(me.address, other.address);
    await expect(
      lib.requireBoundContext(ethers.ZeroAddress, now - 1n),
    ).to.be.revertedWithCustomError(lib, "BoundParamsExpired");
  });

  it("reports the gas of each check", async () => {
    const gas = {
      isOnGrumpkin: await lib.isOnGrumpkin.estimateGas(G.x, G.y),
      owner: await lib.owner.estimateGas(G.x, G.y, NK8.x, NK8.y),
      claimMemoId: await lib.claimMemoId.estimateGas(
        TOKEN,
        100n,
        1000n,
        SPENDER_OWNER,
        0x5a17n,
      ),
      localToken: await lib.localToken.estimateGas(
        await lib.assetId(TOKEN, (await ethers.provider.getNetwork()).chainId),
      ),
      boundParamsHash: await lib.boundParamsHash.estimateGas(
        7n,
        ethers.ZeroAddress,
        0n,
        ZERO,
        ZERO,
      ),
    };
    console.log("NoteLib call gas (incl. 21k base and calldata):", gas);
    for (const g of Object.values(gas)) expect(g > 21_000n).to.equal(true);
  });
});
