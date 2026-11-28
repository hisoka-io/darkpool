import { expect } from "chai";
import { ethers } from "hardhat";
import {
  NoteV2Harness,
  NoteV2Harness__factory,
  Poseidon2Harness,
  Poseidon2Harness__factory,
} from "../typechain-types";

// Golden values pinned in Noir circuits/v2 and wallets notev2.test.ts.
const FR = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const G = { x: 1n, y: 0x2cf135e7506a45d632d270d45f1181294833fc48d823f272cn };
const NK8 = {
  x: 0x259a6ddd9348fb5332b09c7bc0b9b840d7f6669f143c2f6c1ee17278f3e2a139n,
  y: 0x2e9519702bc81432441f53c82cf1dc3971cbdab9e0734ac87e7470dfbd03acb4n,
};
const TAG = {
  OWNER: 0x4d3bcac56a0adbe2n,
  LEAF: 0xddaee50636190e9dn,
  PSI: 0xc7496539f1eda418n,
};
const TOKEN = "0x1234567890123456789012345678901234567890";
const ASSET = 0x11234567890123456789012345678901234567890n;
const SPENDER_OWNER =
  0x08af366e1ff05462383d42fb3ade098c10c1440a6fd0e61259e269320b9019bfn;
const CLAIM_MEMO_ID =
  0x1b0d33a94552f1f24a31c45c9c1d70801d4fc91f4142e6f1d29b1d06c0bd290en;
const WITHDRAW_ACTION_PARAMS =
  "0x47208e102a07584417353b3add0bd05864ac302ecd63ba24d0df464c63b17b6b";
const BOUND_PARAMS =
  0x085152bd0b483594cab59b2ec0a9dd0ae7006120f8729d622574db6baec691f1n;
const ZERO = ethers.ZeroHash;

describe("NoteV2Lib (note format v2, contract side)", () => {
  let lib: NoteV2Harness;
  let poseidon: Poseidon2Harness;

  before(async () => {
    const F = (await ethers.getContractFactory(
      "NoteV2Harness",
    )) as unknown as NoteV2Harness__factory;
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
      0x1d5cc9df8f0eb76dec6b4b09134ee4763273ba9ed061e80b0b363f2bd8bd8cf3n,
    );
    expect(
      await lib.taggedHash(
        TAG.LEAF,
        Array.from({ length: 9 }, (_, i) => BigInt(i + 1)),
      ),
    ).to.equal(
      0x0f3dd2e185516f9082f4ef34391f900741ad3c0c693170af1e84c767bf1f599dn,
    );
    expect(await lib.taggedHash(TAG.PSI, [7n])).to.equal(
      0x0e4523bb805a431974862bbc93cd2e453538be7d116349742c6206cb0417e149n,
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

  it("recomputes the public_claim_v2 memo id", async () => {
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

  it("rejects a claim memo public_claim_v2 could never open", async () => {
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
    console.log("NoteV2Lib call gas (incl. 21k base and calldata):", gas);
    for (const g of Object.values(gas)) expect(g > 21_000n).to.equal(true);
  });
});
