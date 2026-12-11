import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type {
  AssetEntryPolicy,
  DarkPool,
  MockERC20,
} from "../../typechain-types";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT, assetId } from "../helpers/statement";

const ALLOWLIST = 0;
const DENYLIST = 1;
const C_SECRET = 0xa55e7n;

describe("DarkPool asset policy: entry paths consult it, governance installs and removes it", function () {
  this.timeout(600_000);

  async function basePool() {
    const [admin, pauser, upgrader, hardPauser, alice, charlie] =
      await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    await rp.token.mint(alice.address, ethers.parseEther("10000"));
    return {
      rp,
      darkPool: rp.pool,
      token: rp.token,
      deployer: admin,
      upgrader,
      alice,
      charlie,
      owner: await keySpender(0xa55en, 0x0a55en),
    };
  }

  type Base = Awaited<ReturnType<typeof basePool>>;

  async function withPolicy(mode: number) {
    const ctx = await basePool();
    const { darkPool, deployer, upgrader, charlie } = ctx;
    const Policy = await ethers.getContractFactory("AssetEntryPolicy");
    const policy = (await Policy.deploy(
      0,
      deployer.address,
      charlie.address,
      mode,
    )) as unknown as AssetEntryPolicy;
    await darkPool.connect(upgrader).setAssetPolicy(await policy.getAddress());
    const Token = await ethers.getContractFactory("MockERC20");
    const other = (await Token.deploy("B", "B", 18)) as unknown as MockERC20;
    await other.mint(ctx.alice.address, ethers.parseEther("10000"));
    return { ...ctx, policy, other };
  }
  const allowlistPool = () => withPolicy(ALLOWLIST);
  const denylistPool = () => withPolicy(DENYLIST);

  /** Escrows `value` of `token` from `from` into the posted core `core` (payPosting), refundable to `from`. */
  async function payment(
    ctx: Pick<Base, "rp">,
    darkPool: DarkPool,
    token: MockERC20,
    from: Awaited<ReturnType<typeof ethers.getSigners>>[number],
    value: bigint,
    core: bigint,
  ) {
    await token.connect(from).approve(await darkPool.getAddress(), value);
    return darkPool.connect(from).payPosting(
      {
        core,
        assetId: assetId(await token.getAddress(), ctx.rp.chainId),
        minValue: 0n,
        refundTo: from.address,
        expiry: BigInt(await time.latest()) + 86_400n,
      },
      value,
    );
  }

  async function depositProof(ctx: Base, asset: bigint, value: bigint) {
    const { proof } = await ctx.rp.depositProof(
      ctx.owner,
      value,
      OPEN_CONTEXT,
      undefined,
      asset,
    );
    return proof;
  }

  /** Proves and lands a deposit of `value` of `token` from `ctx.alice`. */
  async function makeDeposit(ctx: Base, token: MockERC20, value: bigint) {
    const proof = await depositProof(
      ctx,
      assetId(await token.getAddress(), ctx.rp.chainId),
      value,
    );
    await token
      .connect(ctx.alice)
      .approve(await ctx.darkPool.getAddress(), value);
    await expect(
      ctx.darkPool
        .connect(ctx.alice)
        .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    ).to.emit(ctx.darkPool, "Deposited");
  }

  describe("governance", function () {
    it("only UPGRADER installs a policy; it must have code; zero removes it; each change is announced", async function () {
      const { darkPool, deployer, upgrader, alice } =
        await loadFixture(basePool);
      expect(await darkPool.assetPolicy()).to.equal(ethers.ZeroAddress);
      const Policy = await ethers.getContractFactory("AssetEntryPolicy");
      const policy = await Policy.deploy(
        0,
        deployer.address,
        deployer.address,
        ALLOWLIST,
      );
      const policyAddr = await policy.getAddress();

      await expect(darkPool.connect(alice).setAssetPolicy(policyAddr))
        .to.be.revertedWithCustomError(
          darkPool,
          "AccessControlUnauthorizedAccount",
        )
        .withArgs(alice.address, await darkPool.UPGRADER_ROLE());
      await expect(
        darkPool.connect(upgrader).setAssetPolicy(alice.address),
      ).to.be.revertedWithCustomError(darkPool, "AssetPolicyHasNoCode");

      await expect(darkPool.connect(upgrader).setAssetPolicy(policyAddr))
        .to.emit(darkPool, "AssetPolicyUpdated")
        .withArgs(ethers.ZeroAddress, policyAddr);
      expect(await darkPool.assetPolicy()).to.equal(policyAddr);

      await expect(
        darkPool.connect(upgrader).setAssetPolicy(ethers.ZeroAddress),
      )
        .to.emit(darkPool, "AssetPolicyUpdated")
        .withArgs(policyAddr, ethers.ZeroAddress);
      expect(await darkPool.assetPolicy()).to.equal(ethers.ZeroAddress);
    });

    it("with no policy installed every ERC-20 enters", async function () {
      const ctx = await loadFixture(basePool);
      const { darkPool, token, alice } = ctx;
      await expect(payment(ctx, darkPool, token, alice, 5n, 1n)).to.emit(
        darkPool,
        "PostingPaid",
      );
      await makeDeposit(ctx, token, 5n);
    });
  });

  describe("allowlist mode", function () {
    it("a deposit of an unlisted asset is refused before any token moves or leaf lands", async function () {
      const ctx = await loadFixture(allowlistPool);
      const { darkPool, policy, token, alice } = ctx;
      const asset = await token.getAddress();
      const proof = await depositProof(ctx, assetId(asset, ctx.rp.chainId), 9n);
      await token.connect(alice).approve(await darkPool.getAddress(), 9n);
      const leavesBefore = await darkPool.getNextLeafIndex();

      await expect(
        darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
        .withArgs(asset);
      expect(await token.balanceOf(await darkPool.getAddress())).to.equal(0n);
      expect(await darkPool.getNextLeafIndex()).to.equal(leavesBefore);

      await policy.allowAsset(asset);
      await expect(
        darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      ).to.emit(darkPool, "Deposited");
    });

    it("a public payment of an unlisted asset is refused, and admitted once listed", async function () {
      const ctx = await loadFixture(allowlistPool);
      const { darkPool, policy, token, other, alice } = ctx;
      await policy.allowAsset(await token.getAddress());
      await expect(payment(ctx, darkPool, other, alice, 5n, 2n))
        .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
        .withArgs(await other.getAddress());
      await expect(payment(ctx, darkPool, token, alice, 5n, 2n)).to.emit(
        darkPool,
        "PostingPaid",
      );
    });

    it("the cap bounds the pool's balance across both entry paths", async function () {
      const ctx = await loadFixture(allowlistPool);
      const { darkPool, policy, token, alice } = ctx;
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 100n, 100n);

      await payment(ctx, darkPool, token, alice, 60n, 3n);
      const proof = await depositProof(
        ctx,
        assetId(asset, ctx.rp.chainId),
        41n,
      );
      await token.connect(alice).approve(await darkPool.getAddress(), 41n);
      await expect(
        darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 100n, 60n, 41n);

      await makeDeposit(ctx, token, 40n);
      expect(await token.balanceOf(await darkPool.getAddress())).to.equal(100n);
      await expect(payment(ctx, darkPool, token, alice, 1n, 4n))
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 100n, 100n, 1n);
    });

    it("the deposit cap bounds each entry on both paths and lets entries under it fill the pool cap", async function () {
      const ctx = await loadFixture(allowlistPool);
      const { darkPool, policy, token, alice } = ctx;
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      await policy.setCaps(asset, 50n, 100n);

      const proof = await depositProof(
        ctx,
        assetId(asset, ctx.rp.chainId),
        51n,
      );
      await token.connect(alice).approve(await darkPool.getAddress(), 51n);
      await expect(
        darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.be.revertedWithCustomError(policy, "EntryAboveDepositCap")
        .withArgs(asset, 50n, 51n);
      await expect(payment(ctx, darkPool, token, alice, 51n, 5n))
        .to.be.revertedWithCustomError(policy, "EntryAboveDepositCap")
        .withArgs(asset, 50n, 51n);

      await makeDeposit(ctx, token, 50n);
      await payment(ctx, darkPool, token, alice, 50n, 6n);
      expect(await token.balanceOf(await darkPool.getAddress())).to.equal(100n);
    });

    // The deposit circuit outputs asset_id unbounded, so the pool's asset-id decoder is the layer that refuses it,
    // before the policy reads an address and before any token moves.
    it("an asset id above 2^232 is refused before the policy, so the address the policy checks is the note's asset", async function () {
      const ctx = await loadFixture(allowlistPool);
      const { darkPool, policy, token, alice } = ctx;
      const asset = await token.getAddress();
      await policy.allowAsset(asset);
      const aliased = assetId(asset, ctx.rp.chainId) + (1n << 232n);
      const proof = await depositProof(ctx, aliased, 7n);
      await token.connect(alice).approve(await darkPool.getAddress(), 7n);
      const leavesBefore = await darkPool.getNextLeafIndex();
      await expect(
        darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.be.revertedWithCustomError(darkPool, "AssetIdOutOfRange")
        .withArgs(aliased);
      expect(await darkPool.getNextLeafIndex()).to.equal(leavesBefore);
      expect(await token.balanceOf(await darkPool.getAddress())).to.equal(0n);
    });
  });

  describe("denylist mode", function () {
    it("the guardian's denial refuses that asset on both entry paths and no other", async function () {
      const ctx = await loadFixture(denylistPool);
      const { darkPool, policy, token, other, alice, charlie } = ctx;
      const asset = await token.getAddress();
      await expect(payment(ctx, darkPool, token, alice, 5n, 5n)).to.emit(
        darkPool,
        "PostingPaid",
      );
      await policy.connect(charlie).denyAsset(asset);

      await expect(payment(ctx, darkPool, token, alice, 5n, 6n))
        .to.be.revertedWithCustomError(policy, "EntryDenied")
        .withArgs(asset);
      const proof = await depositProof(ctx, assetId(asset, ctx.rp.chainId), 3n);
      await token.connect(alice).approve(await darkPool.getAddress(), 3n);
      await expect(
        darkPool
          .connect(alice)
          .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.be.revertedWithCustomError(policy, "EntryDenied")
        .withArgs(asset);
      await expect(payment(ctx, darkPool, other, alice, 5n, 7n)).to.emit(
        darkPool,
        "PostingPaid",
      );
    });
  });

  it("removing the policy turns every check off", async function () {
    const ctx = await loadFixture(allowlistPool);
    const { darkPool, policy, token, alice } = ctx;
    await expect(
      payment(ctx, darkPool, token, alice, 5n, 8n),
    ).to.be.revertedWithCustomError(policy, "EntryNotAllowlisted");
    await darkPool.connect(ctx.upgrader).setAssetPolicy(ethers.ZeroAddress);
    await expect(payment(ctx, darkPool, token, alice, 5n, 8n)).to.emit(
      darkPool,
      "PostingPaid",
    );
    await makeDeposit(ctx, token, 5n);
  });
});
