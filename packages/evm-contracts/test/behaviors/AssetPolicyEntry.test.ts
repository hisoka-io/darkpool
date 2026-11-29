import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { Fr, addressToFr, publicKey } from "@hisoka/wallets";
import { proveDeposit } from "@hisoka/prover";
import type {
  AssetEntryPolicy,
  DarkPool,
  MockERC20,
} from "../../typechain-types";
import {
  COMPLIANCE_PK,
  deployDarkPoolFixture,
  evenYEphemeral,
  makeDeposit,
  mintSelfNote,
  userSpendScalar,
  type AccountSigner,
} from "../helpers/fixtures";

const ALLOWLIST = 0;
const DENYLIST = 1;
const MEMO_OWNER = publicKey(new Fr(0x1234n));

describe("DarkPool asset policy: entry paths consult it, governance installs and removes it", function () {
  async function withPolicy(mode: number) {
    const ctx = await deployDarkPoolFixture();
    const { darkPool, deployer, charlie } = ctx;
    const Policy = await ethers.getContractFactory("AssetEntryPolicy");
    const policy = (await Policy.deploy(
      0,
      deployer.address,
      charlie.address,
      mode,
    )) as unknown as AssetEntryPolicy;
    await darkPool.setAssetPolicy(await policy.getAddress());
    const Token = await ethers.getContractFactory("MockERC20");
    const other = (await Token.deploy("B", "B", 18)) as unknown as MockERC20;
    await other.mint(ctx.alice.address, ethers.parseEther("10000"));
    return { ...ctx, policy, other };
  }
  const allowlistPool = () => withPolicy(ALLOWLIST);
  const denylistPool = () => withPolicy(DENYLIST);

  async function memo(
    darkPool: DarkPool,
    token: MockERC20,
    from: Awaited<ReturnType<typeof ethers.getSigners>>[number],
    value: bigint,
    salt: bigint,
  ) {
    await token.connect(from).approve(await darkPool.getAddress(), value);
    return darkPool
      .connect(from)
      .publicTransfer(
        MEMO_OWNER[0],
        MEMO_OWNER[1],
        await token.getAddress(),
        value,
        0n,
        salt,
      );
  }

  async function depositProof(
    assetFr: Fr,
    owner: AccountSigner,
    value: bigint,
  ) {
    const eph = evenYEphemeral(ethers.toBigInt(ethers.randomBytes(16)));
    const built = await mintSelfNote(
      eph,
      value,
      await userSpendScalar(owner),
      assetFr,
    );
    return proveDeposit({ compliancePk: COMPLIANCE_PK, note: built.note, eph });
  }

  describe("governance", function () {
    it("only UPGRADER installs a policy; it must have code; zero removes it; each change is announced", async function () {
      const { darkPool, deployer, alice } = await loadFixture(
        deployDarkPoolFixture,
      );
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
        darkPool.setAssetPolicy(alice.address),
      ).to.be.revertedWithCustomError(darkPool, "AssetPolicyHasNoCode");

      await expect(darkPool.setAssetPolicy(policyAddr))
        .to.emit(darkPool, "AssetPolicyUpdated")
        .withArgs(ethers.ZeroAddress, policyAddr);
      expect(await darkPool.assetPolicy()).to.equal(policyAddr);

      await expect(darkPool.setAssetPolicy(ethers.ZeroAddress))
        .to.emit(darkPool, "AssetPolicyUpdated")
        .withArgs(policyAddr, ethers.ZeroAddress);
      expect(await darkPool.assetPolicy()).to.equal(ethers.ZeroAddress);
    });

    it("with no policy installed every ERC-20 enters", async function () {
      const { darkPool, token, alice } = await loadFixture(
        deployDarkPoolFixture,
      );
      await expect(memo(darkPool, token, alice, 5n, 1n)).to.emit(
        darkPool,
        "NewPublicMemo",
      );
      await makeDeposit(darkPool, token, alice, 5n);
    });
  });

  describe("allowlist mode", function () {
    it("a deposit of an unlisted asset is refused before any token moves or leaf lands", async function () {
      const { darkPool, policy, token, alice } =
        await loadFixture(allowlistPool);
      const asset = await token.getAddress();
      const proof = await depositProof(addressToFr(asset), alice, 9n);
      await token.connect(alice).approve(await darkPool.getAddress(), 9n);
      const leavesBefore = await darkPool.getNextLeafIndex();

      await expect(
        darkPool.connect(alice).deposit(proof.proof, proof.publicInputs),
      )
        .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
        .withArgs(asset);
      expect(await token.balanceOf(await darkPool.getAddress())).to.equal(0n);
      expect(await darkPool.getNextLeafIndex()).to.equal(leavesBefore);

      await policy.allowAsset(asset, 0n);
      await expect(
        darkPool.connect(alice).deposit(proof.proof, proof.publicInputs),
      ).to.emit(darkPool, "Deposited");
    });

    it("a public memo of an unlisted asset is refused, and admitted once listed", async function () {
      const { darkPool, policy, token, other, alice } =
        await loadFixture(allowlistPool);
      await policy.allowAsset(await token.getAddress(), 0n);
      await expect(memo(darkPool, other, alice, 5n, 2n))
        .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
        .withArgs(await other.getAddress());
      await expect(memo(darkPool, token, alice, 5n, 2n)).to.emit(
        darkPool,
        "NewPublicMemo",
      );
    });

    it("the cap bounds the pool's balance across both entry paths", async function () {
      const { darkPool, policy, token, alice } =
        await loadFixture(allowlistPool);
      const asset = await token.getAddress();
      await policy.allowAsset(asset, 100n);

      await memo(darkPool, token, alice, 60n, 3n);
      const proof = await depositProof(addressToFr(asset), alice, 41n);
      await token.connect(alice).approve(await darkPool.getAddress(), 41n);
      await expect(
        darkPool.connect(alice).deposit(proof.proof, proof.publicInputs),
      )
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 100n, 60n, 41n);

      await makeDeposit(darkPool, token, alice, 40n);
      expect(await token.balanceOf(await darkPool.getAddress())).to.equal(100n);
      await expect(memo(darkPool, token, alice, 1n, 4n))
        .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
        .withArgs(asset, 100n, 100n, 1n);
    });

    it("an asset id above 2^160 cannot be proven, so the address the policy checks is the note's asset", async function () {
      const { token, alice } = await loadFixture(allowlistPool);
      const aliased = new Fr(BigInt(await token.getAddress()) + (1n << 160n));
      let failure = "";
      try {
        await depositProof(aliased, alice, 7n);
      } catch (e) {
        failure = e instanceof Error ? e.message : String(e);
      }
      expect(failure).to.match(/decompose into specified 20 limbs/);
    });
  });

  describe("denylist mode", function () {
    it("the guardian's denial refuses that asset on both entry paths and no other", async function () {
      const { darkPool, policy, token, other, alice, charlie } =
        await loadFixture(denylistPool);
      const asset = await token.getAddress();
      await expect(memo(darkPool, token, alice, 5n, 5n)).to.emit(
        darkPool,
        "NewPublicMemo",
      );
      await policy.connect(charlie).denyAsset(asset);

      await expect(memo(darkPool, token, alice, 5n, 6n))
        .to.be.revertedWithCustomError(policy, "EntryDenied")
        .withArgs(asset);
      const proof = await depositProof(addressToFr(asset), alice, 3n);
      await token.connect(alice).approve(await darkPool.getAddress(), 3n);
      await expect(
        darkPool.connect(alice).deposit(proof.proof, proof.publicInputs),
      )
        .to.be.revertedWithCustomError(policy, "EntryDenied")
        .withArgs(asset);
      await expect(memo(darkPool, other, alice, 5n, 7n)).to.emit(
        darkPool,
        "NewPublicMemo",
      );
    });
  });

  it("removing the policy turns every check off", async function () {
    const { darkPool, policy, token, alice } = await loadFixture(allowlistPool);
    await expect(
      memo(darkPool, token, alice, 5n, 8n),
    ).to.be.revertedWithCustomError(policy, "EntryNotAllowlisted");
    await darkPool.setAssetPolicy(ethers.ZeroAddress);
    await expect(memo(darkPool, token, alice, 5n, 8n)).to.emit(
      darkPool,
      "NewPublicMemo",
    );
    await makeDeposit(darkPool, token, alice, 5n);
  });
});
