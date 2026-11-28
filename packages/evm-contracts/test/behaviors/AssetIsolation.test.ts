import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { addressToFr, packParents, toFr } from "@hisoka/wallets";
import { type ProofData, proveWithdraw } from "@hisoka/prover";
import type {
  AssetEntryPolicy,
  MockERC20,
  MockFreezableERC20,
  MockRebasingERC20,
} from "../../typechain-types";
import {
  COMPLIANCE_PK,
  deployDarkPoolFixture,
  evenYEphemeral,
  makeDeposit,
  mintSelfNote,
  newSeededTree,
} from "../helpers/fixtures";

const DENYLIST = 1;
const NOTE_VALUE = 100n;

// One note per asset: A (plain), F (issuer can freeze an account), R (balance moves with no transfer).
async function threeAssetPool() {
  const ctx = await deployDarkPoolFixture();
  const { darkPool, alice, bob } = ctx;
  const Freezable = await ethers.getContractFactory("MockFreezableERC20");
  const frozenAsset = (await Freezable.deploy(
    "F",
    "F",
    6,
  )) as unknown as MockFreezableERC20;
  const Rebasing = await ethers.getContractFactory("MockRebasingERC20");
  const rebasing = (await Rebasing.deploy(
    "R",
    "R",
    18,
  )) as unknown as MockRebasingERC20;
  await frozenAsset.mint(alice.address, 1_000n);
  await rebasing.mint(alice.address, 1_000n);

  const assets = [
    ctx.token,
    frozenAsset as unknown as MockERC20,
    rebasing as unknown as MockERC20,
  ];
  const tree = await newSeededTree();
  const withdrawals: ProofData[] = [];
  const deposits = [];
  for (const asset of assets) {
    const dep = await makeDeposit(darkPool, asset, alice, NOTE_VALUE);
    await tree.insert(dep.commitment);
    deposits.push(dep);
  }
  for (let i = 0; i < assets.length; i++) {
    const leafIndex = i + 1;
    const assetFr = addressToFr(await assets[i].getAddress());
    const change = await mintSelfNote(
      evenYEphemeral(BigInt(leafIndex) * 104_729n),
      0n,
      deposits[i].spendScalar,
      assetFr,
      packParents([{ leafIndex }, { leafIndex: 0 }]),
    );
    withdrawals.push(
      await proveWithdraw({
        withdrawValue: toFr(NOTE_VALUE),
        recipient: addressToFr(bob.address),
        intentHash: toFr(0n),
        compliancePk: COMPLIANCE_PK,
        oldNote: deposits[i].built.note,
        spendScalar: deposits[i].spendScalar,
        oldNoteIndex: leafIndex,
        oldNotePath: tree.getMerklePath(leafIndex),
        changeNote: change.note,
        changeEph: change.eph,
      }),
    );
  }
  return {
    ...ctx,
    frozenAsset,
    rebasing,
    plain: ctx.token,
    withdrawPlain: withdrawals[0],
    withdrawFrozen: withdrawals[1],
    withdrawRebasing: withdrawals[2],
  };
}

const nullifierOf = (p: ProofData) => p.publicInputs[5];

describe("Per-asset isolation: a bad token or an issuer freeze hurts only that asset", function () {
  it("a freeze on the pool stops only the frozen asset's exits, and its note survives the freeze", async function () {
    const f = await loadFixture(threeAssetPool);
    const pool = await f.darkPool.getAddress();
    await f.frozenAsset.setFrozen(pool, true);

    await expect(
      f.darkPool
        .connect(f.bob)
        .withdraw(f.withdrawFrozen.proof, f.withdrawFrozen.publicInputs),
    )
      .to.be.revertedWithCustomError(f.frozenAsset, "AccountFrozen")
      .withArgs(pool);
    expect(
      await f.darkPool.isNullifierSpent(nullifierOf(f.withdrawFrozen)),
    ).to.equal(false);

    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawPlain.proof, f.withdrawPlain.publicInputs);
    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawRebasing.proof, f.withdrawRebasing.publicInputs);
    expect(await f.plain.balanceOf(f.bob.address)).to.equal(
      ethers.parseEther("10000") + NOTE_VALUE,
    );
    expect(await f.rebasing.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    await makeDeposit(f.darkPool, f.plain, f.alice, 5n);

    await f.frozenAsset.setFrozen(pool, false);
    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawFrozen.proof, f.withdrawFrozen.publicInputs);
    expect(await f.frozenAsset.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    expect(await f.frozenAsset.balanceOf(pool)).to.equal(0n);
  });

  it("a negative rebase of one asset leaves every other asset whole, and the shortfall stays in that asset", async function () {
    const f = await loadFixture(threeAssetPool);
    const pool = await f.darkPool.getAddress();
    await f.rebasing.rebaseHolder(pool, NOTE_VALUE / 2n);

    await expect(
      f.darkPool
        .connect(f.bob)
        .withdraw(f.withdrawRebasing.proof, f.withdrawRebasing.publicInputs),
    ).to.be.revertedWithCustomError(f.rebasing, "ERC20InsufficientBalance");
    expect(
      await f.darkPool.isNullifierSpent(nullifierOf(f.withdrawRebasing)),
    ).to.equal(false);

    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawPlain.proof, f.withdrawPlain.publicInputs);
    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawFrozen.proof, f.withdrawFrozen.publicInputs);
    expect(await f.plain.balanceOf(pool)).to.equal(0n);
    expect(await f.frozenAsset.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    expect(await f.rebasing.balanceOf(pool)).to.equal(NOTE_VALUE / 2n);

    await f.rebasing.rebaseHolder(pool, NOTE_VALUE);
    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawRebasing.proof, f.withdrawRebasing.publicInputs);
    expect(await f.rebasing.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
  });

  it("a guardian denial on a bad asset blocks its entry and never its exit", async function () {
    const f = await loadFixture(threeAssetPool);
    const Policy = await ethers.getContractFactory("AssetEntryPolicy");
    const policy = (await Policy.deploy(
      0,
      f.deployer.address,
      f.charlie.address,
      DENYLIST,
    )) as unknown as AssetEntryPolicy;
    await f.darkPool.setAssetPolicy(await policy.getAddress());
    const bad = await f.frozenAsset.getAddress();
    await policy.connect(f.charlie).denyAsset(bad);

    await expect(
      makeDeposit(
        f.darkPool,
        f.frozenAsset as unknown as MockERC20,
        f.alice,
        5n,
      ),
    )
      .to.be.revertedWithCustomError(policy, "EntryDenied")
      .withArgs(bad);
    await f.darkPool
      .connect(f.bob)
      .withdraw(f.withdrawFrozen.proof, f.withdrawFrozen.publicInputs);
    expect(await f.frozenAsset.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    await makeDeposit(f.darkPool, f.plain, f.alice, 5n);
  });
});
