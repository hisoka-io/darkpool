import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type {
  AssetEntryPolicy,
  MockERC20,
  MockFreezableERC20,
  MockRebasingERC20,
} from "../../typechain-types";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";

const DENYLIST = 1;
const NOTE_VALUE = 100n;

// One note per asset: A (plain), F (issuer can freeze an account), R (balance moves with no transfer). The pool's
// verifiers accept every statement, so each exit below is refused or paid by the pool's own asset handling alone.
async function threeAssetPool() {
  const ctx = await deployStubbedPool();
  const { darkPool, admin: alice, user: bob } = ctx;
  const charlie = (await ethers.getSigners())[5];
  const pool = await darkPool.getAddress();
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
  await frozenAsset.connect(alice).approve(pool, 1_000n);
  await rebasing.connect(alice).approve(pool, 1_000n);

  const assets = [
    ctx.token,
    frozenAsset as unknown as MockERC20,
    rebasing as unknown as MockERC20,
  ];
  const deposit = async (asset: MockERC20, value: bigint) =>
    darkPool
      .connect(alice)
      .deposit(
        "0x",
        await depositStatement(darkPool, await asset.getAddress(), value),
        OPEN_CONTEXT,
      );
  for (const asset of assets) await deposit(asset, NOTE_VALUE);
  await darkPool.checkpoint();

  const chainId = (await ethers.provider.getNetwork()).chainId;
  const w = await currentSpendWords(darkPool, ctx.keystore);
  const withdrawals: string[][] = [];
  for (const asset of assets)
    withdrawals.push(
      spendStatement(CIRCUIT.WITHDRAW, w, {
        recipient: bob.address,
        value: NOTE_VALUE,
        asset: assetId(await asset.getAddress(), chainId),
        intent: ethers.ZeroHash,
      }),
    );
  return {
    ...ctx,
    alice,
    bob,
    charlie,
    deposit,
    frozenAsset,
    rebasing,
    plain: ctx.token,
    withdrawPlain: withdrawals[0],
    withdrawFrozen: withdrawals[1],
    withdrawRebasing: withdrawals[2],
  };
}

type Pool = Awaited<ReturnType<typeof threeAssetPool>>;

const nullifierOf = (pi: string[]) => pi[8];
const exit = (f: Pool, pi: string[]) =>
  f.darkPool.connect(f.bob).withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash);

describe("Per-asset isolation: a bad token or an issuer freeze hurts only that asset", function () {
  it("a freeze on the pool stops only the frozen asset's exits, and its note survives the freeze", async function () {
    const f = await loadFixture(threeAssetPool);
    const pool = await f.darkPool.getAddress();
    const plainBefore = await f.plain.balanceOf(f.bob.address);
    await f.frozenAsset.setFrozen(pool, true);

    await expect(exit(f, f.withdrawFrozen))
      .to.be.revertedWithCustomError(f.frozenAsset, "AccountFrozen")
      .withArgs(pool);
    expect(
      await f.darkPool.isNullifierSpent(nullifierOf(f.withdrawFrozen)),
    ).to.equal(false);

    await exit(f, f.withdrawPlain);
    await exit(f, f.withdrawRebasing);
    expect(await f.plain.balanceOf(f.bob.address)).to.equal(
      plainBefore + NOTE_VALUE,
    );
    expect(await f.rebasing.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    await f.deposit(f.plain, 5n);

    await f.frozenAsset.setFrozen(pool, false);
    await exit(f, f.withdrawFrozen);
    expect(await f.frozenAsset.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    expect(await f.frozenAsset.balanceOf(pool)).to.equal(0n);
  });

  it("a negative rebase of one asset leaves every other asset whole, and the shortfall stays in that asset", async function () {
    const f = await loadFixture(threeAssetPool);
    const pool = await f.darkPool.getAddress();
    await f.rebasing.rebaseHolder(pool, NOTE_VALUE / 2n);

    await expect(exit(f, f.withdrawRebasing)).to.be.revertedWithCustomError(
      f.rebasing,
      "ERC20InsufficientBalance",
    );
    expect(
      await f.darkPool.isNullifierSpent(nullifierOf(f.withdrawRebasing)),
    ).to.equal(false);

    await exit(f, f.withdrawPlain);
    await exit(f, f.withdrawFrozen);
    expect(await f.plain.balanceOf(pool)).to.equal(0n);
    expect(await f.frozenAsset.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    expect(await f.rebasing.balanceOf(pool)).to.equal(NOTE_VALUE / 2n);

    await f.rebasing.rebaseHolder(pool, NOTE_VALUE);
    await exit(f, f.withdrawRebasing);
    expect(await f.rebasing.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
  });

  it("a guardian denial on a bad asset blocks its entry and never its exit", async function () {
    const f = await loadFixture(threeAssetPool);
    const Policy = await ethers.getContractFactory("AssetEntryPolicy");
    const policy = (await Policy.deploy(
      0,
      f.admin.address,
      f.charlie.address,
      DENYLIST,
    )) as unknown as AssetEntryPolicy;
    await f.darkPool
      .connect(f.upgrader)
      .setAssetPolicy(await policy.getAddress());
    const bad = await f.frozenAsset.getAddress();
    await policy.connect(f.charlie).denyAsset(bad);

    await expect(f.deposit(f.frozenAsset as unknown as MockERC20, 5n))
      .to.be.revertedWithCustomError(policy, "EntryDenied")
      .withArgs(bad);
    await exit(f, f.withdrawFrozen);
    expect(await f.frozenAsset.balanceOf(f.bob.address)).to.equal(NOTE_VALUE);
    await f.deposit(f.plain, 5n);
  });
});
