import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployController,
  deployStubbedPool,
  NO_BOUND,
} from "../helpers/settlementFixtures";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import {
  OPEN_CONTEXT,
  assetId,
  currentSpendWords,
  depositStatement,
  moduleStatement,
} from "../helpers/statement";
import { MockFeeOnTransferERC20 } from "../../typechain-types";

const C_SECRET = 0xf07n;

describe("DarkPool Behavior: fee-on-transfer rejection", function () {
  this.timeout(600_000);

  async function realPool() {
    const [admin, pauser, upgrader, hardPauser, alice] =
      await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    return {
      rp,
      darkPool: rp.pool,
      token: rp.token,
      admin,
      alice,
      owner: await keySpender(0xf0f0n, 0x0f0f0n),
    };
  }

  async function deployFoT(feeBps: number): Promise<MockFeeOnTransferERC20> {
    const FoT = await ethers.getContractFactory("MockFeeOnTransferERC20");
    return (await FoT.deploy(
      "FeeToken",
      "FEE",
      18,
      feeBps,
    )) as unknown as MockFeeOnTransferERC20;
  }

  it("rejects a fee-on-transfer token at deposit", async function () {
    const { rp, darkPool, alice, owner } = await loadFixture(realPool);
    const fot = await deployFoT(100);
    const amount = ethers.parseEther("100");
    await fot.mint(alice.address, amount);
    const { proof } = await rp.depositProof(
      owner,
      amount,
      OPEN_CONTEXT,
      undefined,
      assetId(await fot.getAddress(), rp.chainId),
    );
    await fot.connect(alice).approve(await darkPool.getAddress(), amount);

    await expect(
      darkPool
        .connect(alice)
        .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    ).to.be.revertedWithCustomError(darkPool, "FeeOnTransferUnsupported");
  });

  it("still accepts a standard ERC20 deposit", async function () {
    const { rp, darkPool, owner } = await loadFixture(realPool);
    const { proof } = await rp.depositProof(owner, ethers.parseEther("10"));
    await expect(
      darkPool.deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    ).to.emit(darkPool, "Deposited");
  });

  it("rejects a fee-on-transfer token at payPosting", async function () {
    const { rp, darkPool, alice } = await loadFixture(realPool);
    const fot = await deployFoT(100);
    const amount = ethers.parseEther("50");
    await fot.mint(alice.address, amount);
    await fot.connect(alice).approve(await darkPool.getAddress(), amount);

    await expect(
      darkPool.connect(alice).payPosting(
        {
          core: 12345n,
          assetId: assetId(await fot.getAddress(), rp.chainId),
          minValue: 0n,
          refundTo: alice.address,
          expiry: BigInt(await time.latest()) + 86_400n,
        },
        amount,
      ),
    ).to.be.revertedWithCustomError(darkPool, "FeeOnTransferUnsupported");
  });

  // settle mints notes from spent notes only; no token crosses the pool boundary, so there is no amount a
  // transfer fee could short.
  it("settle moves no token into or out of the pool", async function () {
    const { darkPool, token, stub, upgrader, keystore } =
      await deployStubbedPool();
    const darkPoolAddr = await darkPool.getAddress();
    await darkPool.deposit(
      "0x",
      await depositStatement(darkPool, await token.getAddress(), 1_000n),
      OPEN_CONTEXT,
    );
    await darkPool.checkpoint();
    const controller = await deployController(darkPool);
    await darkPool
      .connect(upgrader)
      .registerSettlementModule(
        await controller.getAddress(),
        await stub.getAddress(),
        2,
        4,
        0,
        NO_BOUND,
        NO_BOUND,
      );
    const pi = moduleStatement(
      { k: 2, m: 4, e: 0 },
      await currentSpendWords(darkPool, keystore),
    );
    const before = await token.balanceOf(darkPoolAddr);
    const leavesBefore = await darkPool.getNextLeafIndex();
    await expect(controller.settle("0x", pi)).to.emit(
      darkPool,
      "ModuleSettled",
    );
    expect(await darkPool.getNextLeafIndex()).to.equal(leavesBefore + 4n);
    expect(await token.balanceOf(darkPoolAddr)).to.equal(before);
  });
});
