import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { fixedBase } from "@hisoka/wallets/note";
import { hashUniswapIntent, SwapType } from "@hisoka/adaptors";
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
  b32,
  currentSpendWords,
  depositStatement,
  moduleStatement,
  withdrawActionParams,
} from "../helpers/statement";
import { MockFeeOnTransferERC20 } from "../../typechain-types";

const C_SECRET = 0xf07n;
const NULLIFIER = 8;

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
    // A real Grumpkin point: publicTransfer rejects an off-curve escrow destination, which would mask the fee check.
    const fotOwner = await fixedBase(0x1234n);
    return {
      rp,
      darkPool: rp.pool,
      token: rp.token,
      admin,
      alice,
      owner: await keySpender(0xf0f0n, 0x0f0f0n),
      fotOwner: [fotOwner.x, fotOwner.y] as const,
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

  it("rejects a fee-on-transfer token at publicTransfer", async function () {
    const { darkPool, alice, fotOwner } = await loadFixture(realPool);
    const fot = await deployFoT(100);
    const amount = ethers.parseEther("50");
    await fot.mint(alice.address, amount);
    await fot.connect(alice).approve(await darkPool.getAddress(), amount);

    await expect(
      darkPool
        .connect(alice)
        .publicTransfer(
          fotOwner[0],
          fotOwner[1],
          await fot.getAddress(),
          amount,
          0n,
          12345n,
        ),
    ).to.be.revertedWithCustomError(darkPool, "FeeOnTransferUnsupported");
  });

  // The adaptor returns the router's reported amountOut through publicTransfer. Stray tokenOut already in the
  // adaptor covers the router-leg fee, so only the pool's own balance-delta check stands between the fee and a
  // memo worth more than arrived; it must abort the whole swap, withdraw included.
  it("rejects a fee-on-transfer output token at the adaptor return and leaves the note unspent", async function () {
    const { rp, darkPool, token, owner, fotOwner } = await realPool();
    const darkPoolAddr = await darkPool.getAddress();
    const tokenOut = await deployFoT(100);
    const router = await (
      await ethers.getContractFactory("MockSwapRouter")
    ).deploy();
    await tokenOut.mint(await router.getAddress(), 10n ** 24n);
    const poseidon2 = await (
      await ethers.getContractFactory("Poseidon2")
    ).deploy();
    const adaptor = await (
      await ethers.getContractFactory("UniswapAdaptor", {
        libraries: { Poseidon2: await poseidon2.getAddress() },
      })
    ).deploy(darkPoolAddr, await router.getAddress());
    const adaptorAddr = await adaptor.getAddress();
    await tokenOut.mint(adaptorAddr, 1_000n);

    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 10_000n;
    const amountOutMin = 9_000n;
    const fee = 3000;
    const salt = 9n;
    const deadline =
      BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 600n;
    const intentHash = await hashUniswapIntent(
      {
        type: SwapType.ExactInputSingle,
        assetIn,
        assetOut,
        fee,
        recipient: { ownerX: fotOwner[0], ownerY: fotOwner[1] },
        amountOutMin,
        salt,
      },
      deadline,
    );

    const dep = await rp.landDeposit("deposit", owner, 2n * amountIn);
    const { proof } = await rp.withdrawProof({
      input: dep,
      value: amountIn,
      recipient: adaptorAddr,
      actionParams: withdrawActionParams(
        adaptorAddr,
        b32(intentHash.toBigInt()),
      ),
    });
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOutMin,uint256 salt)",
      ],
      [
        [
          assetIn,
          assetOut,
          fee,
          [fotOwner[0], fotOwner[1]],
          amountOutMin,
          salt,
        ],
      ],
    );

    await expect(
      adaptor.executeSwap(
        proof.proof,
        proof.publicInputs,
        OPEN_CONTEXT,
        0,
        encoded,
        deadline,
      ),
    ).to.be.revertedWithCustomError(darkPool, "FeeOnTransferUnsupported");
    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(false);
    expect(await tokenOut.balanceOf(darkPoolAddr)).to.equal(0n);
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
