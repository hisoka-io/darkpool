import { expect } from "chai";
import { ethers } from "hardhat";
import { publicKey, Fr } from "@hisoka/wallets";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployDarkPoolFixture,
  makeDeposit,
  mintSelfNote,
  evenYEphemeral,
  newSeededTree,
  COMPLIANCE_PK,
} from "../helpers/fixtures";
import {
  b32,
  deployController,
  deployStubbedPool,
  NO_BOUND,
} from "../helpers/settlementFixtures";
import { toFr, addressToFr, packParents } from "@hisoka/wallets";
import { proveDeposit, proveWithdraw } from "@hisoka/prover";
import { hashUniswapIntent, SwapType } from "@hisoka/adaptors";
import { MockFeeOnTransferERC20 } from "../../typechain-types";

// A real derived key: publicTransfer rejects an off-curve escrow destination, which would mask the fee check.
const FOT_OWNER = publicKey(new Fr(0x1234n));

describe("DarkPool Behavior: fee-on-transfer rejection", function () {
  async function deployFoT(feeBps: number): Promise<MockFeeOnTransferERC20> {
    const FoT = await ethers.getContractFactory("MockFeeOnTransferERC20");
    return (await FoT.deploy(
      "FeeToken",
      "FEE",
      18,
      feeBps,
    )) as unknown as MockFeeOnTransferERC20;
  }

  async function buildDepositProof(tokenAddr: string, amount: bigint) {
    const built = await mintSelfNote(
      evenYEphemeral(12345n),
      amount,
      toFr(456n),
      addressToFr(tokenAddr),
    );
    return proveDeposit({
      compliancePk: COMPLIANCE_PK,
      note: built.note,
      eph: built.eph,
    });
  }

  it("rejects a fee-on-transfer token at deposit", async function () {
    const { darkPool, alice } = await loadFixture(deployDarkPoolFixture);
    const fot = await deployFoT(100);
    const amount = ethers.parseEther("100");
    await fot.mint(alice.address, amount);
    const proof = await buildDepositProof(await fot.getAddress(), amount);
    await fot.connect(alice).approve(await darkPool.getAddress(), amount);

    await expect(
      darkPool.connect(alice).deposit(proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(darkPool, "FeeOnTransferUnsupported");
  });

  it("still accepts a standard ERC20 deposit", async function () {
    const { darkPool, token, alice } = await loadFixture(deployDarkPoolFixture);
    await makeDeposit(darkPool, token, alice, ethers.parseEther("10"));
  });

  it("rejects a fee-on-transfer token at publicTransfer", async function () {
    const { darkPool, alice } = await loadFixture(deployDarkPoolFixture);
    const fot = await deployFoT(100);
    const amount = ethers.parseEther("50");
    await fot.mint(alice.address, amount);
    await fot.connect(alice).approve(await darkPool.getAddress(), amount);

    await expect(
      darkPool
        .connect(alice)
        .publicTransfer(
          FOT_OWNER[0],
          FOT_OWNER[1],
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
    const { darkPool, token, alice } = await loadFixture(deployDarkPoolFixture);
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
        recipient: { ownerX: FOT_OWNER[0], ownerY: FOT_OWNER[1] },
        amountOutMin,
        salt,
      },
      deadline,
    );

    const dep = await makeDeposit(darkPool, token, alice, 2n * amountIn);
    const tree = await newSeededTree();
    await tree.insert(dep.commitment);
    const changeEph = evenYEphemeral(4343n);
    const change = await mintSelfNote(
      changeEph,
      amountIn,
      dep.spendScalar,
      addressToFr(assetIn),
      packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
    );
    const proof = await proveWithdraw({
      withdrawValue: toFr(amountIn),
      recipient: addressToFr(adaptorAddr),
      intentHash,
      compliancePk: COMPLIANCE_PK,
      oldNote: dep.built.note,
      spendScalar: dep.spendScalar,
      oldNoteIndex: 1,
      oldNotePath: tree.getMerklePath(1),
      changeNote: change.note,
      changeEph,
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
          [FOT_OWNER[0], FOT_OWNER[1]],
          amountOutMin,
          salt,
        ],
      ],
    );

    await expect(
      adaptor.executeSwap(
        proof.proof,
        proof.publicInputs,
        0,
        encoded,
        deadline,
      ),
    ).to.be.revertedWithCustomError(darkPool, "FeeOnTransferUnsupported");
    expect(await darkPool.isNullifierSpent(proof.publicInputs[5])).to.equal(
      false,
    );
    expect(await tokenOut.balanceOf(darkPoolAddr)).to.equal(0n);
  });

  // settle mints notes from spent notes only; no token crosses the pool boundary, so there is no amount a
  // transfer fee could short.
  it("settle moves no token into or out of the pool", async function () {
    const { darkPool, token, stub, upgrader } = await deployStubbedPool();
    const darkPoolAddr = await darkPool.getAddress();
    const dep = new Array<string>(13).fill(b32(0n));
    dep[0] = b32(COMPLIANCE_PK[0]);
    dep[1] = b32(COMPLIANCE_PK[1]);
    dep[2] = b32(0x51n);
    dep[4] = b32(1_000n);
    dep[5] = ethers.zeroPadValue(await token.getAddress(), 32);
    await darkPool.deposit("0x", dep);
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
    const pi = Array.from({ length: 42 }, (_, i) => b32(0x8000n + BigInt(i)));
    pi[0] = b32(COMPLIANCE_PK[0]);
    pi[1] = b32(COMPLIANCE_PK[1]);
    pi[5] = await darkPool.getCurrentRoot();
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
