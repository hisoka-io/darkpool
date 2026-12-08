import { expect } from "chai";
import { ethers } from "hardhat";
import { Fr } from "@hisoka/wallets";
import { fixedBase } from "@hisoka/wallets/note";
import { hashUniswapIntent, SwapType } from "@hisoka/adaptors";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Owned } from "../helpers/noteActions";
import { OPEN_CONTEXT, b32, withdrawActionParams } from "../helpers/statement";

const C_SECRET = 0x5a9a7n;
const NULLIFIER = 8;

const swapDeadline = async () =>
  BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 600n;

// A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
// leave it ahead of the chain.
async function deploySwapFixture() {
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  const tokenOut = await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Out", "OUT", 18);
  const router = await (
    await ethers.getContractFactory("MockSwapRouter")
  ).deploy();
  await tokenOut.mint(await router.getAddress(), ethers.parseEther("1000"));
  const poseidon2 = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  const adaptor = await (
    await ethers.getContractFactory("UniswapAdaptor", {
      libraries: { Poseidon2: await poseidon2.getAddress() },
    })
  ).deploy(await rp.pool.getAddress(), await router.getAddress());
  return {
    rp,
    darkPool: rp.pool,
    token: rp.token,
    alice: admin,
    deployer: admin,
    upgrader,
    owner: await keySpender(0x5a9an, 0x05a9an),
    tokenOut,
    adaptor,
  };
}

type SwapFixture = Awaited<ReturnType<typeof deploySwapFixture>>;

/** A withdraw of `amount` from `dep` to the adaptor, bound to `intentHash`. */
async function proveToAdaptor(
  ctx: SwapFixture,
  dep: Owned,
  amount: bigint,
  intentHash: Fr,
) {
  const recipient = await ctx.adaptor.getAddress();
  const { proof } = await ctx.rp.withdrawProof({
    input: dep,
    value: amount,
    recipient,
    actionParams: withdrawActionParams(recipient, b32(intentHash.toBigInt())),
  });
  return proof;
}

describe("UniswapAdaptor swap-withdraw (mock router, no fork)", function () {
  it("ExactInputSingle: withdraw -> swap -> public memo of the output", async function () {
    const ctx = await deploySwapFixture();
    const { darkPool, token, tokenOut, adaptor } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 40n;
    const { x: ownerX, y: ownerY } = await fixedBase(0x5678n);
    const fee = 3000;
    const salt = 7n;

    const deadline = await swapDeadline();
    const intentHash = await hashUniswapIntent(
      {
        type: SwapType.ExactInputSingle,
        assetIn,
        assetOut,
        fee,
        recipient: { ownerX, ownerY },
        amountOutMin: 39n,
        salt,
      },
      deadline,
    );

    const dep = await ctx.rp.landDeposit("deposit", ctx.owner, 100n);
    const proof = await proveToAdaptor(ctx, dep, amountIn, intentHash);

    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOutMin,uint256 salt)",
      ],
      [[assetIn, assetOut, fee, [ownerX, ownerY], 39n, salt]],
    );

    const before = await tokenOut.balanceOf(darkPoolAddr);
    // SwapType.ExactInputSingle == 0
    await expect(
      adaptor.executeSwap(
        proof.proof,
        proof.publicInputs,
        OPEN_CONTEXT,
        0,
        encoded,
        deadline,
      ),
    ).to.emit(darkPool, "NewPublicMemo");

    expect((await tokenOut.balanceOf(darkPoolAddr)) - before).to.equal(
      amountIn,
    );
    expect(await token.balanceOf(adaptorAddr)).to.equal(0n);
    expect(await tokenOut.balanceOf(adaptorAddr)).to.equal(0n);
  });

  // The unbounded-slippage guard sits downstream of a real withdraw, so reverting here proves it is live.
  it("ExactInputSingle: rejects an unbounded slippage order (amountOutMin == 0)", async function () {
    const ctx = await deploySwapFixture();
    const { token, tokenOut, adaptor } = ctx;
    const adaptorAddr = await adaptor.getAddress();

    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 40n;
    const { x: ownerX, y: ownerY } = await fixedBase(0x5678n);
    const fee = 3000;
    const salt = 7n;

    const deadline = await swapDeadline();
    const intentHash = await hashUniswapIntent(
      {
        type: SwapType.ExactInputSingle,
        assetIn,
        assetOut,
        fee,
        recipient: { ownerX, ownerY },
        amountOutMin: 0n,
        salt,
      },
      deadline,
    );

    const dep = await ctx.rp.landDeposit("deposit", ctx.owner, 100n);
    const proof = await proveToAdaptor(ctx, dep, amountIn, intentHash);

    // The intent hash commits to amountOutMin, so the encoded params must carry the same 0 it was built on.
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOutMin,uint256 salt)",
      ],
      [[assetIn, assetOut, fee, [ownerX, ownerY], 0n, salt]],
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
    ).to.be.revertedWithCustomError(adaptor, "ZeroSlippageBound");

    expect(await tokenOut.balanceOf(adaptorAddr)).to.equal(0n);
  });

  it("an output the asset policy refuses reverts the whole swap, and the input note stays spendable", async function () {
    const ctx = await deploySwapFixture();
    const { darkPool, token, deployer, tokenOut, adaptor } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 40n;
    const { x: ownerX, y: ownerY } = await fixedBase(0x5678n);
    const fee = 3000;
    const salt = 9n;
    const deadline = await swapDeadline();
    const intentHash = await hashUniswapIntent(
      {
        type: SwapType.ExactInputSingle,
        assetIn,
        assetOut,
        fee,
        recipient: { ownerX, ownerY },
        amountOutMin: 39n,
        salt,
      },
      deadline,
    );
    const dep = await ctx.rp.landDeposit("deposit", ctx.owner, 100n);

    const policy = await (
      await ethers.getContractFactory("AssetEntryPolicy")
    ).deploy(0, deployer.address, deployer.address, 0);
    await policy.allowAsset(assetIn, 0n);
    await darkPool
      .connect(ctx.upgrader)
      .setAssetPolicy(await policy.getAddress());

    const proof = await proveToAdaptor(ctx, dep, amountIn, intentHash);
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOutMin,uint256 salt)",
      ],
      [[assetIn, assetOut, fee, [ownerX, ownerY], 39n, salt]],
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
    )
      .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
      .withArgs(assetOut);
    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(false);
    expect(await token.balanceOf(darkPoolAddr)).to.equal(100n);
    expect(await tokenOut.balanceOf(darkPoolAddr)).to.equal(0n);
  });

  // Entry gating reaches this one spend: an exact-output swap returns its unused input through publicTransfer,
  // so a refused input asset reverts that swap. The note stays spendable by exact input or a plain withdraw.
  it("an exact-output refund of a denied input reverts the swap, and an exact-input swap of the same note still leaves", async function () {
    const ctx = await deploySwapFixture();
    const { darkPool, token, deployer, tokenOut, adaptor } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const withdrawn = 40n;
    const { x: ownerX, y: ownerY } = await fixedBase(0x5678n);
    const recipient = { ownerX, ownerY };
    const fee = 3000;
    const salt = 11n;
    const dep = await ctx.rp.landDeposit("deposit", ctx.owner, 100n);

    const DENYLIST = 1;
    const policy = await (
      await ethers.getContractFactory("AssetEntryPolicy")
    ).deploy(0, deployer.address, deployer.address, DENYLIST);
    await policy.denyAsset(assetIn);
    await darkPool
      .connect(ctx.upgrader)
      .setAssetPolicy(await policy.getAddress());

    const amountOut = 30n;
    const outDeadline = await swapDeadline();
    const exactOut = await proveToAdaptor(
      ctx,
      dep,
      withdrawn,
      await hashUniswapIntent(
        {
          type: SwapType.ExactOutputSingle,
          assetIn,
          assetOut,
          fee,
          recipient,
          amountOut,
          amountInMaximum: withdrawn,
          salt,
        },
        outDeadline,
      ),
    );
    const exactOutParams = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOut,uint256 amountInMaximum,uint256 salt)",
      ],
      [
        [
          assetIn,
          assetOut,
          fee,
          [recipient.ownerX, recipient.ownerY],
          amountOut,
          withdrawn,
          salt,
        ],
      ],
    );
    await expect(
      adaptor.executeSwap(
        exactOut.proof,
        exactOut.publicInputs,
        OPEN_CONTEXT,
        SwapType.ExactOutputSingle,
        exactOutParams,
        outDeadline,
      ),
    )
      .to.be.revertedWithCustomError(policy, "EntryDenied")
      .withArgs(assetIn);
    expect(
      await darkPool.isNullifierSpent(exactOut.publicInputs[NULLIFIER]),
    ).to.equal(false);
    expect(await token.balanceOf(darkPoolAddr)).to.equal(100n);

    const inDeadline = await swapDeadline();
    const exactIn = await proveToAdaptor(
      ctx,
      dep,
      withdrawn,
      await hashUniswapIntent(
        {
          type: SwapType.ExactInputSingle,
          assetIn,
          assetOut,
          fee,
          recipient,
          amountOutMin: withdrawn,
          salt,
        },
        inDeadline,
      ),
    );
    const exactInParams = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOutMin,uint256 salt)",
      ],
      [
        [
          assetIn,
          assetOut,
          fee,
          [recipient.ownerX, recipient.ownerY],
          withdrawn,
          salt,
        ],
      ],
    );
    await expect(
      adaptor.executeSwap(
        exactIn.proof,
        exactIn.publicInputs,
        OPEN_CONTEXT,
        SwapType.ExactInputSingle,
        exactInParams,
        inDeadline,
      ),
    ).to.emit(darkPool, "NewPublicMemo");
    expect(
      await darkPool.isNullifierSpent(exactIn.publicInputs[NULLIFIER]),
    ).to.equal(true);
    expect(await token.balanceOf(darkPoolAddr)).to.equal(100n - withdrawn);
    expect(await tokenOut.balanceOf(darkPoolAddr)).to.equal(withdrawn);
  });

  it("refuses a raw pool withdraw naming the adaptor that the adaptor never asked for", async function () {
    const ctx = await deploySwapFixture();
    const { darkPool, token, alice, adaptor } = ctx;
    const adaptorAddr = await adaptor.getAddress();

    const dep = await ctx.rp.landDeposit("deposit", ctx.owner, 100n);
    const proof = await proveToAdaptor(ctx, dep, 40n, new Fr(0n));

    await expect(
      darkPool
        .connect(alice)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    )
      .to.be.revertedWithCustomError(darkPool, "RecipientCannotAcceptWithdraw")
      .withArgs(adaptorAddr);

    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(false);
    expect(await token.balanceOf(adaptorAddr)).to.equal(0n);
  });
});
