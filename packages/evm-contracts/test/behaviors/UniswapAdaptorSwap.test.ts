import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployDarkPoolFixture,
  makeDeposit,
  mintSelfNote,
  evenYEphemeral,
  newSeededTree,
  COMPLIANCE_PK,
} from "../helpers/fixtures";
import { toFr, addressToFr, packParents, publicKey, Fr } from "@hisoka/wallets";
import { proveWithdraw, WithdrawInputs } from "@hisoka/prover";
import { hashUniswapIntent, SwapType } from "@hisoka/adaptors";

const swapDeadline = async () =>
  BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 600n;

async function deploySwapFixture() {
  const base = await deployDarkPoolFixture();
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
  ).deploy(await base.darkPool.getAddress(), await router.getAddress());
  return { ...base, tokenOut, adaptor };
}

describe("UniswapAdaptor swap-withdraw (mock router, no fork)", function () {
  it("ExactInputSingle: withdraw -> swap -> public memo of the output", async function () {
    const ctx = await loadFixture(deploySwapFixture);
    const { darkPool, token, alice, tokenOut, adaptor } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 40n;
    const SWAP_OWNER = publicKey(new Fr(0x5678n));
    const ownerX = SWAP_OWNER[0];
    const ownerY = SWAP_OWNER[1];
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

    const dep = await makeDeposit(darkPool, token, alice, 100n);
    const tree = await newSeededTree();
    await tree.insert(dep.commitment);
    const assetFr = addressToFr(assetIn);
    const changeEph = evenYEphemeral(4242n);
    const change = await mintSelfNote(
      changeEph,
      100n - amountIn,
      dep.spendScalar,
      assetFr,
      packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
    );
    const inputs: WithdrawInputs = {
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
    };
    const proof = await proveWithdraw(inputs);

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
    const ctx = await loadFixture(deploySwapFixture);
    const { darkPool, token, alice, tokenOut, adaptor } = ctx;
    const adaptorAddr = await adaptor.getAddress();

    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 40n;
    const SWAP_OWNER = publicKey(new Fr(0x5678n));
    const ownerX = SWAP_OWNER[0];
    const ownerY = SWAP_OWNER[1];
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

    const dep = await makeDeposit(darkPool, token, alice, 100n);
    const tree = await newSeededTree();
    await tree.insert(dep.commitment);
    const assetFr = addressToFr(assetIn);
    const changeEph = evenYEphemeral(4242n);
    const change = await mintSelfNote(
      changeEph,
      100n - amountIn,
      dep.spendScalar,
      assetFr,
      packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
    );
    const inputs: WithdrawInputs = {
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
    };
    const proof = await proveWithdraw(inputs);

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
        0,
        encoded,
        deadline,
      ),
    ).to.be.revertedWithCustomError(adaptor, "ZeroSlippageBound");

    expect(await tokenOut.balanceOf(adaptorAddr)).to.equal(0n);
  });

  it("an output the asset policy refuses reverts the whole swap, and the input note stays spendable", async function () {
    const ctx = await loadFixture(deploySwapFixture);
    const { darkPool, token, alice, deployer, tokenOut, adaptor } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const adaptorAddr = await adaptor.getAddress();
    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const amountIn = 40n;
    const [ownerX, ownerY] = publicKey(new Fr(0x5678n));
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
    const dep = await makeDeposit(darkPool, token, alice, 100n);

    const policy = await (
      await ethers.getContractFactory("AssetEntryPolicy")
    ).deploy(0, deployer.address, deployer.address, 0);
    await policy.allowAsset(assetIn, 0n);
    await darkPool.setAssetPolicy(await policy.getAddress());

    const tree = await newSeededTree();
    await tree.insert(dep.commitment);
    const changeEph = evenYEphemeral(4242n);
    const change = await mintSelfNote(
      changeEph,
      100n - amountIn,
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
      [[assetIn, assetOut, fee, [ownerX, ownerY], 39n, salt]],
    );

    await expect(
      adaptor.executeSwap(
        proof.proof,
        proof.publicInputs,
        0,
        encoded,
        deadline,
      ),
    )
      .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
      .withArgs(assetOut);
    expect(await darkPool.isNullifierSpent(proof.publicInputs[5])).to.equal(
      false,
    );
    expect(await token.balanceOf(darkPoolAddr)).to.equal(100n);
    expect(await tokenOut.balanceOf(darkPoolAddr)).to.equal(0n);
  });

  // Entry gating reaches this one spend: an exact-output swap returns its unused input through publicTransfer,
  // so a refused input asset reverts that swap. The note stays spendable by exact input or a plain withdraw.
  it("an exact-output refund of a denied input reverts the swap, and an exact-input swap of the same note still leaves", async function () {
    const ctx = await loadFixture(deploySwapFixture);
    const { darkPool, token, alice, deployer, tokenOut, adaptor } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const adaptorAddr = await adaptor.getAddress();
    const assetIn = await token.getAddress();
    const assetOut = await tokenOut.getAddress();
    const withdrawn = 40n;
    const [ownerX, ownerY] = publicKey(new Fr(0x5678n));
    const recipient = { ownerX, ownerY };
    const fee = 3000;
    const salt = 11n;
    const dep = await makeDeposit(darkPool, token, alice, 100n);

    const DENYLIST = 1;
    const policy = await (
      await ethers.getContractFactory("AssetEntryPolicy")
    ).deploy(0, deployer.address, deployer.address, DENYLIST);
    await policy.denyAsset(assetIn);
    await darkPool.setAssetPolicy(await policy.getAddress());

    const tree = await newSeededTree();
    await tree.insert(dep.commitment);
    const proveToAdaptor = async (intentHash: Fr, ephSeed: bigint) => {
      const changeEph = evenYEphemeral(ephSeed);
      const change = await mintSelfNote(
        changeEph,
        100n - withdrawn,
        dep.spendScalar,
        addressToFr(assetIn),
        packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
      );
      return proveWithdraw({
        withdrawValue: toFr(withdrawn),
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
    };

    const amountOut = 30n;
    const outDeadline = await swapDeadline();
    const exactOut = await proveToAdaptor(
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
      0x0e1000n,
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
        SwapType.ExactOutputSingle,
        exactOutParams,
        outDeadline,
      ),
    )
      .to.be.revertedWithCustomError(policy, "EntryDenied")
      .withArgs(assetIn);
    expect(await darkPool.isNullifierSpent(exactOut.publicInputs[5])).to.equal(
      false,
    );
    expect(await token.balanceOf(darkPoolAddr)).to.equal(100n);

    const inDeadline = await swapDeadline();
    const exactIn = await proveToAdaptor(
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
      0x0e2000n,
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
        SwapType.ExactInputSingle,
        exactInParams,
        inDeadline,
      ),
    ).to.emit(darkPool, "NewPublicMemo");
    expect(await darkPool.isNullifierSpent(exactIn.publicInputs[5])).to.equal(
      true,
    );
    expect(await token.balanceOf(darkPoolAddr)).to.equal(100n - withdrawn);
    expect(await tokenOut.balanceOf(darkPoolAddr)).to.equal(withdrawn);
  });

  it("refuses a raw pool withdraw naming the adaptor that the adaptor never asked for", async function () {
    const ctx = await loadFixture(deploySwapFixture);
    const { darkPool, token, alice, adaptor } = ctx;
    const adaptorAddr = await adaptor.getAddress();

    const dep = await makeDeposit(darkPool, token, alice, 100n);
    const tree = await newSeededTree();
    await tree.insert(dep.commitment);
    const assetFr = addressToFr(await token.getAddress());
    const changeEph = evenYEphemeral(0x7171n);
    const change = await mintSelfNote(
      changeEph,
      60n,
      dep.spendScalar,
      assetFr,
      packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
    );
    const inputs: WithdrawInputs = {
      withdrawValue: toFr(40n),
      recipient: addressToFr(adaptorAddr),
      intentHash: toFr(0n),
      compliancePk: COMPLIANCE_PK,
      oldNote: dep.built.note,
      spendScalar: dep.spendScalar,
      oldNoteIndex: 1,
      oldNotePath: tree.getMerklePath(1),
      changeNote: change.note,
      changeEph,
    };
    const proof = await proveWithdraw(inputs);

    await expect(
      darkPool.connect(alice).withdraw(proof.proof, proof.publicInputs),
    )
      .to.be.revertedWithCustomError(darkPool, "RecipientCannotAcceptWithdraw")
      .withArgs(adaptorAddr);

    expect(await darkPool.isNullifierSpent(proof.publicInputs[5])).to.equal(
      false,
    );
    expect(await token.balanceOf(adaptorAddr)).to.equal(0n);
  });
});
