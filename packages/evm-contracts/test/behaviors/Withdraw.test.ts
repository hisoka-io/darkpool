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
import { toFr, addressToFr, packParents } from "@hisoka/wallets";
import { proveWithdraw, WithdrawInputs } from "@hisoka/prover";

describe("DarkPool Behavior: Withdraw", function () {
  async function prepareWithdraw(
    ctx: Awaited<ReturnType<typeof deployDarkPoolFixture>>,
    amount: bigint,
    recipient: string,
  ) {
    const { darkPool, alice, token } = ctx;
    const dep = await makeDeposit(darkPool, token, alice, 100n);

    const tree = await newSeededTree();
    await tree.insert(dep.commitment);

    const assetFr = addressToFr(await token.getAddress());
    const changeEph = evenYEphemeral(4242n);
    const change = await mintSelfNote(
      changeEph,
      100n - amount,
      dep.spendScalar,
      assetFr,
      packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
    );

    const wdwInputs: WithdrawInputs = {
      withdrawValue: toFr(amount),
      recipient: addressToFr(recipient),
      intentHash: toFr(0n),
      compliancePk: COMPLIANCE_PK,
      oldNote: dep.built.note,
      spendScalar: dep.spendScalar,
      oldNoteIndex: 1,
      oldNotePath: tree.getMerklePath(1),
      changeNote: change.note,
      changeEph,
    };

    const proof = await proveWithdraw(wdwInputs);
    return { proof, inputs: wdwInputs };
  }

  it("should allow valid withdraw", async function () {
    const ctx = await loadFixture(deployDarkPoolFixture);
    const { darkPool, alice, token } = ctx;
    const { proof } = await prepareWithdraw(ctx, 40n, alice.address);

    await darkPool.connect(alice).withdraw(proof.proof, proof.publicInputs);

    expect(await token.balanceOf(alice.address)).to.equal(
      ethers.parseEther("10000") - 100n + 40n,
    );
  });

  it("a zero-value withdraw moves no token, spends the nullifier and inserts the change note", async function () {
    const ctx = await loadFixture(deployDarkPoolFixture);
    const { darkPool, alice, token } = ctx;
    const { proof } = await prepareWithdraw(ctx, 0n, alice.address);
    const poolAddress = await darkPool.getAddress();
    const aliceBefore = await token.balanceOf(alice.address);
    const poolBefore = await token.balanceOf(poolAddress);
    const nextLeafBefore = await darkPool.getNextLeafIndex();
    const nullifier = proof.publicInputs[5];

    const tx = darkPool
      .connect(alice)
      .withdraw(proof.proof, proof.publicInputs);
    await expect(tx)
      .to.emit(darkPool, "Withdrawal")
      .withArgs(nullifier, alice.address, alice.address);
    await expect(tx).to.not.emit(token, "Transfer");

    expect(await token.balanceOf(alice.address)).to.equal(aliceBefore);
    expect(await token.balanceOf(poolAddress)).to.equal(poolBefore);
    expect(await darkPool.isNullifierSpent(nullifier)).to.equal(true);
    expect(await darkPool.getNextLeafIndex()).to.equal(nextLeafBefore + 1n);
    expect(await darkPool.getCurrentRoot()).to.not.equal(ethers.ZeroHash);
  });

  it("Should prevent Double Spend", async function () {
    const ctx = await loadFixture(deployDarkPoolFixture);
    const { darkPool, alice } = ctx;
    const { proof } = await prepareWithdraw(ctx, 100n, alice.address);

    await darkPool.connect(alice).withdraw(proof.proof, proof.publicInputs);

    await expect(
      darkPool.connect(alice).withdraw(proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(darkPool, "NullifierAlreadySpent");
  });

  it("Should prevent Front-Running (Recipient Tampering)", async function () {
    const ctx = await loadFixture(deployDarkPoolFixture);
    const { darkPool, alice, attacker } = ctx;
    const { proof } = await prepareWithdraw(ctx, 100n, alice.address);

    const tamperedInputs = [...proof.publicInputs];
    tamperedInputs[1] = ethers.zeroPadValue(attacker.address, 32);

    await expect(
      darkPool.connect(attacker).withdraw(proof.proof, tamperedInputs),
    ).to.be.reverted;
  });
});
