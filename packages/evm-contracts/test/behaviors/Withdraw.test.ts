import { expect } from "chai";
import { ethers } from "hardhat";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0x3d7a3n;
const RECIPIENT = 6;
const NULLIFIER = 8;

describe("DarkPool Behavior: Withdraw", function () {
  this.timeout(600_000);

  // A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
  // leave it ahead of the chain.
  async function deploy() {
    const [admin, pauser, upgrader, hardPauser, attacker] =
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
      alice: admin,
      attacker,
    };
  }

  async function prepareWithdraw(
    ctx: Awaited<ReturnType<typeof deploy>>,
    amount: bigint,
    recipient: string,
  ) {
    const owner = await keySpender(0x3d7an, 0x03d7an);
    const dep = await ctx.rp.landDeposit("deposit", owner, 100n);
    const { proof } = await ctx.rp.withdrawProof({
      input: dep,
      value: amount,
      recipient,
    });
    return { proof };
  }

  const withdraw = (
    ctx: Awaited<ReturnType<typeof deploy>>,
    from: Awaited<ReturnType<typeof deploy>>["alice"],
    proof: Uint8Array | string,
    inputs: string[],
  ) =>
    ctx.darkPool
      .connect(from)
      .withdraw(proof, inputs, OPEN_CONTEXT, ethers.ZeroHash);

  it("should allow valid withdraw", async function () {
    const ctx = await deploy();
    const { alice, token } = ctx;
    const before = await token.balanceOf(alice.address);
    const { proof } = await prepareWithdraw(ctx, 40n, alice.address);

    await withdraw(ctx, alice, proof.proof, proof.publicInputs);

    expect(await token.balanceOf(alice.address)).to.equal(before - 100n + 40n);
  });

  it("a zero-value withdraw moves no token, spends the nullifier and inserts the change note", async function () {
    const ctx = await deploy();
    const { darkPool, alice, token } = ctx;
    const { proof } = await prepareWithdraw(ctx, 0n, alice.address);
    const poolAddress = await darkPool.getAddress();
    const aliceBefore = await token.balanceOf(alice.address);
    const poolBefore = await token.balanceOf(poolAddress);
    const nextLeafBefore = await darkPool.getNextLeafIndex();
    const nullifier = proof.publicInputs[NULLIFIER];

    const tx = withdraw(ctx, alice, proof.proof, proof.publicInputs);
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
    const ctx = await deploy();
    const { darkPool, alice } = ctx;
    const { proof } = await prepareWithdraw(ctx, 100n, alice.address);

    await withdraw(ctx, alice, proof.proof, proof.publicInputs);

    await expect(
      withdraw(ctx, alice, proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(darkPool, "NullifierAlreadySpent");
  });

  it("Should prevent Front-Running (Recipient Tampering)", async function () {
    const ctx = await deploy();
    const { darkPool, alice, attacker } = ctx;
    const { proof } = await prepareWithdraw(ctx, 100n, alice.address);

    const tamperedInputs = [...proof.publicInputs];
    tamperedInputs[RECIPIENT] = ethers.zeroPadValue(attacker.address, 32);

    // The recipient is in the withdraw's bound parameters, so the pool refuses the statement before verifying it.
    await expect(
      withdraw(ctx, attacker, proof.proof, tamperedInputs),
    ).to.be.revertedWithCustomError(darkPool, "BoundParamsMismatch");
  });
});
