import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployDarkPoolFixture,
  evenYEphemeral,
  mintSelfNote,
  subgroupScalar,
  userSpendScalar,
  COMPLIANCE_PK,
} from "../helpers/fixtures";
import { TestWallet } from "../helpers/TestWallet";
import { addressToFr, publicKey, toFr } from "@hisoka/wallets";
import { provePublicClaim } from "@hisoka/prover";
import { EventLog } from "ethers";

// DarkPool.PROOF_TIMESTAMP_TOLERANCE: a claim proof may carry a timestamp at most this far past the block.
const PROOF_TIMESTAMP_TOLERANCE = 300;

describe("DarkPool Behavior: Public Interop", function () {
  it("should allow Public Transfer -> Public Claim -> Private Withdraw", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );

    const bobWallet = await TestWallet.create(bob, darkPool, token);
    const AMOUNT = ethers.parseEther("50");

    const bobClaimSk = await bobWallet.account.getPublicIncomingKey(0n);
    const bobClaimPub = publicKey(bobClaimSk);

    await token.connect(alice).approve(await darkPool.getAddress(), AMOUNT);

    const salt = 12345n;
    const tx = await darkPool
      .connect(alice)
      .publicTransfer(
        bobClaimPub[0],
        bobClaimPub[1],
        await token.getAddress(),
        AMOUNT,
        0,
        salt,
      );
    const receipt = await tx.wait();

    const log = receipt!.logs.find(
      (l) => (l as EventLog).fragment?.name === "NewPublicMemo",
    );
    const args = (log as EventLog).args;

    expect(args.value).to.equal(AMOUNT);
    expect(await darkPool.isValidPublicMemo(args.memoId)).to.equal(true);
    expect(await darkPool.isPublicMemoSpent(args.memoId)).to.equal(false);

    await bobWallet.claimPublic(
      {
        memoId: args.memoId,
        ownerX: bobClaimPub[0],
        ownerY: bobClaimPub[1],
        asset: args.asset,
        value: args.value,
        timelock: args.timelock,
        salt: args.salt,
      },
      bobClaimSk,
    );
    await bobWallet.sync();

    expect(await darkPool.isPublicMemoSpent(args.memoId)).to.equal(true);
    expect(bobWallet.getBalance()).to.equal(AMOUNT);

    await bobWallet.withdraw(AMOUNT);

    expect(await token.balanceOf(bob.address)).to.equal(
      ethers.parseEther("10000") + AMOUNT,
    );
  });

  it("rejects a claim proof timestamped more than 5 minutes past the block and accepts one at exactly 5", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );
    const claimSk = subgroupScalar(77n);
    const claimPub = publicKey(claimSk);
    const amount = ethers.parseEther("3");
    const salt = 4242n;
    await token.connect(alice).approve(await darkPool.getAddress(), amount);
    const receipt = await (
      await darkPool
        .connect(alice)
        .publicTransfer(
          claimPub[0],
          claimPub[1],
          await token.getAddress(),
          amount,
          0,
          salt,
        )
    ).wait();
    const memoId = (
      receipt!.logs.find(
        (l) => (l as EventLog).fragment?.name === "NewPublicMemo",
      ) as EventLog
    ).args.memoId as string;

    const assetFr = addressToFr(await token.getAddress());
    const spendScalar = await userSpendScalar(bob.address);
    const claimAt = async (currentTimestamp: number, ephSeed: bigint) => {
      const eph = evenYEphemeral(ephSeed);
      const noteOut = await mintSelfNote(eph, amount, spendScalar, assetFr);
      return provePublicClaim({
        memoId: toFr(memoId),
        compliancePk: COMPLIANCE_PK,
        currentTimestamp,
        val: toFr(amount),
        assetId: assetFr,
        timelock: toFr(0n),
        ownerX: toFr(claimPub[0]),
        ownerY: toFr(claimPub[1]),
        salt: toFr(salt),
        recipientSk: claimSk,
        noteOut: noteOut.note,
        eph,
      });
    };

    const blockA = (await time.latest()) + 100;
    const tooLate = await claimAt(blockA + PROOF_TIMESTAMP_TOLERANCE + 1, 501n);
    await time.setNextBlockTimestamp(blockA);
    await expect(
      darkPool.connect(bob).publicClaim(tooLate.proof, tooLate.publicInputs),
    ).to.be.revertedWithCustomError(darkPool, "TimestampInvalid");
    expect(await darkPool.isPublicMemoSpent(memoId)).to.equal(false);

    const blockB = (await time.latest()) + 100;
    const atEdge = await claimAt(blockB + PROOF_TIMESTAMP_TOLERANCE, 502n);
    await time.setNextBlockTimestamp(blockB);
    await expect(
      darkPool.connect(bob).publicClaim(atEdge.proof, atEdge.publicInputs),
    )
      .to.emit(darkPool, "PublicMemoSpent")
      .withArgs(memoId);
    expect(await darkPool.isPublicMemoSpent(memoId)).to.equal(true);
  });

  it("should fail to claim a spent memo", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );
    const bobWallet = await TestWallet.create(bob, darkPool, token);
    const AMOUNT = ethers.parseEther("10");

    const bobClaimSk = await bobWallet.account.getPublicIncomingKey(0n);
    const bobClaimPub = publicKey(bobClaimSk);

    await token.connect(alice).approve(await darkPool.getAddress(), AMOUNT);
    const tx = await darkPool
      .connect(alice)
      .publicTransfer(
        bobClaimPub[0],
        bobClaimPub[1],
        await token.getAddress(),
        AMOUNT,
        0,
        999n,
      );
    const receipt = await tx.wait();
    const args = (
      receipt!.logs.find(
        (l) => (l as EventLog).fragment?.name === "NewPublicMemo",
      ) as EventLog
    ).args;

    const claimArgs = {
      memoId: args.memoId,
      ownerX: bobClaimPub[0],
      ownerY: bobClaimPub[1],
      asset: args.asset,
      value: args.value,
      timelock: args.timelock,
      salt: args.salt,
    };

    await bobWallet.claimPublic(claimArgs, bobClaimSk);

    await expect(
      bobWallet.claimPublic(claimArgs, bobClaimSk),
    ).to.be.revertedWithCustomError(darkPool, "MemoSpent");
  });
});
