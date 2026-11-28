import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { EventLog, TransactionReceipt } from "ethers";
import { publicKey } from "@hisoka/wallets";
import { deployDarkPoolFixture } from "../helpers/fixtures";
import { TestWallet } from "../helpers/TestWallet";

async function freshAccount(): Promise<ethers.Wallet> {
  const account = ethers.Wallet.createRandom().connect(ethers.provider);
  await ethers.provider.send("hardhat_setBalance", [
    account.address,
    ethers.toQuantity(ethers.parseEther("10")),
  ]);
  return account as unknown as ethers.Wallet;
}

function senderOf(receipt: TransactionReceipt | null): string {
  if (receipt === null) throw new Error("transaction was not mined");
  return receipt.from;
}

// No entrypoint a user spends through checks who sends it: spend authority is the proof. Each call below
// comes from an account the pool has never seen and that holds no note, so a sender allowlist anywhere on
// these paths would fail it.
describe("DarkPool Behavior: open submission", function () {
  this.timeout(1_200_000);

  it("accepts every user entrypoint from a stranger account", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );
    const pool = await darkPool.getAddress();
    const asset = await token.getAddress();
    const relayer = await freshAccount();
    const funder = await freshAccount();
    await (await token.mint(relayer.address, ethers.parseEther("100"))).wait();
    await (await token.mint(funder.address, ethers.parseEther("50"))).wait();

    const aliceWallet = await TestWallet.create(alice, darkPool, token);
    const bobWallet = await TestWallet.create(bob, darkPool, token);
    aliceWallet.submitter = relayer;
    bobWallet.submitter = relayer;

    const deposit = await aliceWallet.deposit(ethers.parseEther("100"));
    expect(senderOf(deposit.receipt)).to.equal(relayer.address);
    await aliceWallet.sync();

    await aliceWallet.split(ethers.parseEther("30"), ethers.parseEther("70"));
    await aliceWallet.sync();
    await aliceWallet.join();
    await aliceWallet.sync();
    const bobAddress = await bobWallet.getReceiveAddress();
    await aliceWallet.transfer(ethers.parseEther("20"), bobAddress.inPub);
    await aliceWallet.sync();

    const withdrawFrom = await ethers.provider.getBlockNumber();
    await aliceWallet.withdraw(ethers.parseEther("10"));
    const withdrawals = await darkPool.queryFilter(
      darkPool.filters.Withdrawal(),
      withdrawFrom + 1,
    );
    expect(withdrawals).to.have.length(1);
    expect(withdrawals[0]!.args.recipient).to.equal(alice.address);
    expect(withdrawals[0]!.args.relayer).to.equal(relayer.address);

    const claimKey = await bobWallet.account.getPublicIncomingKey(0n);
    const claimPub = publicKey(claimKey);
    const amount = ethers.parseEther("5");
    await (await token.connect(funder).approve(pool, amount)).wait();
    const escrow = await (
      await darkPool
        .connect(funder)
        .publicTransfer(claimPub[0], claimPub[1], asset, amount, 0, 777n)
    ).wait();
    expect(senderOf(escrow)).to.equal(funder.address);
    const memo = escrow!.logs.find(
      (l) => (l as EventLog).fragment?.name === "NewPublicMemo",
    ) as EventLog;
    await bobWallet.claimPublic(
      {
        memoId: memo.args.memoId,
        ownerX: claimPub[0],
        ownerY: claimPub[1],
        asset: memo.args.asset,
        value: memo.args.value,
        timelock: memo.args.timelock,
        salt: memo.args.salt,
      },
      claimKey,
    );
    expect(await darkPool.isPublicMemoSpent(memo.args.memoId)).to.equal(true);

    await bobWallet.sync();
    await aliceWallet.sync();
    expect(bobWallet.getBalance()).to.equal(ethers.parseEther("25"));
    expect(aliceWallet.getBalance()).to.equal(ethers.parseEther("70"));
  });
});
