import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import type { FunctionFragment, Signer } from "ethers";
import {
  impersonateAccount,
  loadFixture,
  setBalance,
  setCode,
  time,
} from "@nomicfoundation/hardhat-network-helpers";
import type {
  AcceptingRecipient,
  DarkPool,
  ExitQueue,
  MockERC20,
  MockFreezableERC20,
} from "../../typechain-types";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { poolGuards } from "../helpers/poolGuards";
import { partialNote } from "../helpers/partialNotes";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  currentSpendWords,
  depositStatement,
  freshWord,
  spendStatement,
} from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const DAY = 86_400n;
const HOUR = 3_600n;
const QUEUE_DELAY = 24n * HOUR;
const REFUND_DELAY = 144n * HOUR;
const POOL_FUNDS = 10_000n;
const INSTANT = 1_000n;
const DAILY = 4_000n;

async function fixture() {
  const f = await deployStubbedPool();
  const [, , , , , alice, bob, outsider] = await ethers.getSigners();
  const poolAddr = await f.darkPool.getAddress();
  const tokenAddr = await f.token.getAddress();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const queue = (await (
    await ethers.getContractFactory("ExitQueue")
  ).deploy(poolAddr, QUEUE_DELAY)) as unknown as ExitQueue;
  const governed = poolGuards(f.darkPool.connect(f.upgrader));
  await governed.setExitQueue(await queue.getAddress());
  await governed.setOutflowLimits(tokenAddr, INSTANT, DAILY);
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, tokenAddr, POOL_FUNDS),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  const contractRecipient = (await (
    await ethers.getContractFactory("AcceptingRecipient")
  ).deploy()) as unknown as AcceptingRecipient;
  return {
    ...f,
    alice,
    bob,
    outsider,
    poolAddr,
    tokenAddr,
    chainId,
    queue,
    governed,
    guards: poolGuards(f.darkPool),
    contractRecipient,
  };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;

/** Moves to a minute into the next UTC day, so the next touch of each asset opens a fresh window. */
async function nextWindow(): Promise<bigint> {
  const start = (BigInt(await time.latest()) / DAY + 1n) * DAY;
  await time.increaseTo(start + 60n);
  return start + DAY;
}

/** NoteLib.INTENT_NO_CALL: the spender binds that the recipient is paid without being asked. */
const NO_CALL = ethers.id("hisoka.howl.intent.no_call");

/** A withdraw the stub verifier accepts: `value` of `token` from a fresh note to `to`. */
async function withdraw(
  f: Fixture,
  to: string,
  value: bigint,
  token: string = f.tokenAddr,
  intent: string = ethers.ZeroHash,
  sender: Signer = f.user,
) {
  const words = await currentSpendWords(f.darkPool, f.keystore);
  const pi = spendStatement(CIRCUIT.WITHDRAW, words, {
    recipient: to,
    value,
    asset: assetId(token, f.chainId),
    intent,
  });
  return f.darkPool.connect(sender).withdraw("0x", pi, OPEN_CONTEXT, intent);
}

async function deposit(f: Fixture, value: bigint, token: string = f.tokenAddr) {
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, value),
    OPEN_CONTEXT,
  );
}

async function remaining(f: Fixture, token: string = f.tokenAddr) {
  const [instant, total] = await f.guards.outflowRemaining(token);
  return [instant, total];
}

describe("OutflowLedger: the always-on per-asset outflow limit", function () {
  it("pays an exit inside the instant budget at once, up to exactly the budget", async function () {
    const f = await loadFixture(fixture);
    const next = await nextWindow();
    expect(await f.guards.outflowRemaining(f.tokenAddr)).to.deep.equal([
      INSTANT,
      DAILY,
      next,
    ]);
    await withdraw(f, f.alice.address, 600n);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(600n);
    expect(await remaining(f)).to.deep.equal([400n, 3_400n]);
    await withdraw(f, f.alice.address, 400n);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(1_000n);
    expect(await remaining(f)).to.deep.equal([0n, 3_000n]);
    expect(await f.queue.payoutCount()).to.equal(0n);
  });

  it("books past the instant budget to a plain address; anyone releases it to its recorded recipient after the delay, once", async function () {
    const f = await loadFixture(fixture);
    await nextWindow();
    const tx = withdraw(f, f.alice.address, 1_500n);
    await expect(tx).to.emit(f.queue, "PayoutBooked");
    const booked = await f.queue.payout(0n);
    expect([booked.asset, booked.recipient, booked.value]).to.deep.equal([
      f.tokenAddr,
      f.alice.address,
      1_500n,
    ]);
    const releaseAt = booked.releaseAt;
    expect(releaseAt).to.equal(BigInt(await time.latest()) + QUEUE_DELAY);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(0n);
    expect(await f.token.balanceOf(await f.queue.getAddress())).to.equal(
      1_500n,
    );
    expect(await f.queue.owed(f.tokenAddr)).to.equal(1_500n);
    expect(await remaining(f)).to.deep.equal([INSTANT, DAILY - 1_500n]);

    await expect(f.queue.connect(f.outsider).release(0n))
      .to.be.revertedWithCustomError(f.queue, "PayoutNotDue")
      .withArgs(0n, releaseAt);
    await time.setNextBlockTimestamp(releaseAt);
    await expect(f.queue.connect(f.outsider).release(0n))
      .to.emit(f.queue, "PayoutReleased")
      .withArgs(0n, f.alice.address, 1_500n, f.outsider.address);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(1_500n);
    expect(await f.queue.owed(f.tokenAddr)).to.equal(0n);
    expect((await f.queue.payout(0n)).released).to.equal(true);
    await expect(f.queue.release(0n))
      .to.be.revertedWithCustomError(f.queue, "PayoutAlreadyReleased")
      .withArgs(0n);
    await expect(f.queue.release(1n))
      .to.be.revertedWithCustomError(f.queue, "UnknownPayout")
      .withArgs(1n);
  });

  it("refuses net outflow past the daily limit with the room left and the next window, in chunks as in one exit, and pays again next window", async function () {
    const f = await loadFixture(fixture);
    const next = await nextWindow();
    await withdraw(f, f.alice.address, INSTANT);
    for (let k = 0; k < 3; k++) await withdraw(f, f.bob.address, 1_000n);
    expect(await f.queue.payoutCount()).to.equal(3n);
    expect(await remaining(f)).to.deep.equal([0n, 0n]);
    await expect(withdraw(f, f.alice.address, 1n))
      .to.be.revertedWithCustomError(f.darkPool, "DailyOutflowLimitReached")
      .withArgs(f.tokenAddr, 0n, next);

    await nextWindow();
    await withdraw(f, f.alice.address, 1n);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(INSTANT + 1n);
  });

  it("credits entries to the window: capital that leaves and comes back frees its room, so recycling never holds the limit", async function () {
    const f = await loadFixture(fixture);
    await nextWindow();
    for (let k = 0; k < 5; k++) {
      await withdraw(f, f.bob.address, INSTANT);
      await deposit(f, INSTANT);
    }
    expect(await remaining(f)).to.deep.equal([INSTANT, DAILY]);
    await withdraw(f, f.alice.address, INSTANT);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(INSTANT);
    expect(await f.queue.payoutCount()).to.equal(0n);
  });

  it("pays a recipient with code from the instant budget only: it never books, and waits for room", async function () {
    const f = await loadFixture(fixture);
    const next = await nextWindow();
    const target = await f.contractRecipient.getAddress();
    await expect(withdraw(f, target, INSTANT + 1n))
      .to.be.revertedWithCustomError(f.darkPool, "InstantOutflowSpent")
      .withArgs(f.tokenAddr, INSTANT, next);
    await withdraw(f, target, INSTANT);
    await expect(withdraw(f, target, 1n))
      .to.be.revertedWithCustomError(f.darkPool, "InstantOutflowSpent")
      .withArgs(f.tokenAddr, 0n, next);
    expect(await f.token.balanceOf(target)).to.equal(INSTANT);
    expect(await f.queue.payoutCount()).to.equal(0n);
  });

  it("books a withdraw bound to pay without a call past the instant budget, with and without code at the recipient, and releases it there", async function () {
    const f = await loadFixture(fixture);
    await nextWindow();
    const account = ethers.getCreateAddress({
      from: f.outsider.address,
      nonce: await f.outsider.getNonce(),
    });
    await withdraw(f, account, INSTANT + 1n, f.tokenAddr, NO_CALL);
    await (await ethers.getContractFactory("MockTarget", f.outsider)).deploy();
    expect(await ethers.provider.getCode(account)).to.not.equal("0x");
    await withdraw(f, account, INSTANT + 2n, f.tokenAddr, NO_CALL);
    expect(await remaining(f)).to.deep.equal([
      INSTANT,
      DAILY - 2n * INSTANT - 3n,
    ]);
    await withdraw(f, account, INSTANT, f.tokenAddr, NO_CALL);
    expect(await f.token.balanceOf(account)).to.equal(INSTANT);
    await time.increase(QUEUE_DELAY);
    await f.queue.release(0n);
    await f.queue.release(1n);
    expect(await f.token.balanceOf(account)).to.equal(3n * INSTANT + 3n);
  });

  it("books it for a delegated account too, which a plain withdraw pays from the instant budget only", async function () {
    const f = await loadFixture(fixture);
    const next = await nextWindow();
    const account = ethers.Wallet.createRandom().address;
    await setCode(
      account,
      ethers.concat(["0xef0100", await f.contractRecipient.getAddress()]),
    );
    await expect(withdraw(f, account, INSTANT + 1n))
      .to.be.revertedWithCustomError(f.darkPool, "InstantOutflowSpent")
      .withArgs(f.tokenAddr, INSTANT, next);
    await withdraw(f, account, INSTANT + 1n, f.tokenAddr, NO_CALL);
    expect(await f.queue.payoutCount()).to.equal(1n);
    expect(await f.token.balanceOf(account)).to.equal(0n);
    await time.increase(QUEUE_DELAY);
    await f.queue.release(0n);
    expect(await f.token.balanceOf(account)).to.equal(INSTANT + 1n);
  });

  it("never books for a contract that pulls to itself under that intent: it expects its tokens in the call", async function () {
    const f = await loadFixture(fixture);
    const next = await nextWindow();
    const target = await f.contractRecipient.getAddress();
    await impersonateAccount(target);
    await setBalance(target, ethers.parseEther("1"));
    const self = await ethers.getSigner(target);
    await expect(withdraw(f, target, INSTANT + 1n, f.tokenAddr, NO_CALL, self))
      .to.be.revertedWithCustomError(f.darkPool, "InstantOutflowSpent")
      .withArgs(f.tokenAddr, INSTANT, next);
    await withdraw(f, target, INSTANT, f.tokenAddr, NO_CALL, self);
    expect(await f.token.balanceOf(target)).to.equal(INSTANT);
    expect(await f.contractRecipient.lastIntent()).to.equal(BigInt(NO_CALL));
    expect(await f.queue.payoutCount()).to.equal(0n);
  });

  it("applies the floors with no limit configured: 2% at once and 10% per window of the balance at the window's first touch", async function () {
    const f = await loadFixture(fixture);
    const other = (await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Other", "OTH", 6)) as unknown as MockERC20;
    const otherAddr = await other.getAddress();
    await other.mint(f.admin.address, 50_000n);
    await other.approve(f.poolAddr, ethers.MaxUint256);
    await deposit(f, 50_000n, otherAddr);
    const next = await nextWindow();
    expect(await f.guards.outflowLimits(otherAddr)).to.deep.equal([0n, 0n]);
    expect(await remaining(f, otherAddr)).to.deep.equal([1_000n, 5_000n]);
    await withdraw(f, f.alice.address, 1_000n, otherAddr);
    await withdraw(f, f.alice.address, 4_000n, otherAddr);
    expect(await other.balanceOf(f.alice.address)).to.equal(1_000n);
    expect(await f.queue.owed(otherAddr)).to.equal(4_000n);
    await expect(withdraw(f, f.alice.address, 1n, otherAddr))
      .to.be.revertedWithCustomError(f.darkPool, "DailyOutflowLimitReached")
      .withArgs(otherAddr, 0n, next);

    await f.governed.setOutflowLimits(otherAddr, 1n, 2n);
    await nextWindow();
    expect(await remaining(f, otherAddr)).to.deep.equal([900n, 4_500n]);
  });

  it("refuses an exit past the instant budget while no queue is set, and never pays it at once", async function () {
    const f = await loadFixture(deployStubbedPool);
    const tokenAddr = await f.token.getAddress();
    const chainId = (await ethers.provider.getNetwork()).chainId;
    await f.darkPool.deposit(
      "0x",
      await depositStatement(f.darkPool, tokenAddr, POOL_FUNDS),
      OPEN_CONTEXT,
    );
    await f.darkPool.checkpoint();
    await nextWindow();
    expect(await poolGuards(f.darkPool).exitQueue()).to.equal(
      ethers.ZeroAddress,
    );
    const words = await currentSpendWords(f.darkPool, f.keystore);
    const pi = spendStatement(CIRCUIT.WITHDRAW, words, {
      recipient: f.user.address,
      value: 201n,
      asset: assetId(tokenAddr, chainId),
      intent: ethers.ZeroHash,
    });
    await expect(
      f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash),
    ).to.be.revertedWithCustomError(f.darkPool, "ExitQueueUnset");
    expect(await f.token.balanceOf(f.user.address)).to.equal(0n);
  });

  it("books an escrow refund past the instant budget for its payer, like every payout", async function () {
    const f = await loadFixture(fixture);
    await f.token.mint(f.bob.address, 3_000n);
    await f.token.connect(f.bob).approve(f.poolAddr, ethers.MaxUint256);
    const partial = await partialNote(freshWord());
    const terms = {
      core: partial.core,
      assetId: assetId(f.tokenAddr, f.chainId),
      minValue: 1n,
      refundTo: f.bob.address,
      expiry: BigInt(await time.latest()) + HOUR,
    };
    await f.darkPool.connect(f.bob).payPosting(terms, 3_000n);
    await time.increaseTo(terms.expiry + REFUND_DELAY);
    await expect(f.darkPool.connect(f.outsider).refundPosting(terms, 3_000n))
      .to.emit(f.darkPool, "PostingRefunded")
      .and.to.emit(f.queue, "PayoutBooked");
    expect(await f.queue.owed(f.tokenAddr)).to.equal(3_000n);
    const booked = await f.queue.payout(0n);
    expect([booked.recipient, booked.value]).to.deep.equal([
      f.bob.address,
      3_000n,
    ]);
    await time.increaseTo(booked.releaseAt);
    await f.queue.connect(f.outsider).release(0n);
    expect(await f.token.balanceOf(f.bob.address)).to.equal(3_000n);
  });

  it("keeps the hatch meter under a soft pause: an exit passes both meters", async function () {
    const f = await loadFixture(fixture);
    await nextWindow();
    await f.darkPool.connect(f.pauser).pause();
    expect(await f.guards.hatchRemaining(f.tokenAddr)).to.equal(1_000n);
    await expect(
      withdraw(f, f.alice.address, 1_001n),
    ).to.be.revertedWithCustomError(f.darkPool, "HatchOutflowCapped");
    await withdraw(f, f.alice.address, 1_000n);
    expect(await f.guards.hatchRemaining(f.tokenAddr)).to.equal(0n);
    expect(await remaining(f)).to.deep.equal([0n, 3_000n]);
  });

  it("lets governance alone set limits and the queue, and refuses inverted limits, a zero asset and a queue bound elsewhere", async function () {
    const f = await loadFixture(fixture);
    const role = await f.darkPool.UPGRADER_ROLE();
    await expect(
      f.guards.connect(f.outsider).setOutflowLimits(f.tokenAddr, 1n, 2n),
    )
      .to.be.revertedWithCustomError(
        f.darkPool,
        "AccessControlUnauthorizedAccount",
      )
      .withArgs(f.outsider.address, role);
    await expect(
      f.guards.connect(f.pauser).setExitQueue(await f.queue.getAddress()),
    ).to.be.revertedWithCustomError(
      f.darkPool,
      "AccessControlUnauthorizedAccount",
    );
    await expect(f.governed.setOutflowLimits(f.tokenAddr, 3n, 2n))
      .to.be.revertedWithCustomError(f.darkPool, "OutflowLimitsInverted")
      .withArgs(3n, 2n);
    await expect(
      f.governed.setOutflowLimits(ethers.ZeroAddress, 1n, 2n),
    ).to.be.revertedWithCustomError(f.darkPool, "ZeroAddress");
    await expect(f.governed.setOutflowLimits(f.tokenAddr, 5n, 7n))
      .to.emit(f.darkPool, "OutflowLimitsSet")
      .withArgs(f.tokenAddr, 5n, 7n);
    expect(await f.guards.outflowLimits(f.tokenAddr)).to.deep.equal([5n, 7n]);

    const elsewhere = await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(f.outsider.address, QUEUE_DELAY);
    await expect(f.governed.setExitQueue(await elsewhere.getAddress()))
      .to.be.revertedWithCustomError(f.darkPool, "ExitQueueNotBound")
      .withArgs(await elsewhere.getAddress());
    await expect(f.governed.setExitQueue(f.alice.address))
      .to.be.revertedWithCustomError(f.darkPool, "ExitQueueNotBound")
      .withArgs(f.alice.address);
  });

  it("points later bookings at a new queue and leaves every earlier booking where it is", async function () {
    const f = await loadFixture(fixture);
    await nextWindow();
    await withdraw(f, f.alice.address, 1_500n);
    const second = (await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(f.poolAddr, HOUR)) as unknown as ExitQueue;
    await expect(f.governed.setExitQueue(await second.getAddress()))
      .to.emit(f.darkPool, "ExitQueueSet")
      .withArgs(await f.queue.getAddress(), await second.getAddress());
    await withdraw(f, f.bob.address, 1_500n);
    expect(await f.queue.owed(f.tokenAddr)).to.equal(1_500n);
    expect(await second.owed(f.tokenAddr)).to.equal(1_500n);
    await time.increase(QUEUE_DELAY);
    await f.queue.release(0n);
    await second.release(0n);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(1_500n);
    expect(await f.token.balanceOf(f.bob.address)).to.equal(1_500n);
  });

  it("pays a booked payout after a pool upgrade, which cannot reach the queue", async function () {
    const f = await loadFixture(fixture);
    await nextWindow();
    await withdraw(f, f.alice.address, 1_500n);
    const before = await upgrades.erc1967.getImplementationAddress(f.poolAddr);
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const next = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
      signer: f.upgrader,
    });
    await upgrades.upgradeProxy(f.poolAddr, next, {
      kind: "uups",
      unsafeAllow: ["external-library-linking"],
    });
    expect(
      await upgrades.erc1967.getImplementationAddress(f.poolAddr),
    ).to.not.equal(before);
    await time.increase(QUEUE_DELAY);
    await f.queue.connect(f.outsider).release(0n);
    expect(await f.token.balanceOf(f.alice.address)).to.equal(1_500n);
  });

  it("serves only the guard calls through the fallback: any other call reverts UnknownSelector, and no plain value transfer lands", async function () {
    const f = await loadFixture(fixture);
    const pool = f.darkPool as DarkPool;
    await expect(
      f.outsider.sendTransaction({ to: f.poolAddr, data: "0xdeadbeef" }),
    )
      .to.be.revertedWithCustomError(pool, "UnknownSelector")
      .withArgs("0xdeadbeef");
    await expect(f.outsider.sendTransaction({ to: f.poolAddr, data: "0x01" }))
      .to.be.revertedWithCustomError(pool, "UnknownSelector")
      .withArgs("0x01000000");
    await expect(f.outsider.sendTransaction({ to: f.poolAddr, value: 1n })).to
      .be.reverted;
    const own = new Set(
      pool.interface.fragments
        .filter((x) => x.type === "function")
        .map((x) => (x as FunctionFragment).selector),
    );
    const served = f.guards.interface.fragments
      .filter((x) => x.type === "function")
      .map((x) => (x as FunctionFragment).selector);
    expect(served.length).to.equal(21);
    for (const s of served) expect(own.has(s), s).to.equal(false);
  });
});

describe("ExitQueue: an ownerless queue of booked payouts", function () {
  async function queueFixture() {
    const [pool, alice, bob, outsider] = await ethers.getSigners();
    const token = (await (
      await ethers.getContractFactory("MockFreezableERC20")
    ).deploy("Freezable", "FRZ", 18)) as unknown as MockFreezableERC20;
    const queue = (await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(pool.address, QUEUE_DELAY)) as unknown as ExitQueue;
    return { pool, alice, bob, outsider, token, queue };
  }

  it("has no owner, admin or upgrade path: booking, release and reads are its only functions", async function () {
    const { queue } = await loadFixture(queueFixture);
    const names = queue.interface.fragments
      .filter((x) => x.type === "function")
      .map((x) => (x as FunctionFragment).name)
      .sort();
    expect(names).to.deep.equal([
      "MAX_DELAY",
      "book",
      "delay",
      "owed",
      "payout",
      "payoutCount",
      "pool",
      "release",
    ]);
  });

  it("refuses a zero pool and a delay above one closure episode at deploy", async function () {
    const [pool] = await ethers.getSigners();
    const Q = await ethers.getContractFactory("ExitQueue");
    await expect(
      Q.deploy(ethers.ZeroAddress, 1n),
    ).to.be.revertedWithCustomError(Q, "ZeroPool");
    await expect(Q.deploy(pool.address, 72n * HOUR + 1n))
      .to.be.revertedWithCustomError(Q, "DelayAboveMax")
      .withArgs(72n * HOUR + 1n, 72n * HOUR);
    await Q.deploy(pool.address, 72n * HOUR);
  });

  it("books only from its pool, only what it holds, never zero and never to the zero address", async function () {
    const { pool, alice, outsider, token, queue } =
      await loadFixture(queueFixture);
    const t = await token.getAddress();
    await expect(queue.connect(outsider).book(t, alice.address, 1n))
      .to.be.revertedWithCustomError(queue, "NotPool")
      .withArgs(outsider.address);
    await token.mint(await queue.getAddress(), 100n);
    await queue.connect(pool).book(t, alice.address, 60n);
    await expect(queue.connect(pool).book(t, alice.address, 41n))
      .to.be.revertedWithCustomError(queue, "BookingUnfunded")
      .withArgs(t, 100n, 101n);
    await expect(
      queue.connect(pool).book(t, alice.address, 0n),
    ).to.be.revertedWithCustomError(queue, "ZeroPayout");
    await expect(
      queue.connect(pool).book(t, ethers.ZeroAddress, 1n),
    ).to.be.revertedWithCustomError(queue, "ZeroRecipient");
    await queue.connect(pool).book(t, alice.address, 40n);
    expect(await queue.owed(t)).to.equal(100n);
  });

  it("releases in booking order of due time, and a payout its token refuses holds no other", async function () {
    const { pool, alice, bob, outsider, token, queue } =
      await loadFixture(queueFixture);
    const t = await token.getAddress();
    await token.mint(await queue.getAddress(), 30n);
    await queue.connect(pool).book(t, alice.address, 10n);
    await time.increase(HOUR);
    await queue.connect(pool).book(t, bob.address, 20n);
    const first = await queue.payout(0n);
    const second = await queue.payout(1n);
    expect(second.releaseAt - first.releaseAt).to.equal(HOUR + 1n);
    await token.setFrozen(alice.address, true);
    await time.increaseTo(second.releaseAt);
    await expect(queue.connect(outsider).release(0n))
      .to.be.revertedWithCustomError(token, "AccountFrozen")
      .withArgs(alice.address);
    await queue.connect(outsider).release(1n);
    expect(await token.balanceOf(bob.address)).to.equal(20n);
    await token.setFrozen(alice.address, false);
    await queue.connect(outsider).release(0n);
    expect(await token.balanceOf(alice.address)).to.equal(10n);
    expect(await queue.owed(t)).to.equal(0n);
  });
});
