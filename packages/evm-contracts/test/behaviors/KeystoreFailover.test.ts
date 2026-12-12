import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type {
  DarkPoolRepointMock,
  Keystore,
  SwitchableKeystore,
} from "../../typechain-types";
import { deployStubbedPool, StubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
  assetId,
  b32,
  currentSpendWords,
  depositStatement,
  freshWord,
  spendStatement,
} from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { readPoolHistory } from "@hisoka/wallets/state";
import { poolGuards } from "../helpers/poolGuards";

const CLOSURE_BUDGET = 72 * 60 * 60;
const HOUR = 60 * 60;

interface Fixture extends StubbedPool {
  switchable: SwitchableKeystore;
  successor: Keystore;
  asset: bigint;
}

async function deploySuccessor(): Promise<Keystore> {
  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  const stubAddr = await stub.getAddress();
  return (await (
    await ethers.getContractFactory("Keystore")
  ).deploy(stubAddr, stubAddr, KEYSTORE_WINDOW)) as unknown as Keystore;
}

async function withDeposit(f: StubbedPool): Promise<bigint> {
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, 10_000n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  return assetId(token, (await ethers.provider.getNetwork()).chainId);
}

/** A pool whose keystore the test can take down, and a working successor keystore. */
async function switchableFixture(): Promise<Fixture> {
  const switchable = (await (
    await ethers.getContractFactory("SwitchableKeystore")
  ).deploy()) as unknown as SwitchableKeystore;
  const f = await deployStubbedPool({
    spendKeystore: await switchable.getAddress(),
  });
  const asset = await withDeposit(f);
  return { ...f, switchable, successor: await deploySuccessor(), asset };
}

/** The default pool on a real keystore that has moved past its empty root, and a fresh successor. */
async function movedKeystoreFixture(): Promise<Fixture> {
  const f = await deployStubbedPool();
  const asset = await withDeposit(f);
  const empty = await f.keystore.currentRoot();
  await f.keystore.register("0x", [
    b32(1n),
    empty,
    b32(freshWord()),
    b32(freshWord()),
    b32(freshWord()),
    b32(freshWord()),
  ]);
  const switchable = (await (
    await ethers.getContractFactory("SwitchableKeystore")
  ).deploy()) as unknown as SwitchableKeystore;
  return { ...f, switchable, successor: await deploySuccessor(), asset };
}

/** A hatch-sized withdraw against the pool's latest root and the given keystore root. */
async function exitStatement(f: Fixture, ksRoot: string): Promise<string[]> {
  const w = await currentSpendWords(f.darkPool, f.successor);
  w.ksRoot = ksRoot;
  return spendStatement(CIRCUIT.WITHDRAW, w, {
    recipient: ethers.Wallet.createRandom().address,
    value: 10n,
    asset: f.asset,
    intent: ethers.ZeroHash,
  });
}

const exit = (f: Fixture, pi: string[]) =>
  f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash);

async function spendKeystore(f: Fixture): Promise<string> {
  const [keystore] = await f.darkPool.spendContext();
  return keystore;
}

describe("Keystore failover and repoint", function () {
  it("refuses a hatch exit under the soft pause while the keystore reverts, and lands it after the council's failover", async function () {
    const f = await loadFixture(switchableFixture);
    await f.darkPool.connect(f.pauser).pause();
    await f.switchable.setDown(true);
    await expect(
      exit(f, await exitStatement(f, b32(freshWord()))),
    ).to.be.revertedWithCustomError(f.switchable, "KeystoreDown");

    const successor = await f.successor.getAddress();
    const tx = f.darkPool.connect(f.upgrader).failoverKeystore(successor);
    const start = (await time.latest()) + 1;
    await expect(tx)
      .to.emit(f.darkPool, "KeystoreFailover")
      .withArgs(successor, start + CLOSURE_BUDGET);
    expect(await spendKeystore(f)).to.equal(successor);
    await expect(
      exit(f, await exitStatement(f, await f.successor.currentRoot())),
    ).to.not.be.reverted;
  });

  it("lapses at the end of its closure episode, and no new one starts during the cooldown", async function () {
    const f = await loadFixture(switchableFixture);
    await f.switchable.setDown(true);
    await f.darkPool
      .connect(f.upgrader)
      .failoverKeystore(await f.successor.getAddress());
    const [, , , , , closureEndsAt] = await poolGuards(f.darkPool).exitState();
    await time.increaseTo(closureEndsAt - 1n);
    expect(await spendKeystore(f)).to.equal(await f.successor.getAddress());
    await time.increaseTo(closureEndsAt);
    expect(await spendKeystore(f)).to.equal(await f.switchable.getAddress());
    await expect(
      exit(f, await exitStatement(f, await f.successor.currentRoot())),
    ).to.be.revertedWithCustomError(f.switchable, "KeystoreDown");
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await f.successor.getAddress()),
    ).to.be.revertedWithCustomError(f.darkPool, "HardPauseCoolingDown");
  });

  it("shares one 72 h budget with a hard pause: it joins the running episode and ends with it", async function () {
    const f = await loadFixture(switchableFixture);
    await f.darkPool.connect(f.hardPauser).hardPause();
    const [hardPausedUntil] = await poolGuards(f.darkPool).exitState();
    await time.increase(10 * HOUR);
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await f.successor.getAddress()),
    )
      .to.emit(f.darkPool, "KeystoreFailover")
      .withArgs(await f.successor.getAddress(), hardPausedUntil);
    await time.increase(10 * HOUR);
    await f.darkPool.connect(f.hardPauser).liftHardPause();
    const [, , , , , closureEndsAt] = await poolGuards(f.darkPool).exitState();
    expect(closureEndsAt).to.equal(hardPausedUntil);
    expect(await spendKeystore(f)).to.equal(await f.successor.getAddress());
    await time.increaseTo(hardPausedUntil);
    expect(await spendKeystore(f)).to.equal(await f.switchable.getAddress());
  });

  it("is the verifier registry's alone (the council cannot name a successor), and only to a contract", async function () {
    const f = await loadFixture(switchableFixture);
    const successor = await f.successor.getAddress();
    for (const who of [f.admin, f.pauser, f.hardPauser, f.user]) {
      await expect(
        f.darkPool.connect(who).failoverKeystore(successor),
      ).to.be.revertedWithCustomError(
        f.darkPool,
        "AccessControlUnauthorizedAccount",
      );
    }
    await expect(
      f.darkPool.connect(f.upgrader).failoverKeystore(f.user.address),
    ).to.be.revertedWithCustomError(f.darkPool, "KeystoreHasNoCode");
    await expect(
      f.darkPool.connect(f.upgrader).failoverKeystore(ethers.ZeroAddress),
    ).to.be.revertedWithCustomError(f.darkPool, "KeystoreHasNoCode");
  });

  it("keeps the hatch open under the soft pause while the keystore root changes every block", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    await f.darkPool.connect(f.pauser).pause();
    for (let i = 0n; i < 6n; i++) {
      const root = await f.keystore.currentRoot();
      const pi = await exitStatement(f, root);
      // A mutation lands between the proof and its exit, so every exit spends a root superseded a block earlier.
      await f.keystore.register("0x", [
        b32(100n + i),
        root,
        b32(freshWord()),
        b32(freshWord()),
        b32(freshWord()),
        b32(freshWord()),
      ]);
      expect(await f.keystore.currentRoot()).to.not.equal(root);
      await expect(exit(f, pi)).to.emit(f.darkPool, "Withdrawal");
    }
  });

  it("ends in-flight proofs on the old keystore's roots at a failover: no overlap", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    const oldRoot = await f.keystore.currentRoot();
    const inFlight = await exitStatement(f, oldRoot);
    const landed = await exitStatement(f, oldRoot);
    await expect(exit(f, landed)).to.not.be.reverted;

    await f.darkPool
      .connect(f.upgrader)
      .failoverKeystore(await f.successor.getAddress());
    await expect(exit(f, inFlight))
      .to.be.revertedWithCustomError(f.successor, "KeystoreRootNotRecent")
      .withArgs(oldRoot);
    await expect(
      exit(f, await exitStatement(f, await f.successor.currentRoot())),
    ).to.not.be.reverted;
  });

  it("repoints by implementation upgrade with no overlap, and never after the kernel freeze", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    const oldRoot = await f.keystore.currentRoot();
    const inFlight = await exitStatement(f, oldRoot);
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const impl = (await (
      await ethers.getContractFactory("DarkPoolRepointMock", {
        libraries: await deployDarkPoolLibraries(await pos.getAddress()),
      })
    ).deploy()) as unknown as DarkPoolRepointMock;
    const successor = await f.successor.getAddress();
    const repoint = impl.interface.encodeFunctionData("repointKeystore", [
      successor,
    ]);
    await expect(
      f.darkPool
        .connect(f.hardPauser)
        .upgradeToAndCall(await impl.getAddress(), repoint),
    ).to.be.revertedWithCustomError(
      f.darkPool,
      "AccessControlUnauthorizedAccount",
    );
    await f.darkPool
      .connect(f.upgrader)
      .upgradeToAndCall(await impl.getAddress(), repoint);
    expect(await spendKeystore(f)).to.equal(successor);
    const refusal = await readPoolHistory(ethers.provider, {
      chainId: (await ethers.provider.getNetwork()).chainId,
      pool: await f.darkPool.getAddress(),
      keystore: await f.keystore.getAddress(),
      fromBlock: 0,
      keystoreFromBlock: 0,
      toBlock: await ethers.provider.getBlockNumber(),
      keystoreRoot: BigInt(oldRoot),
      maxBlockSpan: 1_000,
    }).then(
      () => "read through",
      (err: Error) => err.message,
    );
    expect(refusal).to.match(
      /the pool reinitialized to version 3 at block \d+/,
    );
    await expect(exit(f, inFlight))
      .to.be.revertedWithCustomError(f.successor, "KeystoreRootNotRecent")
      .withArgs(oldRoot);
    await expect(
      exit(f, await exitStatement(f, await f.successor.currentRoot())),
    ).to.not.be.reverted;

    const [, , , kernelSunsetAt] = await poolGuards(f.darkPool).exitState();
    await time.increaseTo(kernelSunsetAt);
    await f.darkPool.connect(f.admin).freezeKernel();
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .upgradeToAndCall(await impl.getAddress(), repoint),
    ).to.be.revertedWithCustomError(f.darkPool, "KernelUpgradesFrozen");
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await f.keystore.getAddress()),
    ).to.emit(f.darkPool, "KeystoreFailover");
  });
});
