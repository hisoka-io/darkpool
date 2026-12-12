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

/** A SeededKeystore continuing `predecessor` from `seedRoot`, on accept-all verifiers. */
async function deploySuccessor(
  predecessor: string,
  seedRoot: string,
): Promise<Keystore> {
  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  const stubAddr = await stub.getAddress();
  return (await (
    await ethers.getContractFactory("SeededKeystore")
  ).deploy(
    stubAddr,
    stubAddr,
    KEYSTORE_WINDOW,
    predecessor,
    seedRoot,
  )) as unknown as Keystore;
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
  const successor = await deploySuccessor(
    await switchable.getAddress(),
    b32(freshWord()),
  );
  return { ...f, switchable, successor, asset };
}

/** The default pool on a real keystore that has moved past its empty root, and a successor seeded at that root. */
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
  const successor = await deploySuccessor(
    await f.keystore.getAddress(),
    await f.keystore.currentRoot(),
  );
  return { ...f, switchable, successor, asset };
}

/** One more registration on the pool's keystore, so its root moves past the successor's seed. */
async function moveKeystore(f: Fixture): Promise<void> {
  await f.keystore.register("0x", [
    b32(2n),
    await f.keystore.currentRoot(),
    b32(freshWord()),
    b32(freshWord()),
    b32(freshWord()),
    b32(freshWord()),
  ]);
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
    // A root written after the successor's seed: the successor never holds it.
    await moveKeystore(f);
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
    await moveKeystore(f);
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
    const next = await deploySuccessor(
      successor,
      await f.successor.currentRoot(),
    );
    await expect(
      f.darkPool.connect(f.upgrader).failoverKeystore(await next.getAddress()),
    ).to.emit(f.darkPool, "KeystoreFailover");
  });

  it("accepts a standby whose seed the pool's keystore superseded less than a root window ago", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    const seed = await f.keystore.currentRoot();
    await moveKeystore(f);
    const supersededAt = await f.keystore.supersededAt(seed);
    await time.setNextBlockTimestamp(supersededAt + KEYSTORE_WINDOW - 1n);
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await f.successor.getAddress()),
    ).to.emit(f.darkPool, "KeystoreFailover");
    expect(await spendKeystore(f)).to.equal(await f.successor.getAddress());
  });

  it("refuses a stale standby at the root window's edge, and the refusal opens no closure", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    const seed = await f.keystore.currentRoot();
    await moveKeystore(f);
    const supersededAt = await f.keystore.supersededAt(seed);
    const before = await poolGuards(f.darkPool).exitState();
    await time.setNextBlockTimestamp(supersededAt + KEYSTORE_WINDOW);
    const successor = await f.successor.getAddress();
    await expect(f.darkPool.connect(f.upgrader).failoverKeystore(successor))
      .to.be.revertedWithCustomError(f.darkPool, "StandbyKeystoreStale")
      .withArgs(successor, seed);
    expect([...(await poolGuards(f.darkPool).exitState())]).to.deep.equal([
      ...before,
    ]);
    expect(await spendKeystore(f)).to.equal(await f.keystore.getAddress());
  });

  it("refuses a standby that is not seeded, or is seeded from a keystore other than the pool's", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    const stub = await (
      await ethers.getContractFactory("StubVerifier")
    ).deploy();
    const stubAddr = await stub.getAddress();
    const plain = await (
      await ethers.getContractFactory("Keystore")
    ).deploy(stubAddr, stubAddr, KEYSTORE_WINDOW);
    await expect(
      f.darkPool.connect(f.upgrader).failoverKeystore(await plain.getAddress()),
    )
      .to.be.revertedWithCustomError(f.darkPool, "StandbyKeystoreNotSeeded")
      .withArgs(await plain.getAddress());
    const elsewhere = await deploySuccessor(
      await plain.getAddress(),
      await plain.currentRoot(),
    );
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await elsewhere.getAddress()),
    )
      .to.be.revertedWithCustomError(
        f.darkPool,
        "StandbyKeystoreSeededElsewhere",
      )
      .withArgs(
        await elsewhere.getAddress(),
        await plain.getAddress(),
        await f.keystore.getAddress(),
      );
  });

  it("checks a second failover in a running episode against the pool's own keystore, not the running successor", async function () {
    const f = await loadFixture(movedKeystoreFixture);
    await f.darkPool
      .connect(f.upgrader)
      .failoverKeystore(await f.successor.getAddress());
    const [, , , , , closureEndsAt] = await poolGuards(f.darkPool).exitState();
    const fromSuccessor = await deploySuccessor(
      await f.successor.getAddress(),
      await f.successor.currentRoot(),
    );
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await fromSuccessor.getAddress()),
    ).to.be.revertedWithCustomError(
      f.darkPool,
      "StandbyKeystoreSeededElsewhere",
    );
    const replacement = await deploySuccessor(
      await f.keystore.getAddress(),
      await f.keystore.currentRoot(),
    );
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .failoverKeystore(await replacement.getAddress()),
    )
      .to.emit(f.darkPool, "KeystoreFailover")
      .withArgs(await replacement.getAddress(), closureEndsAt);
  });
});
