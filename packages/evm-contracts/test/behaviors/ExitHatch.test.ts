import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { ContractTransactionResponse } from "ethers";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import {
  DarkPool__factory,
  type DarkPool,
  type MockERC20,
} from "../../typechain-types";
import {
  NO_BOUND,
  b32,
  deployController,
  deployStubbedPool,
} from "../helpers/settlementFixtures";
import { COMPLIANCE_PK, writeVerifierSlot } from "../helpers/fixtures";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { HATCH, NEVER_PAUSED, SOFT_GATED } from "../helpers/pauseClasses";
import {
  assertPauseSignerSplit,
  type SafeOwnership,
} from "../../scripts/deploy";

const HOUR = 3600n;
const HARD_PAUSE = 72n * HOUR;
const COOLDOWN = 72n * HOUR;
const SUNSET = 730n * 24n * HOUR;
const GAS = { gasLimit: 3_000_000 };

type Pool = Awaited<ReturnType<typeof deployStubbedPool>>;

let seq = 0x5000n;
const next = (): bigint => ++seq;

async function deposit(
  f: Pool,
  value: bigint,
  token: MockERC20 = f.token,
): Promise<void> {
  const [cx, cy] = await f.darkPool.complianceKey();
  const pi = new Array<string>(13).fill(b32(0n));
  pi[0] = b32(cx);
  pi[1] = b32(cy);
  pi[2] = b32(next());
  pi[4] = b32(value);
  pi[5] = ethers.zeroPadValue(await token.getAddress(), 32);
  await (await f.darkPool.connect(f.admin).deposit("0x", pi)).wait();
}

async function withdrawInputs(
  f: Pool,
  value: bigint,
  token: MockERC20 = f.token,
): Promise<string[]> {
  const [cx, cy] = await f.darkPool.complianceKey();
  const pi = new Array<string>(17).fill(b32(0n));
  pi[0] = b32(value);
  pi[1] = ethers.zeroPadValue(f.user.address, 32);
  pi[3] = b32(cx);
  pi[4] = b32(cy);
  pi[5] = b32(next());
  pi[6] = await f.darkPool.getCurrentRoot();
  pi[7] = ethers.zeroPadValue(await token.getAddress(), 32);
  pi[8] = b32(next());
  return pi;
}

async function withdraw(
  f: Pool,
  value: bigint,
  token: MockERC20 = f.token,
  multisig = false,
): Promise<ContractTransactionResponse> {
  const pi = await withdrawInputs(f, value, token);
  return multisig
    ? f.darkPool.connect(f.user).withdrawMultisig("0x", pi, GAS)
    : f.darkPool.connect(f.user).withdraw("0x", pi, GAS);
}

async function postMemo(f: Pool, value: bigint): Promise<string> {
  const [ox, oy] = mulPointEscalar(Base8, 7n);
  const receipt = await (
    await f.darkPool
      .connect(f.admin)
      .publicTransfer(ox, oy, await f.token.getAddress(), value, 0n, next())
  ).wait();
  for (const log of receipt!.logs) {
    const parsed = f.darkPool.interface.parseLog(log);
    if (parsed?.name === "NewPublicMemo") return parsed.args.memoId as string;
  }
  throw new Error("publicTransfer emitted no NewPublicMemo");
}

async function claimMemo(
  f: Pool,
  memoId: string,
): Promise<ContractTransactionResponse> {
  const [cx, cy] = await f.darkPool.complianceKey();
  const pi = new Array<string>(13).fill(b32(0n));
  pi[0] = memoId;
  pi[1] = b32(cx);
  pi[2] = b32(cy);
  pi[4] = b32(next());
  return f.darkPool.connect(f.user).publicClaim("0x", pi, GAS);
}

async function exitState(f: Pool) {
  const [hardPausedUntil, nextHardPauseAt, pauseEpoch, kernelSunsetAt, frozen] =
    await f.darkPool.exitState();
  return {
    hardPausedUntil,
    nextHardPauseAt,
    pauseEpoch,
    kernelSunsetAt,
    frozen,
  };
}

async function poolBalance(f: Pool, token: MockERC20 = f.token) {
  return token.balanceOf(await f.darkPool.getAddress());
}

async function fundedPool(): Promise<Pool> {
  const f = await deployStubbedPool();
  await deposit(f, 1000n);
  return f;
}

describe("Exit hatch: soft pause never blocks withdraw", function () {
  it("withdraw and withdrawMultisig pay out under a soft pause", async function () {
    const f = await loadFixture(fundedPool);
    await f.darkPool.connect(f.pauser).pause();
    const before = await f.token.balanceOf(f.user.address);
    await expect(withdraw(f, 40n)).to.emit(f.darkPool, "Withdrawal");
    await expect(withdraw(f, 40n, f.token, true)).to.emit(
      f.darkPool,
      "Withdrawal",
    );
    expect(await f.token.balanceOf(f.user.address)).to.equal(before + 80n);
  });

  it("the soft pause still stops a deposit", async function () {
    const f = await loadFixture(fundedPool);
    await f.darkPool.connect(f.pauser).pause();
    await expect(deposit(f, 1n)).to.be.revertedWithCustomError(
      f.darkPool,
      "EnforcedPause",
    );
  });

  it("the pauser cannot unpause, hard pause, upgrade, set a verifier, rotate the key or freeze", async function () {
    const f = await loadFixture(fundedPool);
    const p = f.darkPool.connect(f.pauser);
    await p.pause();
    const [nx, ny] = mulPointEscalar(Base8, 5n);
    for (const call of [
      () => p.unpause(),
      () => p.hardPause(),
      () => p.liftHardPause(),
      () => p.freezeKernel(),
      () => p.setVerifier(0, f.stub),
      () => p.rotateComplianceKey(nx, ny),
      () => p.upgradeToAndCall(f.stub, "0x"),
    ]) {
      await expect(call()).to.be.revertedWithCustomError(
        f.darkPool,
        "AccessControlUnauthorizedAccount",
      );
    }
    await expect(withdraw(f, 1n)).to.emit(f.darkPool, "Withdrawal");
  });
});

describe("Exit hatch: hard pause shuts withdraw for at most 72 hours", function () {
  async function hardPaused() {
    const f = await fundedPool();
    await f.darkPool.connect(f.hardPauser).hardPause();
    return { f, s: await exitState(f) };
  }

  it("shuts both withdraw entrypoints, soft-pauses the rest, and announces the end", async function () {
    const { f, s } = await loadFixture(hardPaused);
    const now = BigInt(await time.latest());
    expect(s.hardPausedUntil).to.equal(now + HARD_PAUSE);
    expect(s.nextHardPauseAt).to.equal(now + HARD_PAUSE + COOLDOWN);
    expect(await f.darkPool.paused()).to.equal(true);
    for (const multisig of [false, true]) {
      await expect(withdraw(f, 1n, f.token, multisig))
        .to.be.revertedWithCustomError(f.darkPool, "HardPauseActive")
        .withArgs(s.hardPausedUntil);
    }
    expect(
      await f.darkPool.hatchRemaining(await f.token.getAddress()),
    ).to.equal(0n);
  });

  it("emits HardPaused(by, until)", async function () {
    const f = await loadFixture(fundedPool);
    const tx = await f.darkPool.connect(f.hardPauser).hardPause();
    const until =
      BigInt((await ethers.provider.getBlock("latest"))!.timestamp) +
      HARD_PAUSE;
    await expect(tx)
      .to.emit(f.darkPool, "HardPaused")
      .withArgs(f.hardPauser.address, until);
  });

  it("expires at exactly hardPausedUntil, with no action by anyone", async function () {
    const { f, s } = await loadFixture(hardPaused);
    await time.setNextBlockTimestamp(s.hardPausedUntil - 1n);
    await expect(withdraw(f, 1n)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await expect(withdraw(f, 1n)).to.emit(f.darkPool, "Withdrawal");
    expect(await f.darkPool.paused()).to.equal(false);
  });

  it("cannot be renewed back to back: refused while running and until the cooldown after it ends", async function () {
    const { f, s } = await loadFixture(hardPaused);
    const hp = f.darkPool.connect(f.hardPauser);
    await expect(hp.hardPause(GAS))
      .to.be.revertedWithCustomError(f.darkPool, "HardPauseCoolingDown")
      .withArgs(s.nextHardPauseAt);
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await expect(hp.hardPause(GAS)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseCoolingDown",
    );
    await time.setNextBlockTimestamp(s.nextHardPauseAt - 1n);
    await expect(hp.hardPause(GAS)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseCoolingDown",
    );
    await time.setNextBlockTimestamp(s.nextHardPauseAt);
    await expect(hp.hardPause(GAS)).to.emit(f.darkPool, "HardPaused");
  });

  it("an early lift reopens the hatch at once and restarts the cooldown from the lift", async function () {
    const { f } = await loadFixture(hardPaused);
    await time.increase(HOUR);
    const tx = await f.darkPool.connect(f.hardPauser).liftHardPause();
    await expect(tx)
      .to.emit(f.darkPool, "HardPauseLifted")
      .withArgs(f.hardPauser.address);
    const liftedAt = BigInt(
      (await ethers.provider.getBlock(tx.blockNumber!))!.timestamp,
    );
    const s = await exitState(f);
    expect(s.hardPausedUntil).to.equal(liftedAt);
    expect(s.nextHardPauseAt).to.equal(liftedAt + COOLDOWN);
    await expect(withdraw(f, 1n)).to.emit(f.darkPool, "Withdrawal");
    await time.setNextBlockTimestamp(liftedAt + COOLDOWN - 1n);
    await expect(
      f.darkPool.connect(f.hardPauser).hardPause(GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "HardPauseCoolingDown");
  });

  it("liftHardPause with no hard pause running reverts NotHardPaused", async function () {
    const f = await loadFixture(fundedPool);
    await expect(
      f.darkPool.connect(f.hardPauser).liftHardPause(),
    ).to.be.revertedWithCustomError(f.darkPool, "NotHardPaused");
  });

  it("a guardian soft pause cannot be lifted while the hard pause runs; it outlives it and lifts after", async function () {
    const f = await loadFixture(fundedPool);
    await f.darkPool.connect(f.pauser).pause();
    await f.darkPool.connect(f.hardPauser).hardPause();
    const s = await exitState(f);
    await expect(f.darkPool.connect(f.admin).unpause(GAS))
      .to.be.revertedWithCustomError(f.darkPool, "HardPauseActive")
      .withArgs(s.hardPausedUntil);
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await expect(deposit(f, 1n)).to.be.revertedWithCustomError(
      f.darkPool,
      "EnforcedPause",
    );
    await expect(f.darkPool.connect(f.admin).unpause(GAS)).to.emit(
      f.darkPool,
      "Unpaused",
    );
  });

  it("a hard pause started on an unpaused pool ends unpaused, at expiry or at an early lift, with no unpause", async function () {
    const { f, s } = await loadFixture(hardPaused);
    await expect(deposit(f, 1n)).to.be.revertedWithCustomError(
      f.darkPool,
      "EnforcedPause",
    );
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await deposit(f, 1n);
    expect(await f.darkPool.paused()).to.equal(false);
    expect(
      await f.darkPool.hatchRemaining(await f.token.getAddress()),
    ).to.equal(ethers.MaxUint256);
    await expect(
      f.darkPool.connect(f.admin).unpause(GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "ExpectedPause");

    await time.setNextBlockTimestamp(s.nextHardPauseAt);
    await f.darkPool.connect(f.hardPauser).hardPause(GAS);
    expect(await f.darkPool.paused()).to.equal(true);
    await f.darkPool.connect(f.hardPauser).liftHardPause(GAS);
    expect(await f.darkPool.paused()).to.equal(false);
    await deposit(f, 1n);
  });

  it("the guardian can adopt the soft pause during a hard pause, and it then outlives the hard pause", async function () {
    const { f, s } = await loadFixture(hardPaused);
    await expect(f.darkPool.connect(f.pauser).pause(GAS))
      .to.emit(f.darkPool, "Paused")
      .withArgs(f.pauser.address);
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await expect(deposit(f, 1n)).to.be.revertedWithCustomError(
      f.darkPool,
      "EnforcedPause",
    );
    await expect(withdraw(f, 1n)).to.emit(f.darkPool, "Withdrawal");
    await expect(
      f.darkPool.connect(f.pauser).pause(GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "EnforcedPause");
  });

  it("after a lapsed hard pause the guardian can soft pause again and the hatch meters a fresh episode", async function () {
    const { f, s } = await loadFixture(hardPaused);
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await f.darkPool.connect(f.pauser).pause(GAS);
    expect((await exitState(f)).pauseEpoch).to.equal(s.pauseEpoch + 1n);
    expect(await f.darkPool.paused()).to.equal(true);
    expect(
      await f.darkPool.hatchRemaining(await f.token.getAddress()),
    ).to.equal(100n);
  });

  it("the hard pauser cannot unpause, soft-lift, upgrade, set a verifier, grant a role or freeze", async function () {
    const { f } = await loadFixture(hardPaused);
    const hp = f.darkPool.connect(f.hardPauser);
    const pauserRole = await f.darkPool.PAUSER_ROLE();
    for (const call of [
      () => hp.unpause(),
      () => hp.pause(),
      () => hp.freezeKernel(),
      () => hp.setVerifier(0, f.stub),
      () => hp.grantRole(pauserRole, f.hardPauser.address),
      () => hp.upgradeToAndCall(f.stub, "0x"),
    ]) {
      await expect(call()).to.be.revertedWithCustomError(
        f.darkPool,
        "AccessControlUnauthorizedAccount",
      );
    }
  });

  it("no later grant gives one holder both pause levels", async function () {
    const f = await loadFixture(fundedPool);
    const admin = f.darkPool.connect(f.admin);
    const pauserRole = await f.darkPool.PAUSER_ROLE();
    const hardRole = await f.darkPool.HARD_PAUSER_ROLE();
    await expect(
      admin.grantRole(hardRole, f.pauser.address, GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "HardPauserIsPauser");
    await expect(
      admin.grantRole(pauserRole, f.hardPauser.address, GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "HardPauserIsPauser");
    await admin.grantRole(pauserRole, f.user.address, GAS);
    expect(await f.darkPool.hasRole(pauserRole, f.user.address)).to.equal(true);
  });

  it("the guardian cannot hard pause", async function () {
    const f = await loadFixture(fundedPool);
    await expect(f.darkPool.connect(f.pauser).hardPause())
      .to.be.revertedWithCustomError(
        f.darkPool,
        "AccessControlUnauthorizedAccount",
      )
      .withArgs(f.pauser.address, await f.darkPool.HARD_PAUSER_ROLE());
  });

  it("initialize refuses a hard pauser that is zero or the pauser itself", async function () {
    const [admin, pauser, upgrader] = await ethers.getSigners();
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const stub = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    const factory = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
    });
    for (const [hardPauser, error] of [
      [pauser.address, "HardPauserIsPauser"],
      [ethers.ZeroAddress, "ZeroHardPauser"],
    ] as const) {
      let message = "";
      try {
        await upgrades.deployProxy(
          factory,
          [
            [
              ...Array<string>(10).fill(stub),
              COMPLIANCE_PK[0],
              COMPLIANCE_PK[1],
              0,
              admin.address,
              pauser.address,
              upgrader.address,
              upgrader.address,
              hardPauser,
            ],
          ],
          { kind: "uups", unsafeAllow: ["external-library-linking"] },
        );
      } catch (e) {
        message = e instanceof Error ? e.message : String(e);
      }
      expect(message, error).to.contain(error);
    }
  });

  it("property: over 40 adversarial hard-pause attempts the hatch never stays shut 72 h in a row", async function () {
    const f = await loadFixture(fundedPool);
    const hp = f.darkPool.connect(f.hardPauser);
    let rng = 0x2545f4914f6cdd1dn;
    const rand = (n: bigint): bigint => {
      rng = (rng * 6364136223846793005n + 1442695040888963407n) % 2n ** 64n;
      return rng % n;
    };
    let shutSince: bigint | null = null;
    let openSince: bigint | null = null;
    let longestShut = 0n;
    let shortestOpen = 2n ** 64n;
    let started = 0;
    for (let i = 0; i < 40; i++) {
      await time.increase(1n + rand(80n * HOUR));
      const now = BigInt(await time.latest()) + 1n;
      await time.setNextBlockTimestamp(now);
      const { hardPausedUntil } = await exitState(f);
      if (shutSince !== null && now >= hardPausedUntil) {
        longestShut = [longestShut, hardPausedUntil - shutSince].reduce(
          (a, b) => (a > b ? a : b),
        );
        openSince = hardPausedUntil;
        shutSince = null;
      }
      const action = rand(3n);
      if (action === 2n && shutSince !== null) {
        await hp.liftHardPause(GAS);
        longestShut = [longestShut, now - shutSince].reduce((a, b) =>
          a > b ? a : b,
        );
        openSince = now;
        shutSince = null;
        continue;
      }
      try {
        await hp.hardPause(GAS);
        expect(
          shutSince,
          "a hard pause started while one was running",
        ).to.equal(null);
        expect((await exitState(f)).hardPausedUntil - now).to.equal(HARD_PAUSE);
        if (openSince !== null)
          shortestOpen = [shortestOpen, now - openSince].reduce((a, b) =>
            a < b ? a : b,
          );
        shutSince = now;
        started++;
      } catch {
        const s = await exitState(f);
        expect(
          now < s.nextHardPauseAt,
          "refused outside its cooldown",
        ).to.equal(true);
      }
    }
    expect(started, "hard pauses that started").to.be.greaterThan(3);
    expect(longestShut <= HARD_PAUSE, `longest shut ${longestShut}s`).to.equal(
      true,
    );
    expect(
      shortestOpen === 2n ** 64n || shortestOpen >= COOLDOWN,
      `shortest open gap between hard pauses ${shortestOpen}s`,
    ).to.equal(true);
  });
});

describe("Exit hatch: outflow cap under a soft pause", function () {
  async function softPaused() {
    const f = await fundedPool();
    await f.darkPool.connect(f.pauser).pause();
    return f;
  }

  it("releases at most 10% of the episode's opening balance per hour, per asset", async function () {
    const f = await loadFixture(softPaused);
    const asset = await f.token.getAddress();
    await time.setNextBlockTimestamp(
      (BigInt(await time.latest()) / HOUR + 1n) * HOUR + 10n,
    );
    await expect(withdraw(f, 60n)).to.emit(f.darkPool, "Withdrawal");
    expect(await f.darkPool.hatchRemaining(asset)).to.equal(40n);
    await expect(withdraw(f, 40n)).to.emit(f.darkPool, "Withdrawal");
    const windowEnd = (BigInt(await time.latest()) / HOUR + 1n) * HOUR;
    await expect(withdraw(f, 1n))
      .to.be.revertedWithCustomError(f.darkPool, "HatchOutflowCapped")
      .withArgs(asset, 0n, windowEnd);
    await time.setNextBlockTimestamp(windowEnd);
    await expect(withdraw(f, 100n)).to.emit(f.darkPool, "Withdrawal");
  });

  it("caps each asset on its own balance", async function () {
    const f = await loadFixture(fundedPool);
    const other = (await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Other", "OTH", 18)) as unknown as MockERC20;
    await other.mint(f.admin.address, 10n ** 24n);
    await other.approve(await f.darkPool.getAddress(), 10n ** 24n);
    await deposit(f, 50_000n, other);
    await f.darkPool.connect(f.pauser).pause();
    await time.setNextBlockTimestamp(
      (BigInt(await time.latest()) / HOUR + 1n) * HOUR + 10n,
    );
    await expect(withdraw(f, 5_000n, other)).to.emit(f.darkPool, "Withdrawal");
    await expect(withdraw(f, 100n)).to.emit(f.darkPool, "Withdrawal");
    await expect(withdraw(f, 1n, other)).to.be.revertedWithCustomError(
      f.darkPool,
      "HatchOutflowCapped",
    );
  });

  it("the whole pool can leave within 10 windows", async function () {
    const f = await loadFixture(softPaused);
    for (let w = 0; w < 10; w++) {
      await time.setNextBlockTimestamp(
        (BigInt(await time.latest()) / HOUR + 1n) * HOUR,
      );
      await expect(withdraw(f, 100n)).to.emit(f.darkPool, "Withdrawal");
    }
    expect(await poolBalance(f)).to.equal(0n);
  });

  it("a new pause episode snapshots a fresh opening balance", async function () {
    const f = await loadFixture(softPaused);
    await time.setNextBlockTimestamp(
      (BigInt(await time.latest()) / HOUR + 1n) * HOUR + 10n,
    );
    await withdraw(f, 100n);
    const epoch = (await exitState(f)).pauseEpoch;
    await f.darkPool.connect(f.admin).unpause();
    await deposit(f, 9_100n);
    await f.darkPool.connect(f.pauser).pause();
    expect((await exitState(f)).pauseEpoch).to.equal(epoch + 1n);
    expect(
      await f.darkPool.hatchRemaining(await f.token.getAddress()),
    ).to.equal(1_000n);
    await expect(withdraw(f, 1_000n)).to.emit(f.darkPool, "Withdrawal");
  });

  it("a balance too small for a nonzero share releases in full", async function () {
    const f = await deployStubbedPool();
    await deposit(f, 9n);
    await f.darkPool.connect(f.pauser).pause();
    await expect(withdraw(f, 9n)).to.emit(f.darkPool, "Withdrawal");
  });

  it("no cap applies while the pool is not paused, and a zero-value withdraw is never metered", async function () {
    const f = await loadFixture(fundedPool);
    expect(
      await f.darkPool.hatchRemaining(await f.token.getAddress()),
    ).to.equal(ethers.MaxUint256);
    await expect(withdraw(f, 1000n)).to.emit(f.darkPool, "Withdrawal");
    await f.darkPool.connect(f.pauser).pause();
    await expect(withdraw(f, 0n)).to.emit(f.darkPool, "Withdrawal");
  });
});

describe("Exit hatch: public-memo escrow is never held past a hard pause", function () {
  async function memoPosted() {
    const f = await fundedPool();
    const memoId = await postMemo(f, 500n);
    return { f, memoId };
  }

  it("under a soft pause that never lifts, the memo is claimed and its value withdrawn", async function () {
    const { f, memoId } = await loadFixture(memoPosted);
    await f.darkPool.connect(f.pauser).pause();
    await time.increase(30n * 24n * HOUR);
    await expect(claimMemo(f, memoId)).to.emit(f.darkPool, "PublicMemoSpent");
    const before = await f.token.balanceOf(f.user.address);
    await expect(withdraw(f, 150n)).to.emit(f.darkPool, "Withdrawal");
    expect(await f.token.balanceOf(f.user.address)).to.equal(before + 150n);
    expect(await f.darkPool.paused()).to.equal(true);
  });

  it("a hard pause shuts the claim and it reopens at hardPausedUntil", async function () {
    const { f, memoId } = await loadFixture(memoPosted);
    await f.darkPool.connect(f.pauser).pause();
    await f.darkPool.connect(f.hardPauser).hardPause();
    const s = await exitState(f);
    await time.setNextBlockTimestamp(s.hardPausedUntil - 1n);
    await expect(claimMemo(f, memoId))
      .to.be.revertedWithCustomError(f.darkPool, "HardPauseActive")
      .withArgs(s.hardPausedUntil);
    await time.setNextBlockTimestamp(s.hardPausedUntil);
    await expect(claimMemo(f, memoId)).to.emit(f.darkPool, "PublicMemoSpent");
  });

  it("posting a new memo stays soft-gated", async function () {
    const f = await loadFixture(fundedPool);
    await f.darkPool.connect(f.pauser).pause();
    await expect(postMemo(f, 1n)).to.be.revertedWithCustomError(
      f.darkPool,
      "EnforcedPause",
    );
  });
});

describe("Kernel freeze switch", function () {
  it("is refused before kernelSunsetAt = initialize + 730 days, and to anyone but DEFAULT_ADMIN", async function () {
    const f = await loadFixture(fundedPool);
    const s = await exitState(f);
    const created = (await ethers.provider.getBlock(
      (await f.darkPool.deploymentTransaction()!.wait())!.blockNumber,
    ))!.timestamp;
    expect(s.kernelSunsetAt).to.equal(BigInt(created) + SUNSET);
    await time.setNextBlockTimestamp(s.kernelSunsetAt - 1n);
    await expect(f.darkPool.connect(f.admin).freezeKernel(GAS))
      .to.be.revertedWithCustomError(f.darkPool, "KernelSunsetNotReached")
      .withArgs(s.kernelSunsetAt);
    await time.setNextBlockTimestamp(s.kernelSunsetAt);
    for (const who of [f.upgrader, f.pauser, f.hardPauser, f.user]) {
      await expect(
        f.darkPool.connect(who).freezeKernel(GAS),
      ).to.be.revertedWithCustomError(
        f.darkPool,
        "AccessControlUnauthorizedAccount",
      );
    }
    await expect(f.darkPool.connect(f.admin).freezeKernel(GAS))
      .to.emit(f.darkPool, "KernelFrozen")
      .withArgs(f.admin.address);
    expect((await exitState(f)).frozen).to.equal(true);
  });

  it("after the freeze no upgrade is authorized, while verifier governance and the hatch carry on", async function () {
    const f = await loadFixture(fundedPool);
    await time.increase(SUNSET);
    await f.darkPool.connect(f.admin).freezeKernel();
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const v2 = await (
      await ethers.getContractFactory("DarkPoolV2Mock", {
        libraries: await deployDarkPoolLibraries(await pos.getAddress()),
      })
    ).deploy();
    await expect(
      f.darkPool
        .connect(f.upgrader)
        .upgradeToAndCall(await v2.getAddress(), "0x"),
    ).to.be.revertedWithCustomError(f.darkPool, "KernelUpgradesFrozen");
    await expect(
      f.darkPool.connect(f.admin).freezeKernel(),
    ).to.be.revertedWithCustomError(f.darkPool, "KernelUpgradesFrozen");
    await expect(
      writeVerifierSlot(f.darkPool, f.upgrader, 1, await f.stub.getAddress()),
    ).to.emit(f.darkPool, "VerifierUpdated");
    await expect(withdraw(f, 10n)).to.emit(f.darkPool, "Withdrawal");
  });

  it("a proxy upgraded in place from DarkPoolV1 has no sunset and no hard pauser, so it can never freeze", async function () {
    const [admin, pauser, upgrader, user, hardPauser] =
      await ethers.getSigners();
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const libraries = { Poseidon2: await pos.getAddress() };
    const stub = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    const v1 = await upgrades.deployProxy(
      await ethers.getContractFactory("DarkPoolV1", { libraries }),
      [
        [
          ...Array<string>(6).fill(stub),
          COMPLIANCE_PK[0],
          COMPLIANCE_PK[1],
          0,
          admin.address,
          pauser.address,
          upgrader.address,
        ],
      ],
      { kind: "uups", unsafeAllow: ["external-library-linking"] },
    );
    const pool = DarkPool__factory.connect(
      await (
        await upgrades.upgradeProxy(
          v1,
          await ethers.getContractFactory("DarkPool", {
            libraries: await deployDarkPoolLibraries(libraries.Poseidon2),
            signer: upgrader,
          }),
          { kind: "uups", unsafeAllow: ["external-library-linking"] },
        )
      ).getAddress(),
      admin,
    );
    const [, , , kernelSunsetAt] = await pool.exitState();
    expect(kernelSunsetAt).to.equal(0n);
    await time.increase(SUNSET);
    await expect(pool.freezeKernel(GAS))
      .to.be.revertedWithCustomError(pool, "KernelSunsetNotReached")
      .withArgs(0n);
    const hardRole = await pool.HARD_PAUSER_ROLE();
    for (const who of [admin, pauser, upgrader, user, hardPauser]) {
      expect(await pool.hasRole(hardRole, who.address)).to.equal(false);
      await expect(
        pool.connect(who).hardPause(GAS),
      ).to.be.revertedWithCustomError(pool, "AccessControlUnauthorizedAccount");
    }
  });
});

describe("Privileged powers: each is held by one role, moves no balance, and leaves the hatch open within 72 h", function () {
  type RoleName = "PAUSER" | "HARD_PAUSER" | "UPGRADER" | "ADMIN";
  interface Ctx extends Pool {
    controller: string;
  }
  interface Power {
    fn: string;
    role: RoleName;
    setup?: (f: Ctx) => Promise<unknown>;
    send: (pool: DarkPool, f: Ctx) => Promise<ContractTransactionResponse>;
  }
  const register = async (f: Ctx) =>
    f.darkPool
      .connect(f.upgrader)
      .registerSettlementModule(
        f.controller,
        await f.stub.getAddress(),
        1,
        1,
        0,
        NO_BOUND,
        NO_BOUND,
      );
  const [nx, ny] = mulPointEscalar(Base8, 5n);
  const POWERS: Power[] = [
    { fn: "pause", role: "PAUSER", send: (p) => p.pause(GAS) },
    {
      fn: "unpause",
      role: "ADMIN",
      setup: (f) => f.darkPool.connect(f.pauser).pause(),
      send: (p) => p.unpause(GAS),
    },
    { fn: "hardPause", role: "HARD_PAUSER", send: (p) => p.hardPause(GAS) },
    {
      fn: "liftHardPause",
      role: "HARD_PAUSER",
      setup: (f) => f.darkPool.connect(f.hardPauser).hardPause(),
      send: (p) => p.liftHardPause(GAS),
    },
    {
      fn: "freezeKernel",
      role: "ADMIN",
      setup: () => time.increase(SUNSET),
      send: (p) => p.freezeKernel(GAS),
    },
    {
      fn: "setVerifier",
      role: "UPGRADER",
      send: async (p, f) => p.setVerifier(0, await f.stub.getAddress(), GAS),
    },
    {
      fn: "registerSettlementModule",
      role: "UPGRADER",
      send: async (p, f) =>
        p.registerSettlementModule(
          f.controller,
          await f.stub.getAddress(),
          1,
          1,
          0,
          NO_BOUND,
          NO_BOUND,
          GAS,
        ),
    },
    {
      fn: "setModuleVerifier",
      role: "UPGRADER",
      setup: register,
      send: async (p, f) =>
        p.setModuleVerifier(f.controller, await f.stub.getAddress(), GAS),
    },
    {
      fn: "disableModule",
      role: "PAUSER",
      setup: register,
      send: async (p, f) => p.disableModule(f.controller, GAS),
    },
    {
      fn: "enableModule",
      role: "ADMIN",
      setup: async (f) => {
        await register(f);
        await f.darkPool.connect(f.pauser).disableModule(f.controller);
      },
      send: async (p, f) => p.enableModule(f.controller, GAS),
    },
    {
      fn: "rotateComplianceKey",
      role: "UPGRADER",
      send: (p) => p.rotateComplianceKey(nx, ny, GAS),
    },
    {
      fn: "revokePreviousComplianceKey",
      role: "PAUSER",
      setup: (f) => f.darkPool.connect(f.upgrader).rotateComplianceKey(nx, ny),
      send: (p) => p.revokePreviousComplianceKey(GAS),
    },
    {
      fn: "setAssetPolicy",
      role: "UPGRADER",
      send: async (p) => {
        const refuseAll = await (
          await ethers.getContractFactory("RevertingAssetPolicy")
        ).deploy();
        return p.setAssetPolicy(await refuseAll.getAddress(), GAS);
      },
    },
    {
      fn: "upgradeToAndCall",
      role: "UPGRADER",
      send: async (p) => {
        const pos = await (
          await ethers.getContractFactory("Poseidon2")
        ).deploy();
        const v2 = await (
          await ethers.getContractFactory("DarkPoolV2Mock", {
            libraries: await deployDarkPoolLibraries(await pos.getAddress()),
          })
        ).deploy();
        return p.upgradeToAndCall(await v2.getAddress(), "0x", GAS);
      },
    },
    {
      fn: "grantRole",
      role: "ADMIN",
      send: async (p, f) =>
        p.grantRole(await p.PAUSER_ROLE(), f.user.address, GAS),
    },
    {
      fn: "revokeRole",
      role: "ADMIN",
      send: async (p, f) =>
        p.revokeRole(await p.PAUSER_ROLE(), f.pauser.address, GAS),
    },
  ];

  const holder = (f: Ctx, role: RoleName): HardhatEthersSigner =>
    ({
      PAUSER: f.pauser,
      HARD_PAUSER: f.hardPauser,
      UPGRADER: f.upgrader,
      ADMIN: f.admin,
    })[role];

  it("the privileged surface is exactly this list (a new power fails here until reviewed)", function () {
    const iface = new ethers.Interface(DarkPool__factory.abi);
    const declared: string[] = [];
    iface.forEachFunction((fn) => {
      if (fn.stateMutability === "view" || fn.stateMutability === "pure")
        return;
      if ((SOFT_GATED as readonly string[]).includes(fn.name)) return;
      if ((HATCH as readonly string[]).includes(fn.name)) return;
      if (NEVER_PAUSED.includes(fn.name)) return;
      declared.push(fn.name);
    });
    const inherited = [
      "acceptDefaultAdminTransfer",
      "beginDefaultAdminTransfer",
      "cancelDefaultAdminTransfer",
      "changeDefaultAdminDelay",
      "initialize",
      "initializeLazy",
      "renounceRole",
      "rollbackDefaultAdminDelay",
    ];
    expect(declared.sort()).to.deep.equal(
      [...POWERS.map((p) => p.fn), ...inherited].sort(),
    );
  });

  for (const power of POWERS) {
    it(`${power.fn}: only ${power.role} may call it; 72 h later withdraw and memo claim still pay out`, async function () {
      const pool = await loadFixture(fundedPool);
      const f: Ctx = {
        ...pool,
        controller: await (await deployController(pool.darkPool)).getAddress(),
      };
      const memoId = await postMemo(f, 5n);
      if (power.setup) await power.setup(f);
      for (const other of [
        f.pauser,
        f.hardPauser,
        f.upgrader,
        f.admin,
        f.user,
      ]) {
        if (other === holder(f, power.role)) continue;
        await expect(
          power.send(f.darkPool.connect(other), f),
          `${power.fn} by ${other.address}`,
        ).to.be.reverted;
      }
      const before = await poolBalance(f);
      await (
        await power.send(f.darkPool.connect(holder(f, power.role)), f)
      ).wait();
      expect(await poolBalance(f), "pool balance after the power").to.equal(
        before,
      );
      await time.increase(HARD_PAUSE);
      const userBefore = await f.token.balanceOf(f.user.address);
      await (await withdraw(f, 10n)).wait();
      expect(await f.token.balanceOf(f.user.address)).to.equal(
        userBefore + 10n,
      );
      expect(await poolBalance(f)).to.equal(before - 10n);
      await expect(claimMemo(f, memoId)).to.emit(f.darkPool, "PublicMemoSpent");
    });
  }

  it("the instant powers stacked (pause, every module disabled, hard pause) still leave the hatch open at 72 h", async function () {
    const pool = await loadFixture(fundedPool);
    const controller = await (
      await deployController(pool.darkPool)
    ).getAddress();
    const f: Ctx = { ...pool, controller };
    const memoId = await postMemo(f, 5n);
    await register(f);
    await f.darkPool.connect(f.pauser).pause();
    await f.darkPool.connect(f.pauser).disableModule(controller);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await expect(
      f.darkPool.connect(f.pauser).pause(GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "EnforcedPause");
    await expect(
      f.darkPool.connect(f.hardPauser).hardPause(GAS),
    ).to.be.revertedWithCustomError(f.darkPool, "HardPauseCoolingDown");
    await time.increase(HARD_PAUSE);
    await expect(withdraw(f, 10n)).to.emit(f.darkPool, "Withdrawal");
    await expect(claimMemo(f, memoId)).to.emit(f.darkPool, "PublicMemoSpent");
  });
});

describe("Pause classes: every entrypoint behaves as its class says (extend pauseClasses.ts)", function () {
  async function revertName(
    pool: DarkPool,
    name: string,
  ): Promise<string | null> {
    const fn = new ethers.Interface(DarkPool__factory.abi).getFunction(name);
    if (fn === null) throw new Error(`${name} is not in the DarkPool ABI`);
    const args = fn.inputs.map((input) => {
      if (input.type === "bytes") return "0x";
      if (input.type.endsWith("[]")) return [];
      if (input.type === "address") return ethers.ZeroAddress;
      if (input.type === "bool") return false;
      if (input.type.startsWith("bytes")) return ethers.ZeroHash;
      return 0;
    });
    try {
      await pool.getFunction(name).staticCall(...args);
      return null;
    } catch (e) {
      const data = (e as { data?: string }).data;
      if (typeof data !== "string" || data === "0x") return "(no data)";
      return pool.interface.parseError(data)?.name ?? data.slice(0, 10);
    }
  }

  it("every public non-governance entrypoint is classified", function () {
    const iface = new ethers.Interface(DarkPool__factory.abi);
    const roleGated = new Set([
      "acceptDefaultAdminTransfer",
      "beginDefaultAdminTransfer",
      "cancelDefaultAdminTransfer",
      "changeDefaultAdminDelay",
      "disableModule",
      "enableModule",
      "freezeKernel",
      "grantRole",
      "hardPause",
      "initialize",
      "initializeLazy",
      "liftHardPause",
      "pause",
      "registerSettlementModule",
      "renounceRole",
      "revokePreviousComplianceKey",
      "revokeRole",
      "rollbackDefaultAdminDelay",
      "rotateComplianceKey",
      "setAssetPolicy",
      "setModuleVerifier",
      "setVerifier",
      "unpause",
      "upgradeToAndCall",
    ]);
    const entrypoints: string[] = [];
    iface.forEachFunction((fn) => {
      if (fn.stateMutability === "view" || fn.stateMutability === "pure")
        return;
      if (!roleGated.has(fn.name)) entrypoints.push(fn.name);
    });
    expect(entrypoints.sort()).to.deep.equal(
      [...SOFT_GATED, ...HATCH, ...NEVER_PAUSED].sort(),
    );
  });

  it("soft pause: SOFT_GATED reverts EnforcedPause; HATCH and NEVER_PAUSED pass the pause checks", async function () {
    const f = await loadFixture(fundedPool);
    await f.darkPool.connect(f.pauser).pause();
    const pool = f.darkPool.connect(f.user);
    for (const name of SOFT_GATED) {
      expect(await revertName(pool, name), name).to.equal("EnforcedPause");
    }
    for (const name of [...HATCH, ...NEVER_PAUSED]) {
      expect(await revertName(pool, name), name).to.not.be.oneOf([
        "EnforcedPause",
        "HardPauseActive",
      ]);
    }
  });

  it("hard pause: HATCH reverts HardPauseActive; NEVER_PAUSED still passes", async function () {
    const f = await loadFixture(fundedPool);
    await f.darkPool.connect(f.hardPauser).hardPause();
    const pool = f.darkPool.connect(f.user);
    for (const name of HATCH) {
      expect(await revertName(pool, name), name).to.equal("HardPauseActive");
    }
    for (const name of NEVER_PAUSED) {
      expect(await revertName(pool, name), name).to.not.be.oneOf([
        "EnforcedPause",
        "HardPauseActive",
      ]);
    }
  });
});

describe("Deploy rule: the security council's exit switches need more signatures than the soft pause", function () {
  const safe = (label: string, threshold: bigint): SafeOwnership => ({
    label,
    address: ethers.Wallet.createRandom().address,
    owners: Array.from(
      { length: 5 },
      () => ethers.Wallet.createRandom().address,
    ),
    threshold,
  });

  it("refuses an equal or lower council threshold off the test chains", function () {
    for (const threshold of [1n, 2n]) {
      expect(() =>
        assertPauseSignerSplit(
          1n,
          safe("SECURITY_COUNCIL_SAFE", threshold),
          safe("GUARDIAN_SAFE", 2n),
        ),
      ).to.throw("must need more signatures than GUARDIAN_SAFE");
    }
    expect(
      assertPauseSignerSplit(
        1n,
        safe("SECURITY_COUNCIL_SAFE", 3n),
        safe("GUARDIAN_SAFE", 2n),
      ),
    ).to.equal(true);
  });

  it("only reports the missing split on a test chain", function () {
    expect(
      assertPauseSignerSplit(
        31337n,
        safe("SECURITY_COUNCIL_SAFE", 2n),
        safe("GUARDIAN_SAFE", 2n),
      ),
    ).to.equal(false);
  });
});
