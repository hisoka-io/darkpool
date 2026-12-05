import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type { BundleExecutor } from "../../typechain-types";
import {
  deployStubbedPool,
  type StubbedPool,
} from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  b32,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";

// The pool runs accept-all verifiers here: the recipient's affirmation, not a proof, decides each pull.

const WITHDRAW = 40n;

async function deployRecipientsFixture() {
  const f = await deployStubbedPool();
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, 10_000n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  // Holds no acceptWithdraw and no fallback, so the pool's callback finds nothing to call.
  const silent = await (await ethers.getContractFactory("MockTarget")).deploy();
  const wrongMagic = await (
    await ethers.getContractFactory("WrongMagicRecipient")
  ).deploy();
  const rejecting = await (
    await ethers.getContractFactory("RejectingRecipient")
  ).deploy();
  return {
    ...f,
    silent,
    wrongMagic,
    rejecting,
    asset: assetId(token, (await ethers.provider.getNetwork()).chainId),
  };
}

type Fixture = StubbedPool &
  Awaited<ReturnType<typeof deployRecipientsFixture>>;

async function withdrawTo(f: Fixture, recipient: string): Promise<string[]> {
  return spendStatement(
    CIRCUIT.WITHDRAW,
    await currentSpendWords(f.darkPool, f.keystore),
    { recipient, value: WITHDRAW, asset: f.asset, intent: ethers.ZeroHash },
  );
}

const exit = (f: Fixture, pi: string[]) =>
  f.darkPool.connect(f.user).withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash);

describe("Adversarial: contract recipients must affirm their own withdraw", function () {
  it("refuses a recipient that does not implement the interface", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const silent = await f.silent.getAddress();
    const pi = await withdrawTo(f, silent);
    await expect(exit(f, pi))
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(silent);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
    expect(await f.token.balanceOf(silent)).to.equal(0n);
  });

  it("refuses a recipient that answers with the wrong magic value", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const wrongMagic = await f.wrongMagic.getAddress();
    const pi = await withdrawTo(f, wrongMagic);
    await expect(exit(f, pi))
      .to.be.revertedWithCustomError(f.darkPool, "RecipientRejectedWithdraw")
      .withArgs(wrongMagic);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
    expect(await f.token.balanceOf(wrongMagic)).to.equal(0n);
  });

  it("refuses a recipient that reverts the affirmation", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const rejecting = await f.rejecting.getAddress();
    const pi = await withdrawTo(f, rejecting);
    await expect(exit(f, pi))
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(rejecting);
    expect(await f.darkPool.isNullifierSpent(pi[8])).to.equal(false);
  });

  it("pays an EOA recipient without asking anything", async function () {
    const f = await loadFixture(deployRecipientsFixture);
    const recipient = ethers.Wallet.createRandom().address;
    await exit(f, await withdrawTo(f, recipient));
    expect(await f.token.balanceOf(recipient)).to.equal(WITHDRAW);
  });
});

describe("Adversarial: BundleExecutor affirmation window", function () {
  async function deployProbeFixture() {
    const probe = await (
      await ethers.getContractFactory("PullProbeDarkPool")
    ).deploy();
    const executor = (await (
      await ethers.getContractFactory("BundleExecutor")
    ).deploy(await probe.getAddress())) as unknown as BundleExecutor;
    const token = await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Probe", "PRB", 18);
    return { probe, executor, token };
  }

  async function pullArgs(
    executor: BundleExecutor,
    token: Awaited<ReturnType<typeof deployProbeFixture>>["token"],
  ) {
    const deadline = BigInt((await time.latest()) + 3600);
    const tokenAddr = await token.getAddress();
    const intent = await executor.intentHashOf([], deadline, [tokenAddr], []);
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const publicInputs: string[] = Array(18).fill(ethers.ZeroHash);
    publicInputs[6] = ethers.zeroPadValue(await executor.getAddress(), 32);
    publicInputs[10] = b32(assetId(tokenAddr, chainId));
    return { deadline, intent, publicInputs, tokenAddr };
  }

  it("affirms the pull its own execute opened", async function () {
    const { probe, executor, token } = await loadFixture(deployProbeFixture);
    const { deadline, intent, publicInputs, tokenAddr } = await pullArgs(
      executor,
      token,
    );
    await probe.setProbe(ethers.ZeroHash, intent);
    await expect(
      executor.execute(
        "0x",
        publicInputs,
        OPEN_CONTEXT,
        [],
        deadline,
        [tokenAddr],
        [],
      ),
    ).to.emit(executor, "BundleExecuted");
  });

  it("refuses a second pull raised inside that window on intent mismatch", async function () {
    const { probe, executor, token } = await loadFixture(deployProbeFixture);
    const { deadline, intent, publicInputs, tokenAddr } = await pullArgs(
      executor,
      token,
    );
    await probe.setProbe(ethers.ZeroHash, intent + 1n);
    await expect(
      executor.execute(
        "0x",
        publicInputs,
        OPEN_CONTEXT,
        [],
        deadline,
        [tokenAddr],
        [],
      ),
    ).to.be.revertedWithCustomError(executor, "IntentMismatch");
  });

  it("refuses an affirmation asked for outside any pull", async function () {
    const { executor } = await loadFixture(deployProbeFixture);
    await expect(
      executor.acceptWithdraw(ethers.ZeroHash, 0n),
    ).to.be.revertedWithCustomError(executor, "NotTheDarkPool");
  });
});
