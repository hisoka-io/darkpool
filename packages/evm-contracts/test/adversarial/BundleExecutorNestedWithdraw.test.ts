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

// The pool runs accept-all verifiers here: the screen and the affirmation, not a proof, are what stop each bundle.

const ZERO = ethers.ZeroAddress;

async function deployExecutorFixture() {
  const f = await deployStubbedPool();
  const signers = await ethers.getSigners();
  const executor = (await (
    await ethers.getContractFactory("BundleExecutor")
  ).deploy(await f.darkPool.getAddress())) as unknown as BundleExecutor;
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, 10_000n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  return {
    ...f,
    executor,
    asset: assetId(token, (await ethers.provider.getNetwork()).chainId),
    victim: signers[5],
    attacker: signers[6],
  };
}

type Fixture = StubbedPool & Awaited<ReturnType<typeof deployExecutorFixture>>;

/** A withdraw statement paying `value` to the executor, bound to the bundle `intent`. */
async function withdrawToExecutor(
  f: Fixture,
  value: bigint,
  intent: bigint,
): Promise<string[]> {
  return spendStatement(
    CIRCUIT.WITHDRAW,
    await currentSpendWords(f.darkPool, f.keystore),
    {
      recipient: await f.executor.getAddress(),
      value,
      asset: f.asset,
      intent: b32(intent),
    },
  );
}

const call = (target: string, data: string, gasLimit = 200_000n) => ({
  target,
  data,
  value: 0n,
  requireSuccess: true,
  approveToken: ZERO,
  approveAmount: 0n,
  gasLimit,
  returnDataLimit: 256n,
});

describe("Adversarial: BundleExecutor nested-withdraw confused deputy", function () {
  it("refuses a bound call that re-enters DarkPool.withdraw with a victim's note", async function () {
    const f = await loadFixture(deployExecutorFixture);
    const { darkPool, token, executor, victim, attacker } = f;
    const tokenAddr = await token.getAddress();
    const VICTIM_VALUE = 1000n;
    const DUST = 1n;
    const deadline = BigInt((await time.latest()) + 3600);
    const tracked = [tokenAddr];

    const victimCalls = [
      call(
        tokenAddr,
        token.interface.encodeFunctionData("transfer", [
          victim.address,
          VICTIM_VALUE,
        ]),
      ),
    ];
    const victimIntent = await executor.intentHashOf(
      victimCalls,
      deadline,
      tracked,
      [victim.address],
    );
    const victimPi = await withdrawToExecutor(f, VICTIM_VALUE, victimIntent);

    // Bound call 0 re-enters the pool with the victim's unmodified statement, so nothing upstream of the screen
    // refuses it on its contents.
    const attackerCalls = [
      call(
        await darkPool.getAddress(),
        darkPool.interface.encodeFunctionData("withdraw", [
          "0x",
          victimPi,
          OPEN_CONTEXT,
          b32(victimIntent),
        ]),
        3_000_000n,
      ),
      call(
        tokenAddr,
        token.interface.encodeFunctionData("transfer", [
          attacker.address,
          VICTIM_VALUE + DUST,
        ]),
      ),
    ];
    const attackerIntent = await executor.intentHashOf(
      attackerCalls,
      deadline,
      tracked,
      [attacker.address],
    );
    const attackerPi = await withdrawToExecutor(f, DUST, attackerIntent);
    const attackerBefore = await token.balanceOf(attacker.address);

    await expect(
      executor
        .connect(attacker)
        .execute(
          "0x",
          attackerPi,
          OPEN_CONTEXT,
          attackerCalls,
          deadline,
          tracked,
          [attacker.address],
        ),
    )
      .to.be.revertedWithCustomError(executor, "NestedWithdrawToSelf")
      .withArgs(0);
    expect(await token.balanceOf(attacker.address)).to.equal(attackerBefore);
    expect(await darkPool.isNullifierSpent(victimPi[8])).to.equal(false);

    // The victim's note survives the attempt and their own bundle still executes.
    const victimBefore = await token.balanceOf(victim.address);
    await executor
      .connect(victim)
      .execute("0x", victimPi, OPEN_CONTEXT, victimCalls, deadline, tracked, [
        victim.address,
      ]);
    expect(await token.balanceOf(victim.address)).to.equal(
      victimBefore + VICTIM_VALUE,
    );
    expect(await token.balanceOf(await executor.getAddress())).to.equal(0n);
    expect(await darkPool.isNullifierSpent(victimPi[8])).to.equal(true);
  });

  it("refuses an unlisted DarkPool selector in a bound call", async function () {
    const f = await loadFixture(deployExecutorFixture);
    const { darkPool, token, executor, attacker } = f;
    const deadline = BigInt((await time.latest()) + 3600);
    const joinData = darkPool.interface.encodeFunctionData("join", [
      "0x",
      new Array(16).fill(ethers.ZeroHash),
      OPEN_CONTEXT,
    ]);
    const calls = [call(await darkPool.getAddress(), joinData)];
    const tracked = [await token.getAddress()];
    const intent = await executor.intentHashOf(calls, deadline, tracked, []);

    await expect(
      executor
        .connect(attacker)
        .execute(
          "0x",
          await withdrawToExecutor(f, 5n, intent),
          OPEN_CONTEXT,
          calls,
          deadline,
          tracked,
          [],
        ),
    )
      .to.be.revertedWithCustomError(executor, "UnsupportedDarkPoolCall")
      .withArgs(0, joinData.slice(0, 10));
  });

  it("refuses a bound call that grants its own ERC20 allowance", async function () {
    const f = await loadFixture(deployExecutorFixture);
    const { token, executor, attacker } = f;
    const tokenAddr = await token.getAddress();
    const deadline = BigInt((await time.latest()) + 3600);
    const calls = [
      call(
        tokenAddr,
        token.interface.encodeFunctionData("approve", [
          attacker.address,
          ethers.MaxUint256,
        ]),
      ),
    ];
    const tracked = [tokenAddr];
    const intent = await executor.intentHashOf(calls, deadline, tracked, [
      attacker.address,
    ]);

    await expect(
      executor
        .connect(attacker)
        .execute(
          "0x",
          await withdrawToExecutor(f, 5n, intent),
          OPEN_CONTEXT,
          calls,
          deadline,
          tracked,
          [attacker.address],
        ),
    )
      .to.be.revertedWithCustomError(executor, "AllowanceCallForbidden")
      .withArgs(0);
    expect(
      await token.allowance(await executor.getAddress(), attacker.address),
    ).to.equal(0n);
  });
});
