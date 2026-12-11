import { ethers } from "hardhat";
import type { ContractTransactionResponse } from "ethers";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { poolGuards } from "../helpers/poolGuards";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";

// EXIT_GAS_BENCH=1 npx hardhat test --network hardhat test/benchmark/ExitGas.bench.ts
// Contract-side overhead of the pause, hatch and outflow-ledger checks: every circuit sits on the accept-all
// StubVerifier, so the verifier's cost drops out and a fixed action sequence on a fresh tree gives a like-for-like delta
// between builds.
const run = process.env.EXIT_GAS_BENCH ? describe : describe.skip;

run("Exit hatch: stub-verified gas per action", function () {
  it("deposit, transfer, withdraw, then the hatch under a soft pause", async function () {
    const { darkPool, keystore, token, admin, pauser, user } =
      await loadFixture(deployStubbedPool);
    const tokenAddr = await token.getAddress();
    const asset = assetId(
      tokenAddr,
      (await ethers.provider.getNetwork()).chainId,
    );
    const gas: Record<string, string> = {};

    const dep = await (
      await darkPool
        .connect(admin)
        .deposit(
          "0x",
          await depositStatement(darkPool, tokenAddr, 1000n),
          OPEN_CONTEXT,
        )
    ).wait();
    gas.deposit = dep!.gasUsed.toString();
    await (await darkPool.checkpoint()).wait();

    const trf = await (
      await darkPool
        .connect(admin)
        .privateTransfer(
          "0x",
          spendStatement(
            CIRCUIT.TRANSFER,
            await currentSpendWords(darkPool, keystore),
          ),
          OPEN_CONTEXT,
        )
    ).wait();
    gas.transfer = trf!.gasUsed.toString();

    const withdraw = async (value: bigint) =>
      (await (
        await darkPool.connect(user).withdraw(
          "0x",
          spendStatement(
            CIRCUIT.WITHDRAW,
            await currentSpendWords(darkPool, keystore),
            {
              recipient: user.address,
              value,
              asset,
              intent: ethers.ZeroHash,
            },
          ),
          OPEN_CONTEXT,
          ethers.ZeroHash,
        )
      ).wait())!.gasUsed.toString();
    gas.withdraw = await withdraw(100n);

    await (await darkPool.connect(pauser).pause()).wait();
    gas.hatchFirstInEpoch = await withdraw(40n);
    gas.hatchSameWindow = await withdraw(40n);
    console.log(`EXIT_GAS ${JSON.stringify(gas)}`);
  });

  it("the outflow ledger in steady state: entries and exits in a window, a new window, a booking and its release", async function () {
    const { darkPool, keystore, token, admin, upgrader, user } =
      await loadFixture(deployStubbedPool);
    const tokenAddr = await token.getAddress();
    const asset = assetId(
      tokenAddr,
      (await ethers.provider.getNetwork()).chainId,
    );
    const gas: Record<string, string> = {};
    const used = async (tx: Promise<ContractTransactionResponse>) =>
      (await (await tx).wait())!.gasUsed.toString();
    const deposit = async (value: bigint) =>
      used(
        darkPool
          .connect(admin)
          .deposit(
            "0x",
            await depositStatement(darkPool, tokenAddr, value),
            OPEN_CONTEXT,
          ),
      );
    const withdraw = async (value: bigint) =>
      used(
        darkPool.connect(user).withdraw(
          "0x",
          spendStatement(
            CIRCUIT.WITHDRAW,
            await currentSpendWords(darkPool, keystore),
            {
              recipient: user.address,
              value,
              asset,
              intent: ethers.ZeroHash,
            },
          ),
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
      );

    await deposit(10_000n);
    await (await darkPool.checkpoint()).wait();
    gas.depositSameWindow = await deposit(1_000n);
    gas.withdrawFirstInWindow = await withdraw(100n);
    gas.withdrawSameWindow = await withdraw(100n);
    await time.increase(86_400n);
    gas.withdrawNewWindow = await withdraw(100n);
    gas.depositAfterExits = await deposit(1_000n);

    const queue = await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(await darkPool.getAddress(), 3_600n);
    const governed = poolGuards(darkPool.connect(upgrader));
    await (await governed.setExitQueue(await queue.getAddress())).wait();
    await (await governed.setOutflowLimits(tokenAddr, 1n, 5_000n)).wait();
    gas.withdrawBookedFirst = await withdraw(1_500n);
    gas.withdrawBookedNext = await withdraw(1_500n);
    await time.increase(3_600n);
    gas.releaseFirst = await used(queue.release(0n));
    gas.releaseNext = await used(queue.release(1n));
    console.log(`OUTFLOW_GAS ${JSON.stringify(gas)}`);
  });
});
