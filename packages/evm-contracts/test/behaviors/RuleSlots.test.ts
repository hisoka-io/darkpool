import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { deployStubbedPool, StubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  SpendWords,
  assetId,
  b32,
  boundParamsHash,
  currentSpendWords,
  depositStatement,
  spendStatement,
  timeWord,
  withdrawActionParams,
} from "../helpers/statement";
import { poolGuards } from "../helpers/poolGuards";

// contracts/libraries/CircuitIds.sol: a family's rule id is its plain id with bit 3 set; posting (5) and the second
// proof (6) are circuits; 7 and the rule posting (13) are reserved with no statement length; every id is below 16.
const RULE_DEPOSIT = 8;
const RULE_WITHDRAW = 9;
const RULE_TRANSFER = 10;
const POSTING = 5;
const RESERVED = [7, 13, 14, 15, 16];
const RULE_WINDOW = 15n * 60n;
const DEPOSIT_VALUE = 1_000n;

interface Fixture extends StubbedPool {
  asset: bigint;
  chainId: bigint;
  pool: string;
}

async function deployFixture(): Promise<Fixture> {
  const f = await deployStubbedPool();
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, DEPOSIT_VALUE),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return {
    ...f,
    asset: assetId(token, chainId),
    chainId,
    pool: await f.darkPool.getAddress(),
  };
}

/** Rebinds a statement's word 0 to `circuitId`, as a prover of that circuit would. */
function rebind(
  f: Fixture,
  pi: string[],
  circuitId: number,
  actionParams?: string,
): string[] {
  const out = [...pi];
  out[0] = b32(
    boundParamsHash({
      chainId: f.chainId,
      pool: f.pool,
      circuitId,
      ctx: OPEN_CONTEXT,
      actionParams,
    }),
  );
  return out;
}

async function depositFor(f: Fixture, circuitId: number): Promise<string[]> {
  const pi = await depositStatement(
    f.darkPool,
    await f.token.getAddress(),
    DEPOSIT_VALUE,
  );
  return rebind(f, pi, circuitId);
}

async function spendWordsAt(f: Fixture, proofNow: bigint): Promise<SpendWords> {
  const w = await currentSpendWords(f.darkPool, f.keystore);
  const [savedAt] = await f.darkPool.rootStamp(w.root);
  return { ...w, timeWord: timeWord(proofNow, savedAt) };
}

async function withdrawFor(
  f: Fixture,
  circuitId: number,
  value: bigint,
): Promise<string[]> {
  const w = await currentSpendWords(f.darkPool, f.keystore);
  const recipient = f.user.address;
  const pi = spendStatement(CIRCUIT.WITHDRAW, w, {
    recipient,
    value,
    asset: f.asset,
    intent: ethers.ZeroHash,
  });
  return rebind(
    f,
    pi,
    circuitId,
    withdrawActionParams(recipient, ethers.ZeroHash),
  );
}

describe("Rule slots: each family's rule id behind the same entrypoint", function () {
  it("a statement bound to the family's rule id runs on the rule slot, which starts empty and is set like any other", async function () {
    const f = await loadFixture(deployFixture);
    await expect(
      f.darkPool.deposit("0x", await depositFor(f, RULE_DEPOSIT), OPEN_CONTEXT),
    )
      .to.be.revertedWithCustomError(f.darkPool, "VerifierUnset")
      .withArgs(RULE_DEPOSIT);

    const revertingVerifier = await (
      await ethers.getContractFactory("RevertingVerifier")
    ).deploy();
    const reverting = await revertingVerifier.getAddress();
    await f.darkPool.connect(f.upgrader).setVerifier(RULE_DEPOSIT, reverting);
    expect(await f.darkPool.verifier(RULE_DEPOSIT)).to.equal(reverting);
    await expect(
      f.darkPool.deposit("0x", await depositFor(f, RULE_DEPOSIT), OPEN_CONTEXT),
    ).to.be.revertedWithCustomError(revertingVerifier, "VerifierNotConfigured");
    await f.darkPool.deposit(
      "0x",
      await depositFor(f, CIRCUIT.DEPOSIT),
      OPEN_CONTEXT,
    );

    await f.darkPool
      .connect(f.upgrader)
      .setVerifier(RULE_DEPOSIT, await f.stub.getAddress());
    await expect(
      f.darkPool.deposit("0x", await depositFor(f, RULE_DEPOSIT), OPEN_CONTEXT),
    ).to.emit(f.darkPool, "Deposited");
  });

  it("refuses a bound hash that names neither the entrypoint's plain id nor its family's rule id", async function () {
    const f = await loadFixture(deployFixture);
    await f.darkPool
      .connect(f.upgrader)
      .setVerifier(RULE_DEPOSIT, await f.stub.getAddress());
    for (const id of [CIRCUIT.WITHDRAW, RULE_WITHDRAW, POSTING, 13, 16]) {
      await expect(
        f.darkPool.deposit("0x", await depositFor(f, id), OPEN_CONTEXT),
        `bound to ${id}`,
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
    }
  });

  it("reserved ids take no verifier and report none", async function () {
    const f = await loadFixture(deployFixture);
    const stub = await f.stub.getAddress();
    for (const id of RESERVED) {
      await expect(
        f.darkPool.connect(f.upgrader).setVerifier(id, stub),
        `id ${id}`,
      ).to.be.revertedWithCustomError(f.darkPool, "UnknownCircuitId");
      expect(await f.darkPool.verifier(id)).to.equal(ethers.ZeroAddress);
    }
  });

  it("a rule spend takes a proof time at most 15 minutes before its block and never after it; a plain spend keeps the keystore window", async function () {
    const f = await loadFixture(deployFixture);
    await f.darkPool
      .connect(f.upgrader)
      .setVerifier(RULE_TRANSFER, await f.stub.getAddress());

    const send = async (circuitId: number, offset: bigint) => {
      const at = BigInt(await time.latest()) + 10n;
      const w = await spendWordsAt(f, at + offset);
      const pi = rebind(f, spendStatement(CIRCUIT.TRANSFER, w), circuitId);
      await time.setNextBlockTimestamp(at);
      return { tx: f.darkPool.privateTransfer("0x", pi, OPEN_CONTEXT), at };
    };

    let r = await send(RULE_TRANSFER, 1n);
    await expect(r.tx)
      .to.be.revertedWithCustomError(f.darkPool, "ProofTimeOutsideWindow")
      .withArgs(RULE_TRANSFER, r.at + 1n);
    r = await send(RULE_TRANSFER, -RULE_WINDOW - 1n);
    await expect(r.tx)
      .to.be.revertedWithCustomError(f.darkPool, "ProofTimeOutsideWindow")
      .withArgs(RULE_TRANSFER, r.at - RULE_WINDOW - 1n);
    await expect((await send(RULE_TRANSFER, -RULE_WINDOW)).tx).to.emit(
      f.darkPool,
      "NullifierSpent",
    );
    await expect((await send(RULE_TRANSFER, 0n)).tx).to.emit(
      f.darkPool,
      "NullifierSpent",
    );
    await expect((await send(CIRCUIT.TRANSFER, 60n)).tx).to.emit(
      f.darkPool,
      "NullifierSpent",
    );
    await expect((await send(CIRCUIT.TRANSFER, -3600n)).tx).to.emit(
      f.darkPool,
      "NullifierSpent",
    );
  });

  it("the rule withdraw is an exit: open under a soft pause, shut by its own suspension inside the shared closure episode", async function () {
    const f = await loadFixture(deployFixture);
    const stub = await f.stub.getAddress();
    const standIn = await (
      await ethers.getContractFactory("RegistryStandIn")
    ).deploy();
    await f.darkPool
      .connect(f.upgrader)
      .grantRole(
        ethers.id("VERIFIER_REGISTRY_ROLE"),
        await standIn.getAddress(),
      );
    await standIn.writeSlot(f.pool, RULE_WITHDRAW, stub);
    await f.darkPool.connect(f.pauser).pause();

    const balance = await f.token.balanceOf(f.user.address);
    await f.darkPool.withdraw(
      "0x",
      await withdrawFor(f, RULE_WITHDRAW, 10n),
      OPEN_CONTEXT,
      ethers.ZeroHash,
    );
    expect(await f.token.balanceOf(f.user.address)).to.equal(balance + 10n);

    await standIn.writeSlot(f.pool, RULE_WITHDRAW, ethers.ZeroAddress);
    const [, , , , , closureEndsAt, suspended] = await poolGuards(
      f.darkPool,
    ).exitState();
    expect(suspended).to.equal(1n << BigInt(RULE_WITHDRAW));
    expect(closureEndsAt <= BigInt(await time.latest()) + 72n * 3600n).to.equal(
      true,
    );

    await expect(
      f.darkPool.withdraw(
        "0x",
        await withdrawFor(f, RULE_WITHDRAW, 10n),
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
    )
      .to.be.revertedWithCustomError(f.darkPool, "ExitSuspended")
      .withArgs(RULE_WITHDRAW, closureEndsAt);
    await f.darkPool.withdraw(
      "0x",
      await withdrawFor(f, CIRCUIT.WITHDRAW, 10n),
      OPEN_CONTEXT,
      ethers.ZeroHash,
    );

    await time.increaseTo(closureEndsAt);
    await f.darkPool.withdraw(
      "0x",
      await withdrawFor(f, RULE_WITHDRAW, 10n),
      OPEN_CONTEXT,
      ethers.ZeroHash,
    );
  });
});
