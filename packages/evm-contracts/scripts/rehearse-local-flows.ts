/**
 * The user and emergency flows of a fresh deployment on a local development chain, with real proofs from the prover:
 *   1. deposit, 2. private transfer, 3. withdraw,
 *   4. guardian soft pause, a withdraw through the hatch under its outflow cap, an over-cap withdraw refused, the
 *      guardian refused at the unpause, then the unpause through Gov Safe -> Timelock: scheduled, refused before the
 *      stage-0 delay, executed after it,
 *   5. council hard pause: withdraw refused, the chain warped past 72 h, the hard pause lapsed by itself, the same
 *      withdraw then paid out, and a new hard pause inside the cooldown refused,
 *   6. the guardian Safe trying the hard pause, an exit-verifier suspension and the removal of each live exit
 *      verifier, each refused for its role,
 *   7. after the cooldown, a council suspension of the withdraw circuit: withdraw refused, the guardian refused at
 *      lifting it, then the council lifting it early and the same withdraw paying out.
 * Every check compares chain state with the expected value and throws on the first mismatch, so the run exits
 * non-zero. Run by scripts/rehearse-local.sh after deploy.ts.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   OWNER_KEYS_FILE  the Safe owner keys (mode 600)
 *   FLOWS_OUT        where the gas table and the check list are written
 *
 * Usage:
 *   DEPLOYMENT_FILE=.. OWNER_KEYS_FILE=.. FLOWS_OUT=.. npx hardhat run scripts/rehearse-local-flows.ts --network localhost
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import { Interface, type Result, type TransactionReceipt } from "ethers";
import type { ProofData } from "@hisoka/prover";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { CompliancePoint } from "./deploy";
import {
  Operation,
  execSafeTransaction,
  executeThroughTimelock,
  loadOwnerKeys,
  readJsonObject,
  requireEnv,
  type OwnerKeys,
} from "./gov/safe";
import { assertLocalChain } from "./gov/install-safe-stack";
import { TestWallet } from "../test/helpers/TestWallet";
import {
  DarkPool__factory,
  MockERC20__factory,
  TimelockController__factory,
  VerifierRegistry__factory,
  type DarkPool,
  type MockERC20,
} from "../typechain-types";

const HOUR = 3600n;
const HARD_PAUSE_DURATION = 72n * HOUR;
const HARD_PAUSE_COOLDOWN = 72n * HOUR;
const HATCH_RATE_BPS = 1_000n;
const BPS = 10_000n;
const WITHDRAW_CIRCUIT_ID = 1n;
// VerifierRegistry.EXIT_CIRCUITS: withdraw, public_claim and withdraw_multisig.
const EXIT_CIRCUIT_IDS = [1n, 5n, 6n] as const;
// deploy.ts's default Timelock delay: the stage-0 exit window.
const STAGE0_DELAY = 7n * 24n * HOUR;
// Safe v1.4.1 execTransaction with safeTxGas and gasPrice zero reverts with GS013 when the inner call reverts.
const SAFE_INNER_REVERT = "GS013";
const TOKEN_DECIMALS = 6;
const UNIT = 10n ** BigInt(TOKEN_DECIMALS);
const DEPOSIT = 1_000n * UNIT;
const TRANSFER = 400n * UNIT;
const WITHDRAW = 100n * UNIT;
const HATCH_WITHDRAW = 50n * UNIT;
const OVER_CAP_WITHDRAW = 60n * UNIT;
const LAPSED_WITHDRAW = 100n * UNIT;
const SUSPENDED_WITHDRAW = 50n * UNIT;
// Signer indices on the anvil development mnemonic: 0 deploys and submits, 1-13 own the Safes (scripts/rehearse-local.sh).
const ALICE_INDEX = 15;
const BOB_INDEX = 16;

export class RehearsalMismatch extends Error {}

interface Check {
  readonly label: string;
  readonly value: string;
}

interface GasRow {
  readonly step: string;
  readonly gasUsed: string;
  readonly txHash: string;
  readonly proveMs?: number;
}

const checks: Check[] = [];
const gas: GasRow[] = [];

function check(label: string, got: unknown, want: unknown): void {
  const g = String(got);
  const w = String(want);
  if (g !== w) {
    throw new RehearsalMismatch(`${label}: got ${g}, want ${w}`);
  }
  checks.push({ label, value: g });
  console.log(`  [ok] ${label} = ${g}`);
}

function stringField(
  record: Record<string, unknown>,
  section: string,
  key: string,
): string {
  const group = record[section];
  if (typeof group !== "object" || group === null) {
    throw new RehearsalMismatch(`deployment record has no "${section}".`);
  }
  const value = (group as Record<string, unknown>)[key];
  if (typeof value !== "string" && typeof value !== "number") {
    throw new RehearsalMismatch(
      `deployment record ${section}.${key} is missing.`,
    );
  }
  return String(value);
}

/** The custom error a call reverts with, decoded against `iface`. */
async function revertName(
  call: Promise<unknown>,
  iface: Interface,
): Promise<{ name: string; args: Result }> {
  try {
    await call;
  } catch (error) {
    const data = (error as { data?: unknown }).data;
    if (typeof data !== "string") {
      throw new RehearsalMismatch(
        `call reverted without revert data: ${String(error)}`,
      );
    }
    const parsed = iface.parseError(data);
    if (parsed === null) {
      throw new RehearsalMismatch(`unknown revert data ${data}`);
    }
    return { name: parsed.name, args: parsed.args };
  }
  throw new RehearsalMismatch("call did not revert");
}

async function chainNow(): Promise<bigint> {
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new RehearsalMismatch("no latest block");
  return BigInt(block.timestamp);
}

/** The newest pool call to `fn` in the last few blocks; anvil mines one transaction per block. */
async function latestPoolCall(
  pool: string,
  fn: string,
  iface: Interface,
): Promise<{ hash: string; gasUsed: bigint }> {
  const selector = iface.getFunction(fn)?.selector;
  if (selector === undefined) throw new RehearsalMismatch(`no function ${fn}`);
  const head = await ethers.provider.getBlockNumber();
  for (let n = head; n > head - 8 && n >= 0; n--) {
    const block = await ethers.provider.getBlock(n, true);
    for (const tx of block?.prefetchedTransactions ?? []) {
      if (
        tx.to !== null &&
        ethers.getAddress(tx.to) === pool &&
        tx.data.startsWith(selector)
      ) {
        const receipt = await ethers.provider.getTransactionReceipt(tx.hash);
        if (receipt === null || receipt.status !== 1) {
          throw new RehearsalMismatch(`${fn} tx ${tx.hash} did not succeed`);
        }
        return { hash: tx.hash, gasUsed: receipt.gasUsed };
      }
    }
  }
  throw new RehearsalMismatch(`no ${fn} call to ${pool} in the last 8 blocks`);
}

async function timed<T>(body: () => Promise<T>): Promise<[T, number]> {
  const start = Date.now();
  const value = await body();
  return [value, Date.now() - start];
}

async function sendWithdraw(
  pool: DarkPool,
  submitter: HardhatEthersSigner,
  proof: ProofData,
): Promise<TransactionReceipt> {
  const tx = await pool
    .connect(submitter)
    .withdraw(proof.proof, proof.publicInputs);
  const receipt = await tx.wait();
  if (receipt === null || receipt.status !== 1) {
    throw new RehearsalMismatch(`withdraw ${tx.hash} did not succeed`);
  }
  return receipt;
}

async function safeCall(
  label: string,
  safe: string,
  to: string,
  data: string,
  keys: OwnerKeys,
  submitter: HardhatEthersSigner,
): Promise<{ txHash: string; gasUsed: bigint }> {
  const result = await execSafeTransaction({
    safe,
    call: { to, value: 0n, data },
    operation: Operation.Call,
    keys,
    submitter,
    dryRun: false,
    label,
    log: (line) => console.log(line),
  });
  if (result.txHash === null) {
    throw new RehearsalMismatch(`${label}: no transaction sent`);
  }
  return { txHash: result.txHash, gasUsed: result.gasUsed };
}

const ERROR_STRING = new Interface(["error Error(string)"]);

/** The Error(string) reason a Safe submission reverted with; anything else (signing, keys, RPC) is a mismatch. */
function safeRevertReason(label: string, error: unknown): string {
  const data = (error as { data?: unknown }).data;
  const parsed =
    typeof data === "string" ? ERROR_STRING.parseError(data) : null;
  if (parsed === null) {
    throw new RehearsalMismatch(
      `${label}: the Safe submission failed before reaching a revert: ${String(error)}`,
    );
  }
  return String(parsed.args[0]);
}

/** A Safe transaction that must be refused by its inner call, leaving the Safe nonce where it was. */
async function refusedSafeCall(
  label: string,
  safe: string,
  to: string,
  data: string,
  keys: OwnerKeys,
  submitter: HardhatEthersSigner,
): Promise<void> {
  const nonceOf = async () =>
    new ethers.Contract(
      safe,
      ["function nonce() view returns (uint256)"],
      ethers.provider,
    ).nonce() as Promise<bigint>;
  const before = await nonceOf();
  let reason: string | null = null;
  try {
    await safeCall(label, safe, to, data, keys, submitter);
  } catch (error) {
    reason = safeRevertReason(label, error);
  }
  check(
    `${label}: Safe transaction refused by its inner call with`,
    reason,
    SAFE_INNER_REVERT,
  );
  check(`${label}: Safe nonce unchanged`, await nonceOf(), before);
}

async function exitState(pool: DarkPool) {
  const [
    hardPausedUntil,
    nextHardPauseAt,
    ,
    ,
    ,
    closureEndsAt,
    suspendedExits,
  ] = await pool.exitState();
  return { hardPausedUntil, nextHardPauseAt, closureEndsAt, suspendedExits };
}

async function warpTo(target: bigint): Promise<void> {
  const delta = target - (await chainNow());
  if (delta > 0n) {
    await ethers.provider.send("evm_increaseTime", [Number(delta)]);
  }
  await ethers.provider.send("evm_mine", []);
}

async function blockTime(txHash: string): Promise<bigint> {
  const receipt = await ethers.provider.getTransactionReceipt(txHash);
  const block =
    receipt === null
      ? null
      : await ethers.provider.getBlock(receipt.blockNumber);
  if (block === null) throw new RehearsalMismatch(`no block for ${txHash}`);
  return BigInt(block.timestamp);
}

async function main(): Promise<void> {
  const chainId = (await ethers.provider.getNetwork()).chainId;
  assertLocalChain(network.name, chainId);
  const record = readJsonObject(
    requireEnv("DEPLOYMENT_FILE"),
    "DEPLOYMENT_FILE",
  );
  const keys = loadOwnerKeys(requireEnv("OWNER_KEYS_FILE"));
  const out = requireEnv("FLOWS_OUT");

  const signers = await ethers.getSigners();
  if (signers.length <= BOB_INDEX) {
    throw new RehearsalMismatch(
      `the node exposes ${signers.length} accounts; start anvil with --accounts ${BOB_INDEX + 1} or more.`,
    );
  }
  const submitter = signers[0];
  const alice = signers[ALICE_INDEX];
  const bob = signers[BOB_INDEX];

  const poolAddr = ethers.getAddress(
    stringField(record, "contracts", "darkPool"),
  );
  const registryAddr = ethers.getAddress(
    stringField(record, "contracts", "verifierRegistry"),
  );
  const timelock = ethers.getAddress(
    stringField(record, "governance", "timelock"),
  );
  const govSafe = ethers.getAddress(
    stringField(record, "governance", "govSafe"),
  );
  const guardianSafe = ethers.getAddress(
    stringField(record, "governance", "guardianSafe"),
  );
  const councilSafe = ethers.getAddress(
    stringField(record, "governance", "securityCouncilSafe"),
  );
  const startBlock = Number(stringField(record, "meta", "startBlock"));
  const compliancePk: CompliancePoint = [
    BigInt(stringField(record, "compliance", "publicKeyX")),
    BigInt(stringField(record, "compliance", "publicKeyY")),
  ];

  const pool = DarkPool__factory.connect(poolAddr, submitter);
  const iface = pool.interface;
  const registry = VerifierRegistry__factory.connect(registryAddr, submitter);
  // eth_call as a Safe needs a contract bound to the provider, not to a signer with another address.
  const readPool = DarkPool__factory.connect(poolAddr, ethers.provider);
  const readRegistry = VerifierRegistry__factory.connect(
    registryAddr,
    ethers.provider,
  );
  const readTimelock = TimelockController__factory.connect(
    timelock,
    ethers.provider,
  );

  console.log("Wiring read back from the chain");
  const [cx, cy] = await pool.complianceKey();
  check("pool compliance key x", cx, compliancePk[0]);
  check("pool compliance key y", cy, compliancePk[1]);
  check(
    "guardian holds PAUSER_ROLE",
    await pool.hasRole(await pool.PAUSER_ROLE(), guardianSafe),
    true,
  );
  check(
    "council holds HARD_PAUSER_ROLE",
    await pool.hasRole(await pool.HARD_PAUSER_ROLE(), councilSafe),
    true,
  );
  check(
    "guardian lacks HARD_PAUSER_ROLE",
    await pool.hasRole(await pool.HARD_PAUSER_ROLE(), guardianSafe),
    false,
  );
  check(
    "registry security council",
    await registry.securityCouncil(),
    councilSafe,
  );
  check("registry guardian", await registry.guardian(), guardianSafe);
  check("pool paused at start", await pool.paused(), false);
  check(
    "Timelock min delay is the stage-0 window",
    await readTimelock.getMinDelay(),
    STAGE0_DELAY,
  );

  const token: MockERC20 = await new MockERC20__factory(submitter).deploy(
    "Rehearsal Dollar",
    "RUSD",
    TOKEN_DECIMALS,
  );
  await token.waitForDeployment();
  const tokenAddr = await token.getAddress();
  await (await token.mint(alice.address, DEPOSIT)).wait();
  const balanceOf = (who: string) => token.balanceOf(who);

  const aliceWallet = await TestWallet.create(
    alice,
    pool,
    token,
    startBlock,
    compliancePk,
  );
  const bobWallet = await TestWallet.create(
    bob,
    pool,
    token,
    startBlock,
    compliancePk,
  );

  console.log("1. Deposit");
  const [{ receipt: depositReceipt }, depositMs] = await timed(() =>
    aliceWallet.deposit(DEPOSIT),
  );
  if (depositReceipt === null) throw new RehearsalMismatch("deposit receipt");
  gas.push({
    step: "deposit",
    gasUsed: depositReceipt.gasUsed.toString(),
    txHash: depositReceipt.hash,
    proveMs: depositMs,
  });
  check("pool balance after deposit", await balanceOf(poolAddr), DEPOSIT);
  await aliceWallet.sync();
  check("alice note balance after deposit", aliceWallet.getBalance(), DEPOSIT);

  console.log("2. Private transfer");
  const bobAddress = await bobWallet.getReceiveAddress();
  const [, transferMs] = await timed(() =>
    aliceWallet.transfer(TRANSFER, bobAddress.inPub),
  );
  const transferTx = await latestPoolCall(poolAddr, "privateTransfer", iface);
  gas.push({
    step: "privateTransfer",
    gasUsed: transferTx.gasUsed.toString(),
    txHash: transferTx.hash,
    proveMs: transferMs,
  });
  await aliceWallet.sync();
  await bobWallet.sync();
  check(
    "alice note balance after transfer",
    aliceWallet.getBalance(),
    DEPOSIT - TRANSFER,
  );
  check("bob note balance after transfer", bobWallet.getBalance(), TRANSFER);
  check("pool balance after transfer", await balanceOf(poolAddr), DEPOSIT);

  console.log("3. Withdraw");
  const [withdrawProof, withdrawMs] = await timed(() =>
    bobWallet.withdraw(WITHDRAW, { proveOnly: true }),
  );
  const withdrawReceipt = await sendWithdraw(pool, bob, withdrawProof);
  gas.push({
    step: "withdraw",
    gasUsed: withdrawReceipt.gasUsed.toString(),
    txHash: withdrawReceipt.hash,
    proveMs: withdrawMs,
  });
  check(
    "bob token balance after withdraw",
    await balanceOf(bob.address),
    WITHDRAW,
  );
  let poolBalance = DEPOSIT - WITHDRAW;
  check("pool balance after withdraw", await balanceOf(poolAddr), poolBalance);
  await bobWallet.sync();
  check(
    "bob note balance after withdraw",
    bobWallet.getBalance(),
    TRANSFER - WITHDRAW,
  );

  console.log("4. Guardian soft pause, hatch withdraw, unpause");
  const pauseTx = await safeCall(
    "guardian pause",
    guardianSafe,
    poolAddr,
    iface.encodeFunctionData("pause"),
    keys,
    submitter,
  );
  gas.push({ step: "softPause (guardian Safe)", ...asRow(pauseTx) });
  check("pool paused after the soft pause", await pool.paused(), true);
  const depositRefusal = await revertName(
    pool
      .connect(alice)
      .deposit.staticCall("0x", new Array(13).fill(ethers.ZeroHash)),
    iface,
  );
  check(
    "deposit under the soft pause refused with",
    depositRefusal.name,
    "EnforcedPause",
  );
  const cap = (poolBalance * HATCH_RATE_BPS) / BPS;
  check(
    "hatch allowance before the first hatch withdraw",
    await pool.hatchRemaining(tokenAddr),
    cap,
  );
  const aliceBefore = await balanceOf(alice.address);
  const [hatchProof, hatchMs] = await timed(() =>
    aliceWallet.withdraw(HATCH_WITHDRAW, { proveOnly: true }),
  );
  const hatchReceipt = await sendWithdraw(pool, alice, hatchProof);
  gas.push({
    step: "hatch withdraw (soft-paused)",
    gasUsed: hatchReceipt.gasUsed.toString(),
    txHash: hatchReceipt.hash,
    proveMs: hatchMs,
  });
  poolBalance -= HATCH_WITHDRAW;
  check(
    "alice token gain through the hatch",
    (await balanceOf(alice.address)) - aliceBefore,
    HATCH_WITHDRAW,
  );
  check(
    "pool balance after the hatch withdraw",
    await balanceOf(poolAddr),
    poolBalance,
  );
  check(
    "hatch allowance after the hatch withdraw",
    await pool.hatchRemaining(tokenAddr),
    cap - HATCH_WITHDRAW,
  );
  await aliceWallet.sync();
  const overCapProof = await aliceWallet.withdraw(OVER_CAP_WITHDRAW, {
    proveOnly: true,
  });
  const capRefusal = await revertName(
    pool
      .connect(alice)
      .withdraw.staticCall(overCapProof.proof, overCapProof.publicInputs),
    iface,
  );
  check(
    "over-cap hatch withdraw refused with",
    capRefusal.name,
    "HatchOutflowCapped",
  );
  check(
    "over-cap refusal names the remaining allowance",
    capRefusal.args[1],
    cap - HATCH_WITHDRAW,
  );
  const guardianUnpause = await revertName(
    readPool.unpause.staticCall({ from: guardianSafe }),
    iface,
  );
  check(
    "guardian unpause refused with",
    guardianUnpause.name,
    "AccessControlUnauthorizedAccount",
  );
  check(
    "guardian unpause refusal names the role",
    guardianUnpause.args[1],
    await pool.DEFAULT_ADMIN_ROLE(),
  );
  await refusedSafeCall(
    "guardian unpause",
    guardianSafe,
    poolAddr,
    iface.encodeFunctionData("unpause"),
    keys,
    submitter,
  );
  const unpauseBatch = {
    calls: [
      { to: poolAddr, value: 0n, data: iface.encodeFunctionData("unpause") },
    ],
    predecessor: ethers.ZeroHash,
    salt: ethers.id("local-rehearsal-unpause"),
  };
  const unpauseRun = (waitForDelay: boolean) =>
    executeThroughTimelock({
      safe: govSafe,
      timelock,
      batch: unpauseBatch,
      keys,
      submitter,
      dryRun: false,
      waitForDelay,
      label: "gov unpause",
      log: (line) => console.log(line),
    });
  const scheduled = await unpauseRun(false);
  check(
    "unpause batch outcome after scheduling",
    scheduled.outcome,
    "scheduled",
  );
  const [scheduleTx] = scheduled.safeExecutions;
  if (scheduleTx === undefined || scheduleTx.txHash === null) {
    throw new RehearsalMismatch("unpause schedule sent nothing");
  }
  gas.push({
    step: "unpause schedule (Gov Safe -> Timelock)",
    gasUsed: scheduleTx.gasUsed.toString(),
    txHash: scheduleTx.txHash,
  });
  check(
    "unpause ready one stage-0 delay after scheduling",
    scheduled.readyAt,
    (await blockTime(scheduleTx.txHash)) + STAGE0_DELAY,
  );
  const executeData = readTimelock.interface.encodeFunctionData(
    "executeBatch",
    [
      unpauseBatch.calls.map((call) => call.to),
      unpauseBatch.calls.map(() => 0n),
      unpauseBatch.calls.map((call) => call.data),
      unpauseBatch.predecessor,
      unpauseBatch.salt,
    ],
  );
  const earlyExecute = await revertName(
    ethers.provider.call({ from: govSafe, to: timelock, data: executeData }),
    readTimelock.interface,
  );
  check(
    "unpause execute before the delay refused with",
    earlyExecute.name,
    "TimelockUnexpectedOperationState",
  );
  check(
    "early refusal names the scheduled operation",
    earlyExecute.args[0],
    scheduled.operationId,
  );
  await refusedSafeCall(
    "gov unpause execute before the delay",
    govSafe,
    timelock,
    executeData,
    keys,
    submitter,
  );
  check("pool still paused while the unpause waits", await pool.paused(), true);
  if (scheduled.readyAt === null) {
    throw new RehearsalMismatch("scheduled unpause has no ready time");
  }
  await warpTo(scheduled.readyAt);
  const unpause = await unpauseRun(true);
  check("unpause batch outcome after the delay", unpause.outcome, "executed");
  const [executeTx] = unpause.safeExecutions;
  if (executeTx === undefined || executeTx.txHash === null) {
    throw new RehearsalMismatch("unpause execute sent nothing");
  }
  gas.push({
    step: "unpause execute (Gov Safe -> Timelock)",
    gasUsed: executeTx.gasUsed.toString(),
    txHash: executeTx.txHash,
  });
  check("pool paused after the unpause", await pool.paused(), false);

  console.log("5. Council hard pause, lapse after 72 h, cooldown");
  const hardPauseTx = await safeCall(
    "council hard pause",
    councilSafe,
    poolAddr,
    iface.encodeFunctionData("hardPause"),
    keys,
    submitter,
  );
  gas.push({ step: "hardPause (council Safe)", ...asRow(hardPauseTx) });
  const pausedAt = await chainNow();
  const closing = await exitState(pool);
  check(
    "hard pause ends 72 h after it starts",
    closing.hardPausedUntil,
    pausedAt + HARD_PAUSE_DURATION,
  );
  check(
    "closure episode ends with the hard pause",
    closing.closureEndsAt,
    closing.hardPausedUntil,
  );
  check(
    "next closure opens after the cooldown",
    closing.nextHardPauseAt,
    closing.hardPausedUntil + HARD_PAUSE_COOLDOWN,
  );
  check("pool paused under the hard pause", await pool.paused(), true);
  check(
    "hatch allowance under the hard pause",
    await pool.hatchRemaining(tokenAddr),
    0n,
  );
  await bobWallet.sync();
  const [lapsedProof, lapsedMs] = await timed(() =>
    bobWallet.withdraw(LAPSED_WITHDRAW, { proveOnly: true }),
  );
  const hardRefusal = await revertName(
    pool
      .connect(bob)
      .withdraw.staticCall(lapsedProof.proof, lapsedProof.publicInputs),
    iface,
  );
  check(
    "withdraw under the hard pause refused with",
    hardRefusal.name,
    "HardPauseActive",
  );
  check(
    "refusal names the hard pause end",
    hardRefusal.args[0],
    closing.hardPausedUntil,
  );
  const warp = closing.hardPausedUntil - (await chainNow()) + 1n;
  await ethers.provider.send("evm_increaseTime", [Number(warp)]);
  await ethers.provider.send("evm_mine", []);
  const afterWarp = await chainNow();
  check(
    "chain time is past the hard pause end",
    afterWarp > closing.hardPausedUntil,
    true,
  );
  check("pool unpaused once the hard pause lapsed", await pool.paused(), false);
  check(
    "hatch unlimited once the hard pause lapsed",
    await pool.hatchRemaining(tokenAddr),
    ethers.MaxUint256,
  );
  const lapsedReceipt = await sendWithdraw(pool, bob, lapsedProof);
  gas.push({
    step: "withdraw after the hard pause lapsed",
    gasUsed: lapsedReceipt.gasUsed.toString(),
    txHash: lapsedReceipt.hash,
    proveMs: lapsedMs,
  });
  poolBalance -= LAPSED_WITHDRAW;
  check(
    "bob token balance after the lapsed withdraw",
    await balanceOf(bob.address),
    WITHDRAW + LAPSED_WITHDRAW,
  );
  check(
    "pool balance after the lapsed withdraw",
    await balanceOf(poolAddr),
    poolBalance,
  );
  const cooldownRefusal = await revertName(
    readPool.hardPause.staticCall({ from: councilSafe }),
    iface,
  );
  check(
    "council hard pause inside the cooldown refused with",
    cooldownRefusal.name,
    "HardPauseCoolingDown",
  );
  check(
    "cooldown refusal names the next opening",
    cooldownRefusal.args[0],
    closing.nextHardPauseAt,
  );
  await refusedSafeCall(
    "council hard pause inside the cooldown",
    councilSafe,
    poolAddr,
    iface.encodeFunctionData("hardPause"),
    keys,
    submitter,
  );
  check(
    "hard pause state unchanged by the refusal",
    (await exitState(pool)).hardPausedUntil,
    closing.hardPausedUntil,
  );

  console.log("6. Guardian attempts at the exit-closing switches");
  const guardianHard = await revertName(
    readPool.hardPause.staticCall({ from: guardianSafe }),
    iface,
  );
  check(
    "guardian hard pause refused with",
    guardianHard.name,
    "AccessControlUnauthorizedAccount",
  );
  check(
    "guardian hard pause refusal names the role",
    guardianHard.args[1],
    await pool.HARD_PAUSER_ROLE(),
  );
  await refusedSafeCall(
    "guardian hard pause",
    guardianSafe,
    poolAddr,
    iface.encodeFunctionData("hardPause"),
    keys,
    submitter,
  );
  const withdrawVerifier = await registry.liveVerifier(WITHDRAW_CIRCUIT_ID);
  const guardianSuspend = await revertName(
    readRegistry.suspend.staticCall(withdrawVerifier, { from: guardianSafe }),
    registry.interface,
  );
  check(
    "guardian suspension refused with",
    guardianSuspend.name,
    "NotSecurityCouncil",
  );
  await refusedSafeCall(
    "guardian suspension",
    guardianSafe,
    registryAddr,
    registry.interface.encodeFunctionData("suspend", [withdrawVerifier]),
    keys,
    submitter,
  );
  check(
    "withdraw verifier still live",
    await registry.liveVerifier(WITHDRAW_CIRCUIT_ID),
    withdrawVerifier,
  );
  for (const circuitId of EXIT_CIRCUIT_IDS) {
    const live = await registry.liveVerifier(circuitId);
    const removal = await revertName(
      readRegistry.remove.staticCall(live, { from: guardianSafe }),
      registry.interface,
    );
    check(
      `guardian removal of exit circuit ${circuitId}'s live verifier refused with`,
      removal.name,
      "ExitVerifierProtected",
    );
    check(
      `removal refusal names exit circuit ${circuitId}`,
      removal.args[0],
      circuitId,
    );
  }
  await refusedSafeCall(
    "guardian removal of the live withdraw verifier",
    guardianSafe,
    registryAddr,
    registry.interface.encodeFunctionData("remove", [withdrawVerifier]),
    keys,
    submitter,
  );
  check(
    "withdraw verifier still live after the refused removal",
    await registry.liveVerifier(WITHDRAW_CIRCUIT_ID),
    withdrawVerifier,
  );
  check(
    "no exit circuit suspended",
    (await exitState(pool)).suspendedExits,
    0n,
  );

  console.log("7. Council exit suspension after the cooldown, lifted early");
  await warpTo(closing.nextHardPauseAt);
  const suspendTx = await safeCall(
    "council suspension",
    councilSafe,
    registryAddr,
    registry.interface.encodeFunctionData("suspend", [withdrawVerifier]),
    keys,
    submitter,
  );
  gas.push({ step: "suspend withdraw (council Safe)", ...asRow(suspendTx) });
  const suspendedAt = await blockTime(suspendTx.txHash);
  const suspension = await exitState(pool);
  check(
    "suspension holds the withdraw circuit shut",
    suspension.suspendedExits,
    1n << WITHDRAW_CIRCUIT_ID,
  );
  check(
    "suspension episode ends 72 h after it starts",
    suspension.closureEndsAt,
    suspendedAt + HARD_PAUSE_DURATION,
  );
  check(
    "next closure opens a cooldown after the suspension episode",
    suspension.nextHardPauseAt,
    suspension.closureEndsAt + HARD_PAUSE_COOLDOWN,
  );
  check(
    "registry records the suspension end",
    await registry.suspendedUntil(WITHDRAW_CIRCUIT_ID),
    suspension.closureEndsAt,
  );
  check("pool not paused by the suspension", await pool.paused(), false);
  await bobWallet.sync();
  const suspendedProof = await bobWallet.withdraw(SUSPENDED_WITHDRAW, {
    proveOnly: true,
  });
  const suspendedRefusal = await revertName(
    pool
      .connect(bob)
      .withdraw.staticCall(suspendedProof.proof, suspendedProof.publicInputs),
    iface,
  );
  check(
    "withdraw under the suspension refused with",
    suspendedRefusal.name,
    "ExitSuspended",
  );
  check(
    "suspension refusal names the episode end",
    suspendedRefusal.args[1],
    suspension.closureEndsAt,
  );
  const guardianLift = await revertName(
    readRegistry.liftSuspension.staticCall(WITHDRAW_CIRCUIT_ID, {
      from: guardianSafe,
    }),
    registry.interface,
  );
  check(
    "guardian lift of a running suspension refused with",
    guardianLift.name,
    "SuspensionRunning",
  );
  const secondSuspend = await revertName(
    readRegistry.suspend.staticCall(withdrawVerifier, { from: councilSafe }),
    registry.interface,
  );
  check(
    "second suspension of the same verifier refused with",
    secondSuspend.name,
    "SuspensionAlreadyUsed",
  );
  const liftTx = await safeCall(
    "council lift",
    councilSafe,
    registryAddr,
    registry.interface.encodeFunctionData("liftSuspension", [
      WITHDRAW_CIRCUIT_ID,
    ]),
    keys,
    submitter,
  );
  gas.push({ step: "liftSuspension (council Safe)", ...asRow(liftTx) });
  const liftedAt = await blockTime(liftTx.txHash);
  const reopened = await exitState(pool);
  check("lift reopens every exit circuit", reopened.suspendedExits, 0n);
  check("lift ends the episode at once", reopened.closureEndsAt, liftedAt);
  check(
    "cooldown restarts from the lift",
    reopened.nextHardPauseAt,
    liftedAt + HARD_PAUSE_COOLDOWN,
  );
  check(
    "registry clears the suspension",
    await registry.suspendedUntil(WITHDRAW_CIRCUIT_ID),
    0n,
  );
  check(
    "withdraw verifier live after the lift",
    await registry.liveVerifier(WITHDRAW_CIRCUIT_ID),
    withdrawVerifier,
  );
  const reopenedReceipt = await sendWithdraw(pool, bob, suspendedProof);
  gas.push({
    step: "withdraw after the suspension lifted",
    gasUsed: reopenedReceipt.gasUsed.toString(),
    txHash: reopenedReceipt.hash,
  });
  poolBalance -= SUSPENDED_WITHDRAW;
  check(
    "bob token balance after the reopened withdraw",
    await balanceOf(bob.address),
    WITHDRAW + LAPSED_WITHDRAW + SUSPENDED_WITHDRAW,
  );
  check(
    "pool balance after the reopened withdraw",
    await balanceOf(poolAddr),
    poolBalance,
  );

  console.log("Final accounting");
  await aliceWallet.sync();
  await bobWallet.sync();
  check(
    "alice notes",
    aliceWallet.getBalance(),
    DEPOSIT - TRANSFER - HATCH_WITHDRAW,
  );
  check(
    "bob notes",
    bobWallet.getBalance(),
    TRANSFER - WITHDRAW - LAPSED_WITHDRAW - SUSPENDED_WITHDRAW,
  );
  check(
    "pool holds every unspent note",
    await balanceOf(poolAddr),
    aliceWallet.getBalance() + bobWallet.getBalance(),
  );

  fs.writeFileSync(
    out,
    JSON.stringify(
      { chainId: Number(chainId), token: tokenAddr, gas, checks },
      null,
      2,
    ),
  );
  console.log(`FLOWS PASSED (${checks.length} checks); ${out}`);
}

function asRow(tx: { txHash: string; gasUsed: bigint }): {
  gasUsed: string;
  txHash: string;
} {
  return { gasUsed: tx.gasUsed.toString(), txHash: tx.txHash };
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
