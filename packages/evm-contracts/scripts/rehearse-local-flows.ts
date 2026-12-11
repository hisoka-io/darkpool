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
import {
  Interface,
  type ContractTransactionReceipt,
  type ContractTransactionResponse,
  type Result,
} from "ethers";
import type { ProofData } from "@hisoka/prover";
import { noteLeaf, type Note } from "@hisoka/wallets/note";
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
import { RealProofPool } from "../test/helpers/realProofPool";
import {
  keySpender,
  type Owned,
  type Spender,
} from "../test/helpers/noteActions";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  STATEMENT_LENGTH,
} from "../test/helpers/statement";
import { poolGuards } from "../test/helpers/poolGuards";
import {
  DarkPool__factory,
  ExitQueue__factory,
  IPoolGuards__factory,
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
const WITHDRAW_CIRCUIT_ID = BigInt(CIRCUIT.WITHDRAW);
// deploy.ts's default Timelock delay: the stage-0 exit window.
const STAGE0_DELAY = 7n * 24n * HOUR;
const QUEUE_DELAY = 24n * HOUR;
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
const INSTANT_BUDGET = 200n * UNIT;
const BOOKED_WITHDRAW = 300n * UNIT;
const FREEZE_WINDOW = 8n * 24n * HOUR;
const FREEZE_SUNSET_AHEAD = 300n * 24n * HOUR;
const FREEZE_SHARES = [
  ethers.id("rehearsal freeze share one"),
  ethers.id("rehearsal freeze share two"),
] as const;
const FREEZE_TRIGGER = ethers.id("rehearsal trigger");
const FREEZE_EVIDENCE = ethers.id("rehearsal evidence bundle");
// Signer indices on the anvil development mnemonic: 0 deploys and submits, 1-13 own the Safes (scripts/rehearse-local.sh).
const ALICE_INDEX = 15;
const BOB_INDEX = 16;
// Spend keys of the two pool users: fixed scalars for the development chain only.
const ALICE_KEYS = { ask: 0xa11cen, nk: 0x8a11cen };
const BOB_KEYS = { ask: 0xb0bn, nk: 0x8b0bn };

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

async function timed<T>(body: () => Promise<T>): Promise<[T, number]> {
  const start = Date.now();
  const value = await body();
  return [value, Date.now() - start];
}

async function mined(
  label: string,
  tx: Promise<ContractTransactionResponse>,
): Promise<ContractTransactionReceipt> {
  const sent = await tx;
  const receipt = await sent.wait();
  if (receipt === null || receipt.status !== 1) {
    throw new RehearsalMismatch(`${label} ${sent.hash} did not succeed`);
  }
  return receipt;
}

/** A plain withdraw to the proof's recipient: open context, zero intent. */
function sendWithdraw(
  pool: DarkPool,
  submitter: HardhatEthersSigner,
  proof: ProofData,
): Promise<ContractTransactionReceipt> {
  return mined(
    "withdraw",
    pool
      .connect(submitter)
      .withdraw(proof.proof, proof.publicInputs, OPEN_CONTEXT, ethers.ZeroHash),
  );
}

/** `note` at the leaf, among those a transaction inserted, that commits to it. */
async function ownedAt(
  rp: RealProofPool,
  inserted: readonly number[],
  note: Note,
  owner: Spender,
  label: string,
): Promise<Owned> {
  const leaf = await noteLeaf(note);
  const index = inserted.find((i) => rp.mirror.getLeaf(i)?.leaf === leaf);
  if (index === undefined) {
    throw new RehearsalMismatch(
      `${label}: no leaf the transaction inserted (${inserted.join(", ")}) commits to the note`,
    );
  }
  return { note, index: BigInt(index), owner };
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
  ] = await poolGuards(pool).exitState();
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
  await (await token.connect(alice).approve(poolAddr, DEPOSIT)).wait();
  const balanceOf = (who: string) => token.balanceOf(who);

  const rp = await RealProofPool.attach(pool, token);
  check(
    "proofs mint under the pool's compliance key x",
    rp.c.x,
    compliancePk[0],
  );
  check(
    "proofs mint under the pool's compliance key y",
    rp.c.y,
    compliancePk[1],
  );
  const aliceKey = await keySpender(ALICE_KEYS.ask, ALICE_KEYS.nk);
  const bobKey = await keySpender(BOB_KEYS.ask, BOB_KEYS.nk);

  // The day's deposit credits its window, so every exit up to the last step pays at once; the last books.
  console.log(
    "0. Outflow guard through the Timelock: exit queue, limits, freeze sunset and secret root",
  );
  const queue = await new ExitQueue__factory(submitter).deploy(
    poolAddr,
    QUEUE_DELAY,
  );
  await queue.waitForDeployment();
  const queueAddr = await queue.getAddress();
  const guardsIface = IPoolGuards__factory.createInterface();
  const freezeLeaf = ethers.keccak256(
    ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "bytes32"],
        FREEZE_SHARES,
      ),
    ),
  );
  const freezeSunset = (await chainNow()) + FREEZE_SUNSET_AHEAD;
  const guardRun = (waitForDelay: boolean) =>
    executeThroughTimelock({
      safe: govSafe,
      timelock,
      batch: {
        calls: [
          {
            to: poolAddr,
            value: 0n,
            data: guardsIface.encodeFunctionData("setExitQueue", [queueAddr]),
          },
          {
            to: poolAddr,
            value: 0n,
            data: guardsIface.encodeFunctionData("setOutflowLimits", [
              tokenAddr,
              INSTANT_BUDGET,
              DEPOSIT,
            ]),
          },
          {
            to: poolAddr,
            value: 0n,
            data: guardsIface.encodeFunctionData("setFreezeSunset", [
              freezeSunset,
            ]),
          },
          {
            to: poolAddr,
            value: 0n,
            data: guardsIface.encodeFunctionData("setFreezeKeyRoot", [
              freezeLeaf,
            ]),
          },
        ],
        predecessor: ethers.ZeroHash,
        salt: ethers.id("local-rehearsal-outflow-guard"),
      },
      keys,
      submitter,
      dryRun: false,
      waitForDelay,
      label: "gov outflow guard",
      log: (line) => console.log(line),
    });
  const guardScheduled = await guardRun(false);
  check(
    "outflow guard batch outcome after scheduling",
    guardScheduled.outcome,
    "scheduled",
  );
  if (guardScheduled.readyAt === null) {
    throw new RehearsalMismatch("scheduled outflow guard has no ready time");
  }
  await warpTo(guardScheduled.readyAt);
  check(
    "outflow guard batch outcome after the delay",
    (await guardRun(true)).outcome,
    "executed",
  );
  const guards = poolGuards(readPool);
  check("exit queue bound to the pool", await guards.exitQueue(), queueAddr);
  const [instantBudget, dailyLimit] = await guards.outflowLimits(tokenAddr);
  check("instant budget of the rehearsal token", instantBudget, INSTANT_BUDGET);
  check("daily limit of the rehearsal token", dailyLimit, DEPOSIT);
  const [, , sunsetSet, rootSet] = await guards.freezeState();
  check("freeze sunset set through the Timelock", sunsetSet, freezeSunset);
  check("freeze secret root set through the Timelock", rootSet, freezeLeaf);

  console.log("1. Deposit");
  const [deposit, depositMs] = await timed(() =>
    rp.depositProof(aliceKey, DEPOSIT),
  );
  const depositReceipt = await mined(
    "deposit",
    pool
      .connect(alice)
      .deposit(deposit.proof.proof, deposit.proof.publicInputs, OPEN_CONTEXT),
  );
  gas.push({
    step: "deposit",
    gasUsed: depositReceipt.gasUsed.toString(),
    txHash: depositReceipt.hash,
    proveMs: depositMs,
  });
  check("pool balance after deposit", await balanceOf(poolAddr), DEPOSIT);
  let aliceNote = await ownedAt(
    rp,
    await rp.mirror.follow(depositReceipt),
    deposit.note,
    aliceKey,
    "alice deposit",
  );
  check("alice note value after deposit", aliceNote.note.value, DEPOSIT);

  console.log("2. Private transfer");
  const [transfer, transferMs] = await timed(() =>
    rp.transferProof(aliceNote, bobKey, TRANSFER),
  );
  const transferReceipt = await mined(
    "privateTransfer",
    pool
      .connect(alice)
      .privateTransfer(
        transfer.proof.proof,
        transfer.proof.publicInputs,
        OPEN_CONTEXT,
      ),
  );
  gas.push({
    step: "privateTransfer",
    gasUsed: transferReceipt.gasUsed.toString(),
    txHash: transferReceipt.hash,
    proveMs: transferMs,
  });
  const transferLeaves = await rp.mirror.follow(transferReceipt);
  let bobNote = await ownedAt(
    rp,
    transferLeaves,
    transfer.payNote,
    bobKey,
    "bob payment",
  );
  aliceNote = await ownedAt(
    rp,
    transferLeaves,
    transfer.change.note,
    aliceKey,
    "alice change",
  );
  check(
    "alice note value after transfer",
    aliceNote.note.value,
    DEPOSIT - TRANSFER,
  );
  check("bob note value after transfer", bobNote.note.value, TRANSFER);
  check("pool balance after transfer", await balanceOf(poolAddr), DEPOSIT);

  console.log("3. Withdraw");
  const [withdraw, withdrawMs] = await timed(() =>
    rp.withdrawProof({
      input: bobNote,
      value: WITHDRAW,
      recipient: bob.address,
    }),
  );
  const withdrawReceipt = await sendWithdraw(pool, bob, withdraw.proof);
  gas.push({
    step: "withdraw",
    gasUsed: withdrawReceipt.gasUsed.toString(),
    txHash: withdrawReceipt.hash,
    proveMs: withdrawMs,
  });
  bobNote = await ownedAt(
    rp,
    await rp.mirror.follow(withdrawReceipt),
    withdraw.change.note,
    bobKey,
    "bob withdraw change",
  );
  check(
    "bob token balance after withdraw",
    await balanceOf(bob.address),
    WITHDRAW,
  );
  let poolBalance = DEPOSIT - WITHDRAW;
  check("pool balance after withdraw", await balanceOf(poolAddr), poolBalance);
  check(
    "bob note value after withdraw",
    bobNote.note.value,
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
      .deposit.staticCall(
        "0x",
        new Array(STATEMENT_LENGTH[CIRCUIT.DEPOSIT]).fill(ethers.ZeroHash),
        OPEN_CONTEXT,
      ),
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
    await poolGuards(pool).hatchRemaining(tokenAddr),
    cap,
  );
  const aliceBefore = await balanceOf(alice.address);
  const [hatch, hatchMs] = await timed(() =>
    rp.withdrawProof({
      input: aliceNote,
      value: HATCH_WITHDRAW,
      recipient: alice.address,
    }),
  );
  const hatchReceipt = await sendWithdraw(pool, alice, hatch.proof);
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
    await poolGuards(pool).hatchRemaining(tokenAddr),
    cap - HATCH_WITHDRAW,
  );
  aliceNote = await ownedAt(
    rp,
    await rp.mirror.follow(hatchReceipt),
    hatch.change.note,
    aliceKey,
    "alice hatch change",
  );
  const overCap = await rp.withdrawProof({
    input: aliceNote,
    value: OVER_CAP_WITHDRAW,
    recipient: alice.address,
  });
  const capRefusal = await revertName(
    pool
      .connect(alice)
      .withdraw.staticCall(
        overCap.proof.proof,
        overCap.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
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
    await poolGuards(pool).hatchRemaining(tokenAddr),
    0n,
  );
  const lapsedArgs = {
    input: bobNote,
    value: LAPSED_WITHDRAW,
    recipient: bob.address,
  };
  const refusedLapsed = await rp.withdrawProof(lapsedArgs);
  const hardRefusal = await revertName(
    pool
      .connect(bob)
      .withdraw.staticCall(
        refusedLapsed.proof.proof,
        refusedLapsed.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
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
    await poolGuards(pool).hatchRemaining(tokenAddr),
    ethers.MaxUint256,
  );
  // The keystore takes a proof time only inside its root window, so the same withdraw is proven again after the warp.
  const [lapsed, lapsedMs] = await timed(() => rp.withdrawProof(lapsedArgs));
  const lapsedReceipt = await sendWithdraw(pool, bob, lapsed.proof);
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
  bobNote = await ownedAt(
    rp,
    await rp.mirror.follow(lapsedReceipt),
    lapsed.change.note,
    bobKey,
    "bob lapsed-withdraw change",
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
  const exitCircuits = await registry.EXIT_CIRCUITS();
  const protectedExits: bigint[] = [];
  for (let circuitId = 0n; exitCircuits >> circuitId !== 0n; circuitId++) {
    if (((exitCircuits >> circuitId) & 1n) === 0n) continue;
    const live = await registry.liveVerifier(circuitId);
    if (live === ethers.ZeroAddress) {
      console.log(`  exit circuit ${circuitId} has no live verifier to remove`);
      continue;
    }
    protectedExits.push(circuitId);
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
  check(
    "the withdraw circuit is among the protected exits",
    protectedExits.includes(WITHDRAW_CIRCUIT_ID),
    true,
  );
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
  const suspended = await rp.withdrawProof({
    input: bobNote,
    value: SUSPENDED_WITHDRAW,
    recipient: bob.address,
  });
  const suspendedRefusal = await revertName(
    pool
      .connect(bob)
      .withdraw.staticCall(
        suspended.proof.proof,
        suspended.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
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
  const reopenedReceipt = await sendWithdraw(pool, bob, suspended.proof);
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

  bobNote = await ownedAt(
    rp,
    await rp.mirror.follow(reopenedReceipt),
    suspended.change.note,
    bobKey,
    "bob reopened-withdraw change",
  );

  console.log(
    "8. Booked exit and its release, then a freeze raised by a one-time secret",
  );
  const queueBefore = await queue.payoutCount();
  const [booked, bookedMs] = await timed(() =>
    rp.withdrawProof({
      input: aliceNote,
      value: BOOKED_WITHDRAW,
      recipient: alice.address,
    }),
  );
  const aliceBeforeBooking = await balanceOf(alice.address);
  const bookedReceipt = await sendWithdraw(pool, alice, booked.proof);
  gas.push({
    step: "withdraw past the instant budget (booked)",
    gasUsed: bookedReceipt.gasUsed.toString(),
    txHash: bookedReceipt.hash,
    proveMs: bookedMs,
  });
  poolBalance -= BOOKED_WITHDRAW;
  check(
    "the exit booked one payout",
    await queue.payoutCount(),
    queueBefore + 1n,
  );
  check(
    "booked exit paid nothing at once",
    await balanceOf(alice.address),
    aliceBeforeBooking,
  );
  check(
    "queue holds the booked payout",
    await balanceOf(queueAddr),
    BOOKED_WITHDRAW,
  );
  check(
    "pool balance after the booked exit",
    await balanceOf(poolAddr),
    poolBalance,
  );
  aliceNote = await ownedAt(
    rp,
    await rp.mirror.follow(bookedReceipt),
    booked.change.note,
    aliceKey,
    "alice booked-exit change",
  );
  const bookedPayout = await queue.payout(queueBefore);
  check("booked payout recipient", bookedPayout.recipient, alice.address);
  check("booked payout value", bookedPayout.value, BOOKED_WITHDRAW);
  check(
    "booked payout due after the queue delay",
    bookedPayout.releaseAt,
    (await blockTime(bookedReceipt.hash)) + QUEUE_DELAY,
  );
  const earlyRelease = await revertName(
    queue.connect(submitter).release.staticCall(queueBefore),
    queue.interface,
  );
  check(
    "release before the delay refused with",
    earlyRelease.name,
    "PayoutNotDue",
  );
  await warpTo(bookedPayout.releaseAt);
  const releaseReceipt = await mined(
    "release",
    queue.connect(submitter).release(queueBefore),
  );
  gas.push({
    step: "queue release (any sender)",
    gasUsed: releaseReceipt.gasUsed.toString(),
    txHash: releaseReceipt.hash,
  });
  check(
    "release paid the recorded recipient",
    (await balanceOf(alice.address)) - aliceBeforeBooking,
    BOOKED_WITHDRAW,
  );
  check("queue empty after the release", await balanceOf(queueAddr), 0n);

  const beforeFreeze = await exitState(pool);
  await warpTo(beforeFreeze.nextHardPauseAt);
  const freezeCommitment = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "bytes32", "bytes32", "bytes32"],
      [...FREEZE_SHARES, FREEZE_TRIGGER, FREEZE_EVIDENCE],
    ),
  );
  const commitReceipt = await mined(
    "commitFreeze",
    poolGuards(pool).connect(submitter).commitFreeze(freezeCommitment),
  );
  gas.push({
    step: "commitFreeze (any sender)",
    gasUsed: commitReceipt.gasUsed.toString(),
    txHash: commitReceipt.hash,
  });
  const revealReceipt = await mined(
    "revealFreeze",
    poolGuards(pool)
      .connect(bob)
      .revealFreeze(
        FREEZE_SHARES[0],
        FREEZE_SHARES[1],
        [],
        FREEZE_TRIGGER,
        FREEZE_EVIDENCE,
      ),
  );
  gas.push({
    step: "revealFreeze (any sender)",
    gasUsed: revealReceipt.gasUsed.toString(),
    txHash: revealReceipt.hash,
  });
  const frozenAt = await blockTime(revealReceipt.hash);
  check("pool paused by the freeze", await pool.paused(), true);
  const [frozenUntil] = await poolGuards(pool).freezeState();
  check("freeze runs its fixed window", frozenUntil, frozenAt + FREEZE_WINDOW);
  const frozen = await exitState(pool);
  check(
    "freeze holds exits only inside the shared episode",
    frozen.hardPausedUntil,
    frozenAt + HARD_PAUSE_DURATION,
  );
  check(
    "freeze opened the episode",
    frozen.closureEndsAt,
    frozenAt + HARD_PAUSE_DURATION,
  );
  const frozenDeposit = await revertName(
    pool
      .connect(alice)
      .deposit.staticCall(
        "0x",
        new Array(STATEMENT_LENGTH[CIRCUIT.DEPOSIT]).fill(ethers.ZeroHash),
        OPEN_CONTEXT,
      ),
    iface,
  );
  check(
    "deposit under the freeze refused with",
    frozenDeposit.name,
    "EnforcedPause",
  );
  const frozenExit = await revertName(
    pool
      .connect(alice)
      .withdraw.staticCall("0x", [], OPEN_CONTEXT, ethers.ZeroHash),
    iface,
  );
  check(
    "exit inside the freeze's episode refused with",
    frozenExit.name,
    "HardPauseActive",
  );
  const reuse = await revertName(
    poolGuards(pool)
      .connect(submitter)
      .revealFreeze.staticCall(
        FREEZE_SHARES[0],
        FREEZE_SHARES[1],
        [],
        FREEZE_TRIGGER,
        FREEZE_EVIDENCE,
      ),
    iface,
  );
  check(
    "a revealed secret refused a second time with",
    reuse.name,
    "FreezeSecretSpent",
  );
  await warpTo(frozenAt + HARD_PAUSE_DURATION);
  check(
    "exit hold ended with the episode",
    (await exitState(pool)).hardPausedUntil <= (await chainNow()),
    true,
  );
  check("pool still paused after the episode", await pool.paused(), true);
  await warpTo(frozenAt + FREEZE_WINDOW);
  check("freeze lapsed by itself", await pool.paused(), false);

  console.log("Final accounting");
  check(
    "alice notes",
    aliceNote.note.value,
    DEPOSIT - TRANSFER - HATCH_WITHDRAW - BOOKED_WITHDRAW,
  );
  check(
    "bob notes",
    bobNote.note.value,
    TRANSFER - WITHDRAW - LAPSED_WITHDRAW - SUSPENDED_WITHDRAW,
  );
  check(
    "pool holds every unspent note",
    await balanceOf(poolAddr),
    aliceNote.note.value + bobNote.note.value,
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
