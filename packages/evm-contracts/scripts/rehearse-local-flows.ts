/**
 * The user and emergency flows of a fresh deployment on a local development chain, with real proofs from the prover:
 *   0. the guardian's launch soft pause (a deposit refused under it), then the deploy's governance batch (standby
 *      keystore, Kage module registration, entry policy and caps, exit queue and outflow limits, the freeze Safe with
 *      its sunset and secret root, the pool's unpause) scheduled through Gov Safe ->
 *      Timelock, refused before the stage-0 delay, executed after it, with the funding readiness checks
 *      (scripts/funding-readiness.ts) open before and holding after,
 *   1. deposit, 2. private transfer, 3. withdraw, 4. split, then join of the two halves,
 *   5. a keystore account: registered with a recovery key, a deposit to it and a spend under the keystore root,
 *   6. a spend-key rotation that goes live after 48 h (the new key refused before), then a recovery cancelled by the
 *      live key and a second recovery that goes live after 48 h, each followed by a spend under the live key,
 *   7. a public payer's posting escrow completed into the payee's note by anyone, which the payee spends; a second
 *      escrow whose refund is refused before it opens,
 *   8. a Kage private swap between two assets settled through the registered module,
 *   9. a deposit refused at its asset's pool cap and one refused at its per-deposit cap, the guardian refused at
 *      raising either, the raise through Gov Safe -> Timelock after its delay, then both deposits accepted,
 *  10. guardian soft pause, a withdraw through the hatch under its outflow cap, an over-cap withdraw refused, the
 *      guardian refused at the unpause, then the unpause through Gov Safe -> Timelock: scheduled, refused before the
 *      stage-0 delay, executed after it,
 *  11. council hard pause: withdraw and a posting completion refused, the open escrow refunded to its payer under the
 *      hard pause, the chain warped past 72 h, the hard pause lapsed by itself, the same withdraw then paid out, and a
 *      new hard pause inside the cooldown refused,
 *  12. the guardian Safe trying the hard pause, an exit-verifier suspension and the removal of each live exit
 *      verifier, each refused for its role,
 *  13. after the cooldown, a council suspension of the withdraw circuit: withdraw refused, the guardian refused at
 *      lifting it, then the council lifting it early and the same withdraw paying out,
 *  14. declareCryptographicEmergency refused for the council Safe and an outside account, declared by the guardian
 *      Safe, refused a second time; the readiness check naming the standby keystore stale once the live keystore has
 *      moved past its seed for a root window,
 *  15. outflow limits set through the Timelock: an exit paid at once inside the instant budget, two booked into the
 *      exit queue past it, one past the daily limit refused, an early release refused, both releases by anyone in
 *      order after the queue delay,
 *  16. the 2-of-3 freeze Safe's freeze (the guardian refused): deposits and exits held, exits open again once the
 *      shared episode ends, the freeze lapsing by itself after its window; then a freeze by a committed one-time
 *      secret after the spacing, its reuse refused, and its lapse,
 *  17. the second-proof gate: the test-only second verifier registered and activated through the Timelock; an exit
 *      inside the instant budget needs no second proof, a booked exit is refused without one, a wrong second proof is
 *      refused, the recorded one lets it book, and the booking releases after the delay,
 *  18. the main-door hold on the standing declaration: raised by anyone, the pool paused under it, governance's
 *      unpause refused while it stands (past any exit hold it brought), ended by governance's release through Gov
 *      Safe -> Timelock, and the released declaration refused a second hold.
 * Before each proven entry of flows 1 to 8 lands (deposit, transfer, withdraw, split, join, keystore register and
 * rotate, posting completion and each side of the swap), the same call is refused with InvalidProof for one changed
 * proof byte and for one changed statement word.
 * At the end no escrow is open and the pool's balance of each asset equals its unspent notes. Every check compares
 * chain state with the expected value and throws on the first mismatch, so the run exits non-zero. Run by
 * scripts/rehearse-local.sh after deploy.ts.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   OWNER_KEYS_FILE  the Safe owner keys (mode 600)
 *   TOKENS_FILE      the two rehearsal assets (scripts/rehearse-local-tokens.ts), listed by the deploy's entry policy
 *   FLOWS_OUT        where the gas table and the check list are written
 *
 * Usage:
 *   DEPLOYMENT_FILE=.. OWNER_KEYS_FILE=.. FLOWS_OUT=.. npx hardhat run scripts/rehearse-local-flows.ts --network localhost
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import {
  Interface,
  type BytesLike,
  type ContractTransactionReceipt,
  type ContractTransactionResponse,
  type Result,
} from "ethers";
import {
  ProofError,
  depositInputs,
  generateProof,
  proveKeystoreRegister,
  proveKeystoreRotate,
  type ProofData,
} from "@hisoka/prover";
import {
  fixedBase,
  noteCore,
  noteLeaf,
  postingActionParams,
  type Note,
} from "@hisoka/wallets/note";
import {
  KeystoreOp,
  actionMessage,
  keyCommit,
  leafHash,
  nextLeaf,
  registrationLeaf,
  signKeystoreAction,
  type KeystoreLeaf,
} from "@hisoka/wallets/keystore";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { CompliancePoint } from "./deploy";
import { fundingReadiness, readinessRecord } from "./funding-readiness";
import {
  Operation,
  execSafeTransaction,
  executeThroughTimelock,
  loadOwnerKeys,
  readJsonObject,
  requireEnv,
  type OwnerKeys,
  type TimelockBatch,
} from "./gov/safe";
import { assertLocalChain } from "./gov/install-safe-stack";
import { RealProofPool } from "../test/helpers/realProofPool";
import {
  accountSpender,
  freshEph,
  keySpender,
  outputNote,
  type Owned,
  type Spender,
} from "../test/helpers/noteActions";
import {
  CIRCUIT,
  CIRCUIT_DUAL_PROOF,
  CIRCUIT_POSTING,
  OPEN_CONTEXT,
  STATEMENT_LENGTH,
  assetId as assetIdOf,
  b32,
  boundParamsHash,
} from "../test/helpers/statement";
import {
  OUTPUT_LEAVES,
  payee,
  placed,
  proveSwap,
} from "../test/kage/kageChain";
import { SIDE } from "../test/kage/pairFixtures";
import { poolGuards } from "../test/helpers/poolGuards";
import { stoppedAt } from "../test/helpers/witnessStop";
import {
  AssetEntryPolicy__factory,
  DarkPool__factory,
  ExitQueue__factory,
  KageSettlement__factory,
  Keystore__factory,
  MockERC20__factory,
  SeededKeystore__factory,
  SecondProofTestVerifier__factory,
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
// Safe v1.4.1 execTransaction with safeTxGas and gasPrice zero reverts with GS013 when the inner call reverts.
const SAFE_INNER_REVERT = "GS013";
// scripts/rehearse-local-tokens.ts deploys both rehearsal assets with 6 decimals; main() checks it on chain.
const TOKEN_DECIMALS = 6n;
const UNIT = 10n ** TOKEN_DECIMALS;
const DEPOSIT = 1_000n * UNIT;
const TRANSFER = 400n * UNIT;
const WITHDRAW = 100n * UNIT;
const SPLIT = [250n * UNIT, 350n * UNIT] as const;
const ACCOUNT_DEPOSIT = 300n * UNIT;
const ACCOUNT_SPEND = 100n * UNIT;
const ROTATED_SPEND = 50n * UNIT;
const RECOVERED_SPEND = 25n * UNIT;
const POSTED = 200n * UNIT;
const POSTED_SPEND = 50n * UNIT;
const POSTED_MIN = 150n * UNIT;
const REFUNDED = 150n * UNIT;
const TAKER_DEPOSIT = 100n * UNIT;
const MAKER_DEPOSIT = 80n * UNIT;
const SWAP = {
  giveValue: 60n * UNIT,
  receivedValue: 50n * UNIT,
  takerFee: 2n * UNIT,
  makerFee: 3n * UNIT,
};
// The entry policy's pool-balance cap of each rehearsal asset at deploy (scripts/rehearse-local.sh INITIAL_CAP), and
// the cap the raise sets through the Timelock.
const INITIAL_CAP = 10_000n * UNIT;
const RAISED_CAP = 25_000n * UNIT;
// The most one deposit may bring in at deploy (scripts/rehearse-local.sh PER_DEPOSIT_CAP), and after the raise.
const DEPOSIT_CAP = 9_500n * UNIT;
const RAISED_DEPOSIT_CAP = 12_000n * UNIT;
const HATCH_WITHDRAW = 50n * UNIT;
const LAPSED_WITHDRAW = 100n * UNIT;
const SUSPENDED_WITHDRAW = 50n * UNIT;
// The exit queue's delay (deploy-config/localhost.json GUARD_EXIT_QUEUE_DELAY_SECS), and the outflow limits the
// rehearsal sets through the Timelock as shares of the pool's balance, each above its floor (2% and 10%).
const QUEUE_DELAY = 24n * HOUR;
const OUTFLOW_INSTANT_BPS = 300n;
const OUTFLOW_DAILY_BPS = 1_500n;
// The freeze (ExitControls FREEZE_WINDOW and FREEZE_SPACING), and the one-time secret whose root the deploy sets
// (scripts/rehearse-local.sh FREEZE_KEY_ROOT: the double keccak of the two shares, a one-leaf tree).
const FREEZE_WINDOW = 8n * 24n * HOUR;
const FREEZE_SPACING = 7n * 24n * HOUR;
const FREEZER_ROLE = ethers.id("FREEZER_ROLE");
const FREEZE_SHARES = [
  ethers.id("rehearsal freeze share one"),
  ethers.id("rehearsal freeze share two"),
] as const;
const FREEZE_KEY_ROOT = ethers.keccak256(
  ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "bytes32"],
      FREEZE_SHARES,
    ),
  ),
);
const FREEZE_TRIGGER = ethers.id("rehearsal trigger");
const FREEZE_EVIDENCE = ethers.id("rehearsal evidence bundle");
// The test-only second verifier's key: a second proof of word w is keccak256(abi.encode(w, key)).
const SECOND_PROOF_KEY = ethers.id("rehearsal second proof key");
// Signer indices on the anvil development mnemonic: 0 deploys and submits, 1-13 own the Safes (scripts/rehearse-local.sh).
const ALICE_INDEX = 15;
const BOB_INDEX = 16;
const CAROL_INDEX = 17;
const PAYER_INDEX = 18;
// Spend keys of the pool users: fixed scalars for the development chain only.
const ALICE_KEYS = { ask: 0xa11cen, nk: 0x8a11cen };
const BOB_KEYS = { ask: 0xb0bn, nk: 0x8b0bn };
const TAKER_KEYS = { ask: 0x7a6e4n, nk: 0x87a6e4n };
const MAKER_KEYS = { ask: 0x6d616b6n, nk: 0x86d616b6n };
const SOLVER_KEYS = { ask: 0x5011e5n, nk: 0x85011e5n };
// Carol's keystore account: its slot, account secret, address blind and nullifier scalar, the spend keys it rotates
// through (the registered one, the scheduled one, the one the recovery key restores) and its recovery key.
const ACCOUNT = {
  slot: 4242n,
  accSecret: 0x5ec2e7n,
  blind: 0xb11dn,
  nk: 0x8acc0n,
  spendSk: 0xacc0a7n,
  rotatedSk: 0xacc0a8n,
  recoveredSk: 0xacc0a9n,
  recoverySk: 0x2ec0e2n,
};
const ROTATION_DELAY = 48n * HOUR;
const REFUND_DELAY = HARD_PAUSE_DURATION + HARD_PAUSE_COOLDOWN;
const ESCROW_LIFE = HOUR;
// The registry's error for a role that is neither its governor nor its guardian.
const NOT_GUARDIAN_OR_GOVERNOR = "NotGuardianOrGovernor";

export class RehearsalMismatch extends Error {}

interface Check {
  readonly label: string;
  readonly value: string;
}

export interface GasRow {
  readonly step: string;
  readonly gasUsed: string;
  readonly txHash: string;
  readonly proveMs?: number;
}

/** A gas row, with whether its transaction also saved a tree root (the count-or-time checkpoint). */
interface ReportedGasRow extends GasRow {
  readonly rootCheckpoint: boolean;
}

/** Marks each row whose receipt carries the pool's CheckpointSaved, so rows compare only with the same flag. */
export async function withCheckpoints(
  rows: readonly GasRow[],
  poolAddr: string,
): Promise<ReportedGasRow[]> {
  const checkpointSaved = ethers.id("CheckpointSaved(bytes32,uint256)");
  const reported: ReportedGasRow[] = [];
  for (const row of rows) {
    const receipt = await ethers.provider.getTransactionReceipt(row.txHash);
    if (receipt === null) {
      throw new RehearsalMismatch(`${row.step}: no receipt for ${row.txHash}`);
    }
    reported.push({
      ...row,
      rootCheckpoint: receipt.logs.some(
        (log) => log.address === poolAddr && log.topics[0] === checkpointSaved,
      ),
    });
  }
  return reported;
}

export const checks: Check[] = [];
const gas: GasRow[] = [];

export function check(label: string, got: unknown, want: unknown): void {
  const g = String(got);
  const w = String(want);
  if (g !== w) {
    throw new RehearsalMismatch(`${label}: got ${g}, want ${w}`);
  }
  checks.push({ label, value: g });
  console.log(`  [ok] ${label} = ${g}`);
}

export function stringField(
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
export async function revertName(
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

export async function chainNow(): Promise<bigint> {
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new RehearsalMismatch("no latest block");
  return BigInt(block.timestamp);
}

export async function timed<T>(body: () => Promise<T>): Promise<[T, number]> {
  const start = Date.now();
  const value = await body();
  return [value, Date.now() - start];
}

export async function mined(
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
function withdrawTx(
  pool: DarkPool,
  submitter: HardhatEthersSigner,
  proof: ProofData,
): Promise<ContractTransactionResponse> {
  return pool
    .connect(submitter)
    .withdraw(proof.proof, proof.publicInputs, OPEN_CONTEXT, ethers.ZeroHash);
}

function sendWithdraw(
  pool: DarkPool,
  submitter: HardhatEthersSigner,
  proof: ProofData,
): Promise<ContractTransactionReceipt> {
  return mined("withdraw", withdrawTx(pool, submitter, proof));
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

/**
 * The two refusals a proven entry owes before it lands: `call` reverts InvalidProof for the proof with its last byte
 * changed, and again for the honest proof with statement word `word` changed. A word is picked that no check of the
 * contract reads before the verifier.
 */
export async function provenOnly(
  label: string,
  iface: Interface,
  made: { proof: BytesLike; publicInputs: readonly string[] },
  word: number,
  call: (proof: string, publicInputs: string[]) => Promise<unknown>,
): Promise<void> {
  const flipped = ethers.getBytesCopy(made.proof);
  flipped[flipped.length - 1] ^= 1;
  check(
    `${label}: one changed proof byte refused with`,
    (
      await revertName(
        call(ethers.hexlify(flipped), [...made.publicInputs]),
        iface,
      )
    ).name,
    "InvalidProof",
  );
  const words = [...made.publicInputs];
  words[word] = b32(BigInt(words[word]) ^ 1n);
  check(
    `${label}: statement word ${word} changed refused with`,
    (await revertName(call(ethers.hexlify(made.proof), words), iface)).name,
    "InvalidProof",
  );
}

/** Where Authorize refuses a spend whose signer the account's keystore leaf does not name. */
const NOT_THE_LIVE_KEY =
  "Authorize: keystore_is_account * (key_commit - live) === 0;";
/** Where SchnorrVerify refuses a signature that is not the signer key's. */
export const NOT_THE_SIGNER = "SchnorrVerify: sig_r[0] === r_calc[0];";

/** The circuit line that refuses `attempt` (a proof), or "proven"; any other failure is a mismatch. */
export async function circuitRefusal(
  attempt: () => Promise<unknown>,
): Promise<string> {
  try {
    await attempt();
  } catch (error) {
    if (error instanceof ProofError) {
      console.log(`    (${error.message.split("\n")[0]})`);
      return stoppedAt(error);
    }
    throw new RehearsalMismatch(
      `the proof failed outside its circuit: ${String(error)}`,
    );
  }
  return "proven";
}

/** The deploy's queued Timelock batch from its record, with the operation id the record names. */
export function governanceQueue(record: Record<string, unknown>): {
  batch: TimelockBatch;
  operationId: string;
  labels: string[];
} {
  const governance = record.governance as
    | {
        queue?: {
          calls?: {
            label: string;
            target: string;
            value: string;
            data: string;
          }[];
          batch?: { predecessor: string; salt: string; operationId: string };
        };
      }
    | undefined;
  const calls = governance?.queue?.calls;
  const batch = governance?.queue?.batch;
  if (calls === undefined || batch === undefined || calls.length === 0) {
    throw new RehearsalMismatch("deployment record has no governance.queue.");
  }
  return {
    batch: {
      calls: calls.map((call) => ({
        to: ethers.getAddress(call.target),
        value: BigInt(call.value),
        data: call.data,
      })),
      predecessor: batch.predecessor,
      salt: batch.salt,
    },
    operationId: batch.operationId,
    labels: calls.map((call) => call.label),
  };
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

/** Reads of "latest" the provider may answer from its short block cache before a mined block shows. */
const FRESH_READS = 10;
const FRESH_READ_MS = 300;

/** Mines one block stamped `target` (or one second past the latest, if later), and waits until "latest" reads it,
 *  so a proof built right after the warp takes its time from that block. */
export async function warpTo(target: bigint): Promise<void> {
  const now = await chainNow();
  const stamp = target > now ? target : now + 1n;
  await ethers.provider.send("evm_setNextBlockTimestamp", [Number(stamp)]);
  await ethers.provider.send("evm_mine", []);
  for (let i = 0; i < FRESH_READS; i++) {
    if ((await chainNow()) >= stamp) return;
    await new Promise((resolve) => setTimeout(resolve, FRESH_READ_MS));
  }
  throw new RehearsalMismatch(
    `the block mined at ${stamp} is not the latest after ${FRESH_READS} reads`,
  );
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

/** Runs one batch through the Gov Safe and the Timelock: schedules it, checks the Timelock refuses it before the
 *  stage-0 delay, then warps past the delay and executes it; returns the gas of both Safe transactions. */
export function timelockGovernor(ctx: {
  readonly govSafe: string;
  readonly timelock: string;
  readonly keys: OwnerKeys;
  readonly submitter: HardhatEthersSigner;
}) {
  const { govSafe, timelock, keys, submitter } = ctx;
  const readTimelock = TimelockController__factory.connect(
    timelock,
    ethers.provider,
  );
  return async (args: {
    label: string;
    batch: TimelockBatch;
    expectedOperationId?: string;
  }): Promise<GasRow[]> => {
    const run = (waitForDelay: boolean) =>
      executeThroughTimelock({
        safe: govSafe,
        timelock,
        batch: args.batch,
        keys,
        submitter,
        dryRun: false,
        waitForDelay,
        label: args.label,
        log: (line) => console.log(line),
      });
    const scheduledRun = await run(false);
    check(
      `${args.label}: outcome after scheduling`,
      scheduledRun.outcome,
      "scheduled",
    );
    if (args.expectedOperationId !== undefined) {
      check(
        `${args.label}: Timelock operation id is the recorded one`,
        scheduledRun.operationId,
        args.expectedOperationId,
      );
    }
    const [scheduleTx] = scheduledRun.safeExecutions;
    if (
      scheduleTx === undefined ||
      scheduleTx.txHash === null ||
      scheduledRun.readyAt === null
    ) {
      throw new RehearsalMismatch(`${args.label}: the schedule sent nothing`);
    }
    check(
      `${args.label}: ready one stage-0 delay after scheduling`,
      scheduledRun.readyAt,
      (await blockTime(scheduleTx.txHash)) + STAGE0_DELAY,
    );
    const executeData = readTimelock.interface.encodeFunctionData(
      "executeBatch",
      [
        args.batch.calls.map((call) => call.to),
        args.batch.calls.map(() => 0n),
        args.batch.calls.map((call) => call.data),
        args.batch.predecessor,
        args.batch.salt,
      ],
    );
    const early = await revertName(
      ethers.provider.call({ from: govSafe, to: timelock, data: executeData }),
      readTimelock.interface,
    );
    check(
      `${args.label}: execute before the delay refused with`,
      early.name,
      "TimelockUnexpectedOperationState",
    );
    await warpTo(scheduledRun.readyAt);
    const executed = await run(true);
    check(
      `${args.label}: outcome after the delay`,
      executed.outcome,
      "executed",
    );
    const [executeTx] = executed.safeExecutions;
    if (executeTx === undefined || executeTx.txHash === null) {
      throw new RehearsalMismatch(`${args.label}: the execute sent nothing`);
    }
    return [
      {
        step: `${args.label} schedule (Gov Safe -> Timelock)`,
        gasUsed: scheduleTx.gasUsed.toString(),
        txHash: scheduleTx.txHash,
      },
      {
        step: `${args.label} execute (Gov Safe -> Timelock)`,
        gasUsed: executeTx.gasUsed.toString(),
        txHash: executeTx.txHash,
      },
    ];
  };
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
  if (signers.length <= PAYER_INDEX) {
    throw new RehearsalMismatch(
      `the node exposes ${signers.length} accounts; start anvil with --accounts ${PAYER_INDEX + 1} or more.`,
    );
  }
  const submitter = signers[0];
  const alice = signers[ALICE_INDEX];
  const bob = signers[BOB_INDEX];
  const carol = signers[CAROL_INDEX];
  const payer = signers[PAYER_INDEX];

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

  const governThroughTimelock = timelockGovernor({
    govSafe,
    timelock,
    keys,
    submitter,
  });

  const tokens = readJsonObject(requireEnv("TOKENS_FILE"), "TOKENS_FILE");
  const tokenAddr = ethers.getAddress(String(tokens.give));
  const wantAddr = ethers.getAddress(String(tokens.want));
  const token: MockERC20 = MockERC20__factory.connect(tokenAddr, submitter);
  const want: MockERC20 = MockERC20__factory.connect(wantAddr, submitter);
  check("give asset decimals", await token.decimals(), TOKEN_DECIMALS);
  check("want asset decimals", await want.decimals(), TOKEN_DECIMALS);
  const balanceOf = (who: string) => token.balanceOf(who);
  /** Issues `amount` of `asset` to the submitter and approves exactly that to the pool, for one deposit. */
  const fund = async (asset: MockERC20, amount: bigint): Promise<void> => {
    await mined("mint", asset.mint(submitter.address, amount));
    await mined("approve", asset.approve(poolAddr, amount));
  };

  console.log("0. Governance batch, then funding readiness");
  const readiness = readinessRecord(record);
  const queued = governanceQueue(record);
  check(
    "queued batch holds the standby, the Kage registration, two listings with their caps, the exit queue, two outflow limits, the freeze grant, its sunset and secret root, the policy install and the pool's opening",
    queued.labels.length,
    14,
  );
  const openBefore = (await fundingReadiness(readiness, ethers.provider))
    .filter((c) => !c.ok)
    .map((c) => c.label);
  check(
    "funding readiness before the batch: every check but the keystore wiring open",
    openBefore.length,
    12,
  );
  check(
    "funding readiness before the batch: the guards among the open checks",
    [
      "pool pays through the recorded exit queue",
      `asset ${tokenAddr} outflow limits as recorded`,
      `asset ${wantAddr} outflow limits as recorded`,
      "the recorded freeze Safe holds the freeze",
      "the freeze power ends at the recorded sunset, still ahead",
    ].every((label) => openBefore.includes(label)),
    true,
  );
  check(
    "pool has no entry policy before the batch",
    await pool.assetPolicy(),
    ethers.ZeroAddress,
  );
  const launchPauseTx = await safeCall(
    "guardian launch pause",
    guardianSafe,
    poolAddr,
    iface.encodeFunctionData("pause"),
    keys,
    submitter,
  );
  gas.push({
    step: "launch soft pause (guardian Safe)",
    ...asRow(launchPauseTx),
  });
  const launchDeposit = await revertName(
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
    "deposit before the batch, under the launch pause, refused with",
    launchDeposit.name,
    "EnforcedPause",
  );
  const queueRun = await governThroughTimelock({
    label: "deploy queue",
    batch: queued.batch,
    expectedOperationId: queued.operationId,
  });
  gas.push(...queueRun);
  check("pool open once the batch has run", await pool.paused(), false);
  const readyAfter = await fundingReadiness(readiness, ethers.provider);
  for (const c of readyAfter) {
    check(`funding readiness: ${c.label}`, c.ok ? "ok" : c.detail, "ok");
  }
  const policy = AssetEntryPolicy__factory.connect(
    stringField(record, "contracts", "assetEntryPolicy"),
    ethers.provider,
  );
  for (const asset of [tokenAddr, wantAddr]) {
    check(
      `asset ${asset} pool cap after the batch`,
      (await policy.ruleOf(asset)).poolCap,
      INITIAL_CAP,
    );
  }

  await mined("mint", token.mint(alice.address, DEPOSIT));
  await mined("approve", token.connect(alice).approve(poolAddr, DEPOSIT));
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
  const assetWant = assetIdOf(wantAddr, chainId);
  const aliceKey = await keySpender(ALICE_KEYS.ask, ALICE_KEYS.nk);
  const bobKey = await keySpender(BOB_KEYS.ask, BOB_KEYS.nk);
  const unspent = new Map<string, Owned>();

  /** Mines `tx`, records its gas and follows its leaves into the mirror. */
  const landTx = async (
    step: string,
    tx: Promise<ContractTransactionResponse>,
    proveMs?: number,
  ): Promise<{ receipt: ContractTransactionReceipt; leaves: number[] }> => {
    const receipt = await mined(step, tx);
    gas.push({
      step,
      gasUsed: receipt.gasUsed.toString(),
      txHash: receipt.hash,
      ...(proveMs === undefined ? {} : { proveMs }),
    });
    return { receipt, leaves: await rp.mirror.follow(receipt) };
  };

  /** Proves and lands a deposit of `value` of `asset` to `owner`, funded by the submitter. */
  const depositFor = async (
    step: string,
    owner: Spender,
    value: bigint,
    asset: bigint,
  ): Promise<Owned> => {
    const [made, ms] = await timed(() =>
      rp.depositProof(owner, value, OPEN_CONTEXT, undefined, asset),
    );
    const landed = await landTx(
      step,
      pool.deposit(made.proof.proof, made.proof.publicInputs, OPEN_CONTEXT),
      ms,
    );
    return ownedAt(rp, landed.leaves, made.note, owner, step);
  };
  console.log("1. Deposit");
  const [deposit, depositMs] = await timed(() =>
    rp.depositProof(aliceKey, DEPOSIT),
  );
  await provenOnly("deposit", iface, deposit.proof, 3, (proof, words) =>
    pool.connect(alice).deposit.staticCall(proof, words, OPEN_CONTEXT),
  );
  const depositLanded = await landTx(
    "deposit",
    pool
      .connect(alice)
      .deposit(deposit.proof.proof, deposit.proof.publicInputs, OPEN_CONTEXT),
    depositMs,
  );
  check("pool balance after deposit", await balanceOf(poolAddr), DEPOSIT);
  let aliceNote = await ownedAt(
    rp,
    depositLanded.leaves,
    deposit.note,
    aliceKey,
    "alice deposit",
  );
  check("alice note value after deposit", aliceNote.note.value, DEPOSIT);

  console.log("2. Private transfer");
  const [transfer, transferMs] = await timed(() =>
    rp.transferProof(aliceNote, bobKey, TRANSFER),
  );
  await provenOnly(
    "privateTransfer",
    iface,
    transfer.proof,
    6,
    (proof, words) =>
      pool
        .connect(alice)
        .privateTransfer.staticCall(proof, words, OPEN_CONTEXT),
  );
  const transferLanded = await landTx(
    "privateTransfer",
    pool
      .connect(alice)
      .privateTransfer(
        transfer.proof.proof,
        transfer.proof.publicInputs,
        OPEN_CONTEXT,
      ),
    transferMs,
  );
  let bobNote = await ownedAt(
    rp,
    transferLanded.leaves,
    transfer.payNote,
    bobKey,
    "bob payment",
  );
  aliceNote = await ownedAt(
    rp,
    transferLanded.leaves,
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
  await provenOnly("withdraw", iface, withdraw.proof, 8, (proof, words) =>
    pool
      .connect(bob)
      .withdraw.staticCall(proof, words, OPEN_CONTEXT, ethers.ZeroHash),
  );
  const withdrawLanded = await landTx(
    "withdraw",
    withdrawTx(pool, bob, withdraw.proof),
    withdrawMs,
  );
  bobNote = await ownedAt(
    rp,
    withdrawLanded.leaves,
    withdraw.change.note,
    bobKey,
    "bob withdraw change",
  );
  check(
    "bob token balance after withdraw",
    await balanceOf(bob.address),
    WITHDRAW,
  );
  check(
    "pool balance after withdraw",
    await balanceOf(poolAddr),
    DEPOSIT - WITHDRAW,
  );
  check(
    "bob note value after withdraw",
    bobNote.note.value,
    TRANSFER - WITHDRAW,
  );

  console.log("4. Split, then join");
  const [split, splitMs] = await timed(() => rp.splitProof(aliceNote, SPLIT));
  await provenOnly("split", iface, split.proof, 6, (proof, words) =>
    pool.connect(alice).split.staticCall(proof, words, OPEN_CONTEXT),
  );
  const splitLanded = await landTx(
    "split",
    pool
      .connect(alice)
      .split(split.proof.proof, split.proof.publicInputs, OPEN_CONTEXT),
    splitMs,
  );
  const halves = await Promise.all(
    split.outputs.map((o, i) =>
      ownedAt(rp, splitLanded.leaves, o.note, aliceKey, `split half ${i}`),
    ),
  );
  check("split inserts two notes", splitLanded.leaves.length, 2);
  check(
    "split halves hold the input value",
    halves[0].note.value + halves[1].note.value,
    aliceNote.note.value,
  );
  check(
    "split spends the input's nullifier",
    await pool.isNullifierSpent(split.proof.publicInputs[6]),
    true,
  );
  const [lower, higher] =
    halves[0].index < halves[1].index ? halves : [halves[1], halves[0]];
  const [join, joinMs] = await timed(() => rp.joinProof(lower, higher));
  await provenOnly("join", iface, join.proof, 6, (proof, words) =>
    pool.connect(alice).join.staticCall(proof, words, OPEN_CONTEXT),
  );
  const joinLanded = await landTx(
    "join",
    pool
      .connect(alice)
      .join(join.proof.proof, join.proof.publicInputs, OPEN_CONTEXT),
    joinMs,
  );
  aliceNote = await ownedAt(
    rp,
    joinLanded.leaves,
    join.output.note,
    aliceKey,
    "alice joined note",
  );
  check(
    "joined note holds both halves",
    aliceNote.note.value,
    DEPOSIT - TRANSFER,
  );
  check(
    "pool balance unchanged by split and join",
    await balanceOf(poolAddr),
    DEPOSIT - WITHDRAW,
  );

  console.log("5. Keystore account: register, deposit, spend");
  const keystore = Keystore__factory.connect(
    stringField(record, "keystore", "live"),
    submitter,
  );
  let accountKey = await accountSpender({
    ask: ACCOUNT.spendSk,
    slot: ACCOUNT.slot,
    accSecret: ACCOUNT.accSecret,
    blind: ACCOUNT.blind,
    nk: ACCOUNT.nk,
  });
  const recoveryKey = await fixedBase(ACCOUNT.recoverySk);
  rp.accountLeaf = await registrationLeaf({
    slot: ACCOUNT.slot,
    accSecret: ACCOUNT.accSecret,
    spendKey: accountKey.ak,
    recoveryKey,
  });
  const [registration, registerMs] = await timed(() =>
    proveKeystoreRegister({
      slot: ACCOUNT.slot,
      path: rp.ksTree.path(ACCOUNT.slot),
      accSecret: ACCOUNT.accSecret,
      spendKey: accountKey.ak,
      recoveryKey,
    }),
  );
  await provenOnly(
    "keystore register",
    keystore.interface,
    registration,
    3,
    (proof, words) => keystore.register.staticCall(proof, words),
  );
  await landTx(
    "keystore register",
    keystore.register(registration.proof, registration.publicInputs),
    registerMs,
  );
  await rp.ksTree.set(ACCOUNT.slot, await leafHash(rp.accountLeaf));
  check(
    "keystore root after the registration",
    await keystore.currentRoot(),
    b32(rp.ksTree.root()),
  );
  await fund(token, ACCOUNT_DEPOSIT);
  let accountNote = await depositFor(
    "deposit to a keystore account",
    accountKey,
    ACCOUNT_DEPOSIT,
    rp.asset,
  );
  /** A withdraw of `value` from the account's note to carol under the keystore's current root. */
  const accountSpend = async (step: string, value: bigint): Promise<void> => {
    const before = await balanceOf(carol.address);
    const [spend, spendMs] = await timed(() =>
      rp.withdrawProof({
        input: accountNote,
        value,
        recipient: carol.address,
      }),
    );
    check(
      `${step}: proof is made under the keystore's current root`,
      spend.proof.publicInputs[2],
      await keystore.currentRoot(),
    );
    const landed = await landTx(
      step,
      withdrawTx(pool, carol, spend.proof),
      spendMs,
    );
    check(
      `${step}: carol receives`,
      (await balanceOf(carol.address)) - before,
      value,
    );
    accountNote = await ownedAt(
      rp,
      landed.leaves,
      spend.change.note,
      accountKey,
      `${step} change`,
    );
  };
  await accountSpend("withdraw by a keystore account", ACCOUNT_SPEND);
  check(
    "account change keeps the account's owner",
    accountNote.note.owner,
    accountKey.owner,
  );

  console.log(
    "6. Keystore rotation after 48 h, recovery cancelled, recovery after 48 h",
  );
  /** Proves and lands one signed keystore mutation of the account at the chain's current time. */
  const keystoreAction = async (
    step: string,
    op: KeystoreOp,
    signerSk: bigint,
    newCommit: bigint,
  ): Promise<{ leaf: KeystoreLeaf; now: bigint }> => {
    const leaf = rp.accountLeaf;
    if (leaf === undefined) {
      throw new RehearsalMismatch(`${step}: the account has no keystore leaf`);
    }
    const now = await chainNow();
    const next = nextLeaf(op, leaf, now, newCommit);
    const signature = await signKeystoreAction(
      signerSk,
      await actionMessage({
        chainId,
        op,
        slot: ACCOUNT.slot,
        oldLeaf: await leafHash(leaf),
        newLeaf: await leafHash(next),
      }),
    );
    const [proof, proveMs] = await timed(async () =>
      proveKeystoreRotate({
        chainId,
        slot: ACCOUNT.slot,
        now,
        op,
        path: rp.ksTree.path(ACCOUNT.slot),
        leaf,
        signer: await fixedBase(signerSk),
        signature,
        newCommit,
      }),
    );
    await provenOnly(step, keystore.interface, proof, 6, (changed, words) =>
      keystore.rotate.staticCall(changed, words),
    );
    await landTx(
      step,
      keystore.rotate(proof.proof, proof.publicInputs),
      proveMs,
    );
    await rp.ksTree.set(ACCOUNT.slot, await leafHash(next));
    rp.accountLeaf = next;
    check(
      `${step}: keystore root follows the leaf`,
      await keystore.currentRoot(),
      b32(rp.ksTree.root()),
    );
    return { leaf: next, now };
  };
  const accountAuthority = accountKey.ak;
  const accountOwnedBy = async (ask: bigint): Promise<Spender> =>
    accountSpender({
      ask,
      slot: ACCOUNT.slot,
      accSecret: ACCOUNT.accSecret,
      blind: ACCOUNT.blind,
      nk: ACCOUNT.nk,
      authority: accountAuthority,
    });
  const accountId = accountKey.account?.accountId;
  if (accountId === undefined) {
    throw new RehearsalMismatch("the account spender carries no account id");
  }
  const rotatedKey = await accountOwnedBy(ACCOUNT.rotatedSk);
  check(
    "a rotated spend key keeps the account's address",
    rotatedKey.owner,
    accountKey.owner,
  );
  const rotation = await keystoreAction(
    "keystore rotate schedule",
    KeystoreOp.Schedule,
    ACCOUNT.spendSk,
    await keyCommit(accountId, rotatedKey.ak),
  );
  check(
    "scheduled key goes live 48 h after the schedule",
    rotation.leaf.pendingEta,
    rotation.now + ROTATION_DELAY,
  );
  check(
    "a spend signed by the scheduled key before its eta cannot be proven",
    await circuitRefusal(() =>
      rp.withdrawProof({
        input: { ...accountNote, owner: rotatedKey },
        value: ROTATED_SPEND,
        recipient: carol.address,
      }),
    ),
    NOT_THE_LIVE_KEY,
  );
  await warpTo(rotation.leaf.pendingEta);
  accountKey = rotatedKey;
  accountNote = { ...accountNote, owner: accountKey };
  await accountSpend("withdraw by the rotated key", ROTATED_SPEND);
  check(
    "a spend signed by the retired key cannot be proven",
    await circuitRefusal(async () =>
      rp.withdrawProof({
        input: { ...accountNote, owner: await accountOwnedBy(ACCOUNT.spendSk) },
        value: ROTATED_SPEND,
        recipient: carol.address,
      }),
    ),
    NOT_THE_LIVE_KEY,
  );
  const recoveredKey = await accountOwnedBy(ACCOUNT.recoveredSk);
  const recoveredCommit = await keyCommit(accountId, recoveredKey.ak);
  const recovery = await keystoreAction(
    "keystore recovery",
    KeystoreOp.Recover,
    ACCOUNT.recoverySk,
    recoveredCommit,
  );
  check(
    "recovery waits 48 h",
    recovery.leaf.pendingEta,
    recovery.now + ROTATION_DELAY,
  );
  const cancelled = await keystoreAction(
    "keystore cancel by the live key",
    KeystoreOp.Cancel,
    ACCOUNT.rotatedSk,
    0n,
  );
  check("cancel clears the pending key", cancelled.leaf.pendingCommit, 0n);
  check("cancel clears the pending eta", cancelled.leaf.pendingEta, 0n);
  await warpTo((await chainNow()) + ROTATION_DELAY);
  check(
    "a cancelled recovery never goes live: its key cannot prove a spend",
    await circuitRefusal(() =>
      rp.withdrawProof({
        input: { ...accountNote, owner: recoveredKey },
        value: RECOVERED_SPEND,
        recipient: carol.address,
      }),
    ),
    NOT_THE_LIVE_KEY,
  );
  const secondRecovery = await keystoreAction(
    "keystore recovery (second)",
    KeystoreOp.Recover,
    ACCOUNT.recoverySk,
    recoveredCommit,
  );
  await warpTo(secondRecovery.leaf.pendingEta);
  accountKey = recoveredKey;
  accountNote = { ...accountNote, owner: accountKey };
  await accountSpend("withdraw by the recovered key", RECOVERED_SPEND);
  check(
    "account note after its spends",
    accountNote.note.value,
    ACCOUNT_DEPOSIT - ACCOUNT_SPEND - ROTATED_SPEND - RECOVERED_SPEND,
  );

  console.log(
    "7. Posting escrow: completed by anyone, spent by the payee; a second escrow left open",
  );
  /** Bob's partial note, the terms a payer escrows into it and his posting proof over those terms. */
  const posting = async (minValue: bigint, expiry: bigint) => {
    const eph = freshEph();
    const note = await outputNote({
      c: rp.c,
      eph,
      owner: bobKey.owner,
      assetId: 0n,
      value: 0n,
      parents: 0n,
    });
    const terms = {
      core: await noteCore(note),
      assetId: rp.asset,
      minValue,
      refundTo: payer.address,
      expiry,
    };
    const bound = boundParamsHash({
      chainId,
      pool: poolAddr,
      circuitId: CIRCUIT_POSTING,
      ctx: OPEN_CONTEXT,
      actionParams: postingActionParams(
        terms.core,
        terms.assetId,
        terms.minValue,
        terms.refundTo,
        terms.expiry,
      ),
    });
    const [proof, proveMs] = await timed(() =>
      generateProof(
        "posting",
        depositInputs({
          boundParamsHash: bound,
          compliancePk: rp.c,
          note,
          isAccount: false,
          ak: bobKey.ak,
          handle: 0n,
          nkPub: bobKey.nkPub,
          ownerTag: bobKey.ownerTag,
          eph,
        }),
      ),
    );
    check(
      "posting proof states the note's core",
      proof.publicInputs[3],
      b32(terms.core),
    );
    return {
      note,
      terms,
      proveMs,
      posted: {
        proof: proof.proof,
        publicInputs: proof.publicInputs,
        ctx: OPEN_CONTEXT,
      },
    };
  };
  const pay = async (
    step: string,
    terms: Awaited<ReturnType<typeof posting>>["terms"],
    value: bigint,
  ): Promise<void> => {
    await mined("mint", token.mint(payer.address, value));
    await mined("approve", token.connect(payer).approve(poolAddr, value));
    await landTx(step, pool.connect(payer).payPosting(terms, value));
  };
  const firstPosting = await posting(
    POSTED_MIN,
    (await chainNow()) + 24n * HOUR,
  );
  const poolBeforeEscrow = await balanceOf(poolAddr);
  await pay("payPosting", firstPosting.terms, POSTED);
  check(
    "escrow holds the payment in the pool",
    (await balanceOf(poolAddr)) - poolBeforeEscrow,
    POSTED,
  );
  await provenOnly(
    "completePosting",
    iface,
    firstPosting.posted,
    4,
    (proof, publicInputs) =>
      pool.completePosting.staticCall(firstPosting.terms, POSTED, {
        ...firstPosting.posted,
        proof,
        publicInputs,
      }),
  );
  const completion = await landTx(
    "completePosting",
    pool.completePosting(firstPosting.terms, POSTED, firstPosting.posted),
    firstPosting.proveMs,
  );
  check("completion inserts one note", completion.leaves.length, 1);
  const completed: Note = {
    ...firstPosting.note,
    assetId: rp.asset,
    value: POSTED,
  };
  let postedNote = await ownedAt(
    rp,
    completion.leaves,
    completed,
    bobKey,
    "bob completed note",
  );
  const completedEvents = completion.receipt.logs
    .map((log) => {
      try {
        return iface.parseLog(log);
      } catch {
        return null;
      }
    })
    .filter((e) => e?.name === "NoteCompleted");
  check(
    "completion names its core",
    completedEvents[0]?.args.core,
    b32(firstPosting.terms.core),
  );
  const bobBeforePosted = await balanceOf(bob.address);
  const [postedSpend, postedSpendMs] = await timed(() =>
    rp.withdrawProof({
      input: postedNote,
      value: POSTED_SPEND,
      recipient: bob.address,
    }),
  );
  const postedSpendLanded = await landTx(
    "withdraw of a completed note",
    withdrawTx(pool, bob, postedSpend.proof),
    postedSpendMs,
  );
  check(
    "bob receives from his completed note",
    (await balanceOf(bob.address)) - bobBeforePosted,
    POSTED_SPEND,
  );
  postedNote = await ownedAt(
    rp,
    postedSpendLanded.leaves,
    postedSpend.change.note,
    bobKey,
    "bob completed-note change",
  );
  const secondPosting = await posting(
    REFUNDED,
    (await chainNow()) + ESCROW_LIFE,
  );
  await pay("payPosting (left open)", secondPosting.terms, REFUNDED);
  const earlyRefund = await revertName(
    pool.refundPosting.staticCall(secondPosting.terms, REFUNDED),
    iface,
  );
  check(
    "refund before it opens refused with",
    earlyRefund.name,
    "PostingRefundNotOpen",
  );
  check(
    "refund opens one closure episode plus the cooldown after the expiry",
    earlyRefund.args[1],
    secondPosting.terms.expiry + REFUND_DELAY,
  );
  await warpTo(secondPosting.terms.expiry + 1n);
  const lateRefund = await revertName(
    pool.refundPosting.staticCall(secondPosting.terms, REFUNDED),
    iface,
  );
  check(
    "refund just past the expiry still refused with",
    lateRefund.name,
    "PostingRefundNotOpen",
  );

  console.log("8. Kage private swap through the registered module");
  const settlement = KageSettlement__factory.connect(
    stringField(record, "kage", "settlement"),
    submitter,
  );
  const takerKey = await keySpender(TAKER_KEYS.ask, TAKER_KEYS.nk);
  const makerKey = await keySpender(MAKER_KEYS.ask, MAKER_KEYS.nk);
  const solver = await payee(SOLVER_KEYS.ask, SOLVER_KEYS.nk);
  await fund(token, TAKER_DEPOSIT);
  const takerNote = await depositFor(
    "Kage taker deposit",
    takerKey,
    TAKER_DEPOSIT,
    rp.asset,
  );
  await fund(want, MAKER_DEPOSIT);
  const makerNote = await depositFor(
    "Kage maker deposit",
    makerKey,
    MAKER_DEPOSIT,
    assetWant,
  );
  const giveBefore = await balanceOf(poolAddr);
  const wantBefore = await want.balanceOf(poolAddr);
  const [swap, swapMs] = await timed(() =>
    proveSwap(
      { rp, settlement },
      { taker: takerNote, maker: makerNote, solver, ...SWAP },
    ),
  );
  await provenOnly(
    "Kage settleSwap, taker side",
    iface,
    swap.taker,
    SIDE.change,
    (proof, publicInputs) =>
      settlement.settleSwap.staticCall(
        { ...swap.taker, proof, publicInputs },
        swap.maker,
      ),
  );
  await provenOnly(
    "Kage settleSwap, maker side",
    iface,
    swap.maker,
    SIDE.change,
    (proof, publicInputs) =>
      settlement.settleSwap.staticCall(swap.taker, {
        ...swap.maker,
        proof,
        publicInputs,
      }),
  );
  const settled = await landTx(
    "Kage settleSwap",
    settlement.settleSwap(swap.taker, swap.maker),
    swapMs,
  );
  check("settlement inserts six notes", settled.leaves.length, 6);
  for (const side of ["taker", "maker"] as const) {
    check(
      `settlement spends the ${side}'s nullifier`,
      await pool.isNullifierSpent(swap[side].publicInputs[SIDE.nullifier]),
      true,
    );
  }
  check(
    "settlement moves no give asset",
    await balanceOf(poolAddr),
    giveBefore,
  );
  check(
    "settlement moves no want asset",
    await want.balanceOf(poolAddr),
    wantBefore,
  );
  OUTPUT_LEAVES.forEach(({ side, at }, i) =>
    check(
      `settlement output ${i} is inserted as the ${side} statement's leaf`,
      b32(rp.mirror.getLeaf(settled.leaves[i])?.leaf ?? 0n),
      swap[side].publicInputs[at],
    ),
  );
  placed(swap, settled.leaves).forEach((o, i) =>
    unspent.set(`swap output ${i}`, o),
  );

  console.log(
    "9. Deposit refused at its pool cap, accepted after a raise through the Timelock",
  );
  const heldBeforeCap = await balanceOf(poolAddr);
  const overCapDeposit = INITIAL_CAP - heldBeforeCap + UNIT;
  await fund(token, overCapDeposit);
  const [capped, cappedMs] = await timed(() =>
    rp.depositProof(aliceKey, overCapDeposit),
  );
  const capRefusal = await revertName(
    pool.deposit.staticCall(
      capped.proof.proof,
      capped.proof.publicInputs,
      OPEN_CONTEXT,
    ),
    policy.interface,
  );
  check(
    "deposit over the pool cap refused with",
    capRefusal.name,
    "EntryCapExceeded",
  );
  check("cap refusal names the cap", capRefusal.args[1], INITIAL_CAP);
  check(
    "cap refusal names the pool's holding",
    capRefusal.args[2],
    heldBeforeCap,
  );
  check("cap refusal names the deposit", capRefusal.args[3], overCapDeposit);
  check(
    "the over-pool-cap deposit is within the per-deposit cap",
    overCapDeposit <= DEPOSIT_CAP,
    true,
  );
  // One deposit above the per-deposit cap, inside the pool's room once the pool cap is raised.
  const bigDeposit = DEPOSIT_CAP + UNIT;
  const [big] = await timed(() => rp.depositProof(aliceKey, bigDeposit));
  const simulateBig = (from: string) =>
    ethers.provider.call({
      from,
      to: poolAddr,
      data: iface.encodeFunctionData("deposit", [
        big.proof.proof,
        big.proof.publicInputs,
        OPEN_CONTEXT,
      ]),
    });
  await fund(token, bigDeposit);
  const depositCapRefusal = await revertName(
    simulateBig(submitter.address),
    policy.interface,
  );
  check(
    "deposit over the per-deposit cap refused with",
    depositCapRefusal.name,
    "EntryAboveDepositCap",
  );
  check(
    "per-deposit refusal names the cap",
    depositCapRefusal.args[1],
    DEPOSIT_CAP,
  );
  check(
    "per-deposit refusal names the deposit",
    depositCapRefusal.args[2],
    bigDeposit,
  );
  const lowerAbove = await revertName(
    ethers.provider.call({
      from: guardianSafe,
      to: await policy.getAddress(),
      data: policy.interface.encodeFunctionData("lowerCaps", [
        tokenAddr,
        RAISED_DEPOSIT_CAP,
        RAISED_CAP,
      ]),
    }),
    policy.interface,
  );
  check(
    "guardian step up through lowerCaps refused with",
    lowerAbove.name,
    "CapRaiseRefused",
  );
  const setCap = policy.interface.encodeFunctionData("setCaps", [
    tokenAddr,
    RAISED_DEPOSIT_CAP,
    RAISED_CAP,
  ]);
  const guardianRaise = await revertName(
    ethers.provider.call({
      from: guardianSafe,
      to: await policy.getAddress(),
      data: setCap,
    }),
    policy.interface,
  );
  check(
    "guardian raise of a cap refused with",
    guardianRaise.name,
    "AccessControlUnauthorizedAccount",
  );
  gas.push(
    ...(await governThroughTimelock({
      label: "cap raise",
      batch: {
        calls: [{ to: await policy.getAddress(), value: 0n, data: setCap }],
        predecessor: ethers.ZeroHash,
        salt: ethers.id("local-rehearsal-cap-raise"),
      },
    })),
  );
  check(
    "cap after the raise",
    (await policy.ruleOf(tokenAddr)).poolCap,
    RAISED_CAP,
  );
  check(
    "per-deposit cap after the raise",
    (await policy.ruleOf(tokenAddr)).depositCap,
    RAISED_DEPOSIT_CAP,
  );
  check(
    "deposit over the old per-deposit cap simulates through after the raise",
    (await simulateBig(submitter.address)) !== undefined,
    true,
  );
  const cappedLanded = await landTx(
    "deposit after the cap raise",
    pool.deposit(capped.proof.proof, capped.proof.publicInputs, OPEN_CONTEXT),
    cappedMs,
  );
  let hatchNote = await ownedAt(
    rp,
    cappedLanded.leaves,
    capped.note,
    aliceKey,
    "alice capped deposit",
  );
  check(
    "pool holding after the raised-cap deposit",
    await balanceOf(poolAddr),
    heldBeforeCap + overCapDeposit,
  );
  let poolBalance = await balanceOf(poolAddr);

  console.log("10. Guardian soft pause, hatch withdraw, unpause");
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
      input: hatchNote,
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
  hatchNote = await ownedAt(
    rp,
    await rp.mirror.follow(hatchReceipt),
    hatch.change.note,
    aliceKey,
    "alice hatch change",
  );
  const overCap = await rp.withdrawProof({
    input: hatchNote,
    value: cap - HATCH_WITHDRAW + UNIT,
    recipient: alice.address,
  });
  const hatchRefusal = await revertName(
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
    hatchRefusal.name,
    "HatchOutflowCapped",
  );
  check(
    "over-cap refusal names the remaining allowance",
    hatchRefusal.args[1],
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

  console.log(
    "11. Council hard pause, completion refused and escrow refunded under it, lapse after 72 h, cooldown",
  );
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
  const completionRefusal = await revertName(
    pool.completePosting.staticCall(
      secondPosting.terms,
      REFUNDED,
      secondPosting.posted,
    ),
    iface,
  );
  check(
    "posting completion under the hard pause refused with",
    completionRefusal.name,
    "HardPauseActive",
  );
  const payerBefore = await balanceOf(payer.address);
  await landTx(
    "refundPosting (hard-paused)",
    pool.connect(carol).refundPosting(secondPosting.terms, REFUNDED),
  );
  poolBalance -= REFUNDED;
  check(
    "refund under the hard pause pays the payer",
    (await balanceOf(payer.address)) - payerBefore,
    REFUNDED,
  );
  check(
    "pool balance after the refund",
    await balanceOf(poolAddr),
    poolBalance,
  );
  const reRefund = await revertName(
    pool.refundPosting.staticCall(secondPosting.terms, REFUNDED),
    iface,
  );
  check("a second refund refused with", reRefund.name, "PostingNotOpen");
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
    WITHDRAW + POSTED_SPEND + LAPSED_WITHDRAW,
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

  console.log("12. Guardian attempts at the exit-closing switches");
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

  console.log("13. Council exit suspension after the cooldown, lifted early");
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
    WITHDRAW + POSTED_SPEND + LAPSED_WITHDRAW + SUSPENDED_WITHDRAW,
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
    "14. The standby keystore gone stale and refreshed by the council, then a cryptographic emergency declaration",
  );
  const staleStandby = (
    await fundingReadiness(readiness, ethers.provider)
  ).find(
    (c) => c.label === "standby seed root is still recent in the live keystore",
  );
  check(
    "readiness names the standby stale once the live keystore moved past its seed",
    staleStandby === undefined ? "missing" : staleStandby.ok ? "ok" : "stale",
    "stale",
  );
  const refreshCall = registry.interface.encodeFunctionData(
    "refreshStandbyKeystore",
  );
  const refreshTx = await safeCall(
    "council standby refresh",
    councilSafe,
    registryAddr,
    refreshCall,
    keys,
    submitter,
  );
  gas.push({
    step: "refreshStandbyKeystore (council Safe)",
    ...asRow(refreshTx),
  });
  const refreshed = SeededKeystore__factory.connect(
    await registry.standbyKeystore(),
    submitter,
  );
  check(
    "the refreshed standby is seeded at the live keystore's root",
    await refreshed.seedRoot(),
    await keystore.currentRoot(),
  );
  const declare = registry.interface.encodeFunctionData(
    "declareCryptographicEmergency",
  );
  const councilDeclare = await revertName(
    readRegistry.declareCryptographicEmergency.staticCall({
      from: councilSafe,
    }),
    registry.interface,
  );
  check(
    "council declaration refused with",
    councilDeclare.name,
    NOT_GUARDIAN_OR_GOVERNOR,
  );
  await refusedSafeCall(
    "council declaration",
    councilSafe,
    registryAddr,
    declare,
    keys,
    submitter,
  );
  const outsiderDeclare = await revertName(
    readRegistry.declareCryptographicEmergency.staticCall({
      from: carol.address,
    }),
    registry.interface,
  );
  check(
    "outside declaration refused with",
    outsiderDeclare.name,
    NOT_GUARDIAN_OR_GOVERNOR,
  );
  check(
    "no emergency declared before the guardian acts",
    await registry.cryptographicEmergencySince(),
    0n,
  );
  const declareTx = await safeCall(
    "guardian declaration",
    guardianSafe,
    registryAddr,
    declare,
    keys,
    submitter,
  );
  gas.push({
    step: "declareCryptographicEmergency (guardian Safe)",
    ...asRow(declareTx),
  });
  const declaredAt = await blockTime(declareTx.txHash);
  check(
    "emergency recorded at the declaration's block",
    await registry.cryptographicEmergencySince(),
    declaredAt,
  );
  const secondDeclare = await revertName(
    readRegistry.declareCryptographicEmergency.staticCall({
      from: guardianSafe,
    }),
    registry.interface,
  );
  check(
    "a second declaration refused with",
    secondDeclare.name,
    "EmergencyAlreadyDeclared",
  );
  check("second refusal names the first", secondDeclare.args[0], declaredAt);
  const lateRefresh = await revertName(
    readRegistry.refreshStandbyKeystore.staticCall({ from: councilSafe }),
    registry.interface,
  );
  check(
    "council standby refresh after the declaration refused with",
    lateRefresh.name,
    "StandbyRefreshAfterEmergency",
  );

  console.log(
    "15. Outflow limit: an exit paid at once, two booked into the queue, one past the day refused, releases in order",
  );
  const guards = poolGuards(pool);
  const exitQueueAddr = ethers.getAddress(
    stringField(record, "guards", "exitQueue"),
  );
  const queue = ExitQueue__factory.connect(exitQueueAddr, submitter);
  check(
    "pool pays through the deployed exit queue",
    await guards.exitQueue(),
    exitQueueAddr,
  );
  check("exit queue delay", await queue.delay(), QUEUE_DELAY);
  const heldBeforeLimits = await balanceOf(poolAddr);
  const instantLimit = (heldBeforeLimits * OUTFLOW_INSTANT_BPS) / BPS;
  const dailyLimit = (heldBeforeLimits * OUTFLOW_DAILY_BPS) / BPS;
  gas.push(
    ...(await governThroughTimelock({
      label: "outflow limits",
      batch: {
        calls: [
          {
            to: poolAddr,
            value: 0n,
            data: guards.interface.encodeFunctionData("setOutflowLimits", [
              tokenAddr,
              instantLimit,
              dailyLimit,
            ]),
          },
        ],
        predecessor: ethers.ZeroHash,
        salt: ethers.id("local-rehearsal-outflow-limits"),
      },
    })),
  );
  check(
    "outflow limits set through the Timelock",
    await guards.outflowLimits(tokenAddr),
    [instantLimit, dailyLimit],
  );
  const [, , windowEnd] = await guards.outflowRemaining(tokenAddr);
  await warpTo(windowEnd);
  const [instantRoom, dailyRoom] = await guards.outflowRemaining(tokenAddr);
  check(
    "a fresh window opens at the configured instant budget",
    instantRoom,
    instantLimit,
  );
  check(
    "a fresh window opens at the configured daily limit",
    dailyRoom,
    dailyLimit,
  );
  const withdrawFromAlice = async (step: string, value: bigint) => {
    const [made, ms] = await timed(() =>
      rp.withdrawProof({ input: hatchNote, value, recipient: alice.address }),
    );
    const receipt = await sendWithdraw(pool, alice, made.proof);
    gas.push({
      step,
      gasUsed: receipt.gasUsed.toString(),
      txHash: receipt.hash,
      proveMs: ms,
    });
    hatchNote = await ownedAt(
      rp,
      await rp.mirror.follow(receipt),
      made.change.note,
      aliceKey,
      step,
    );
    return receipt;
  };
  const booked = (dailyRoom - instantRoom) / 2n;
  const paidBefore = await balanceOf(alice.address);
  const queuedBefore = await queue.payoutCount();
  await withdrawFromAlice("withdraw inside the instant budget", instantRoom);
  check(
    "an exit inside the instant budget pays at once",
    (await balanceOf(alice.address)) - paidBefore,
    instantRoom,
  );
  check(
    "nothing booked inside the instant budget",
    await queue.payoutCount(),
    queuedBefore,
  );
  const firstBooking = await withdrawFromAlice(
    "withdraw past the instant budget (booked)",
    booked,
  );
  const secondBooking = await withdrawFromAlice(
    "second withdraw past the instant budget (booked)",
    booked,
  );
  check("two exits booked", await queue.payoutCount(), queuedBefore + 2n);
  check(
    "booked exits paid nothing at once",
    (await balanceOf(alice.address)) - paidBefore,
    instantRoom,
  );
  check(
    "the queue holds both booked payouts",
    await balanceOf(exitQueueAddr),
    2n * booked,
  );
  const first = await queue.payout(queuedBefore);
  const secondPayout = await queue.payout(queuedBefore + 1n);
  check(
    "first booking pays its recorded recipient",
    first.recipient,
    alice.address,
  );
  check(
    "first booking due one queue delay after its exit",
    first.releaseAt,
    (await blockTime(firstBooking.hash)) + QUEUE_DELAY,
  );
  check(
    "second booking due one queue delay after its exit",
    secondPayout.releaseAt,
    (await blockTime(secondBooking.hash)) + QUEUE_DELAY,
  );
  check(
    "bookings fall due in the order they were made",
    first.releaseAt <= secondPayout.releaseAt,
    true,
  );
  const [, roomLeft, nextWindow] = await guards.outflowRemaining(tokenAddr);
  const pastTheDay = await rp.withdrawProof({
    input: hatchNote,
    value: roomLeft + UNIT,
    recipient: alice.address,
  });
  const dayRefusal = await revertName(
    pool
      .connect(alice)
      .withdraw.staticCall(
        pastTheDay.proof.proof,
        pastTheDay.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
    iface,
  );
  check(
    "an exit past the daily limit refused with",
    dayRefusal.name,
    "DailyOutflowLimitReached",
  );
  check("the refusal names the room left", dayRefusal.args[1], roomLeft);
  check("the refusal names the next window", dayRefusal.args[2], nextWindow);
  const early = await revertName(
    queue.connect(carol).release.staticCall(queuedBefore),
    queue.interface,
  );
  check("a release before the delay refused with", early.name, "PayoutNotDue");
  await warpTo(secondPayout.releaseAt);
  for (const [n, id] of [queuedBefore, queuedBefore + 1n].entries()) {
    const before = await balanceOf(alice.address);
    const released = await mined("release", queue.connect(carol).release(id));
    gas.push({
      step: `queue release ${n + 1} (any sender)`,
      gasUsed: released.gasUsed.toString(),
      txHash: released.hash,
    });
    check(
      `release ${n + 1} paid the recorded recipient`,
      (await balanceOf(alice.address)) - before,
      booked,
    );
  }
  check(
    "the queue is empty after both releases",
    await balanceOf(exitQueueAddr),
    0n,
  );
  const again = await revertName(
    queue.connect(carol).release.staticCall(queuedBefore),
    queue.interface,
  );
  check(
    "a released payout refused a second time with",
    again.name,
    "PayoutAlreadyReleased",
  );

  console.log(
    "16. Freeze by its 2-of-3 Safe, held exits inside the episode, the lapse, then a freeze by a one-time secret",
  );
  const freezeSafe = ethers.getAddress(
    stringField(record, "guards", "freezeSafe"),
  );
  check(
    "the freeze Safe holds the freeze",
    await pool.hasRole(FREEZER_ROLE, freezeSafe),
    true,
  );
  const [, , sunsetAt, keyRoot] = await guards.freezeState();
  check(
    "freeze power sunset as the deploy recorded",
    sunsetAt,
    BigInt(stringField(record, "guards", "freezeSunsetAt")),
  );
  check("freeze secret root as the deploy recorded", keyRoot, FREEZE_KEY_ROOT);
  const freezeData = guards.interface.encodeFunctionData("freeze", [
    FREEZE_TRIGGER,
    FREEZE_EVIDENCE,
  ]);
  await refusedSafeCall(
    "guardian freeze",
    guardianSafe,
    poolAddr,
    freezeData,
    keys,
    submitter,
  );
  await warpTo((await exitState(pool)).nextHardPauseAt);
  const freezeTx = await safeCall(
    "freeze",
    freezeSafe,
    poolAddr,
    freezeData,
    keys,
    submitter,
  );
  gas.push({ step: "freeze (freeze Safe, 2-of-3)", ...asRow(freezeTx) });
  const frozenAt = await blockTime(freezeTx.txHash);
  check("pool paused by the freeze", await pool.paused(), true);
  check(
    "freeze runs its fixed window",
    (await guards.freezeState())[0],
    frozenAt + FREEZE_WINDOW,
  );
  check(
    "freeze holds exits to the end of the episode it opened",
    (await exitState(pool)).hardPausedUntil,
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
  const frozenExit = async () => {
    const fresh = await rp.withdrawProof({
      input: hatchNote,
      value: UNIT,
      recipient: alice.address,
    });
    return pool
      .connect(alice)
      .withdraw.staticCall(
        fresh.proof.proof,
        fresh.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      );
  };
  check(
    "exit inside the freeze's episode refused with",
    (await revertName(frozenExit(), iface)).name,
    "HardPauseActive",
  );
  const secondFreeze = await revertName(
    ethers.provider.call({ from: freezeSafe, to: poolAddr, data: freezeData }),
    iface,
  );
  check(
    "a second freeze while one runs refused with",
    secondFreeze.name,
    "FreezeUnavailable",
  );
  await warpTo(frozenAt + HARD_PAUSE_DURATION);
  check("pool still paused after the episode", await pool.paused(), true);
  check(
    "exits open again once the episode ends, inside the freeze",
    await frozenExit().then(
      () => "pays",
      (error: unknown) => String(error),
    ),
    "pays",
  );
  await warpTo(frozenAt + FREEZE_WINDOW);
  check("freeze lapsed by itself", await pool.paused(), false);
  const [, spacingEnd] = await guards.freezeState();
  check(
    "the next freeze waits the spacing after a lapse",
    spacingEnd,
    frozenAt + FREEZE_WINDOW + FREEZE_SPACING,
  );
  await warpTo(spacingEnd);
  const commitment = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "bytes32", "bytes32", "bytes32"],
      [...FREEZE_SHARES, FREEZE_TRIGGER, FREEZE_EVIDENCE],
    ),
  );
  const commitReceipt = await mined(
    "commitFreeze",
    guards.connect(carol).commitFreeze(commitment),
  );
  gas.push({
    step: "commitFreeze (any sender)",
    gasUsed: commitReceipt.gasUsed.toString(),
    txHash: commitReceipt.hash,
  });
  const revealReceipt = await mined(
    "revealFreeze",
    guards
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
  const revealedAt = await blockTime(revealReceipt.hash);
  check("pool paused by the secret's freeze", await pool.paused(), true);
  check(
    "the secret's freeze runs its fixed window",
    (await guards.freezeState())[0],
    revealedAt + FREEZE_WINDOW,
  );
  const reuse = await revertName(
    guards
      .connect(carol)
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
  await warpTo(revealedAt + FREEZE_WINDOW);
  check("the secret's freeze lapsed by itself", await pool.paused(), false);

  console.log("17. Second-proof gate with the test-only second verifier");
  const second = await new SecondProofTestVerifier__factory(submitter).deploy(
    SECOND_PROOF_KEY,
  );
  await second.waitForDeployment();
  const secondAddr = await second.getAddress();
  const preflightWord = ethers.toBeHex(7n, 32);
  gas.push(
    ...(await governThroughTimelock({
      label: "second verifier",
      batch: {
        calls: [
          {
            to: registryAddr,
            value: 0n,
            data: registry.interface.encodeFunctionData("register", [
              {
                verifier: secondAddr,
                circuitId: CIRCUIT_DUAL_PROOF,
                statementVersion: 1,
                proofSystem: ethers.id("test.keyed"),
                keyHash: SECOND_PROOF_KEY,
                kindMask: 0,
              },
              await second.proofFor(preflightWord),
              [preflightWord],
            ]),
          },
          {
            to: registryAddr,
            value: 0n,
            data: registry.interface.encodeFunctionData("activate", [
              secondAddr,
            ]),
          },
        ],
        predecessor: ethers.ZeroHash,
        salt: ethers.id("local-rehearsal-second-verifier"),
      },
    })),
  );
  check(
    "the second verifier is live in the pool's second-proof slot",
    await pool.verifier(CIRCUIT_DUAL_PROOF),
    secondAddr,
  );
  const [, , gateWindowEnd] = await guards.outflowRemaining(tokenAddr);
  await warpTo(gateWindowEnd);
  const [gateInstant] = await guards.outflowRemaining(tokenAddr);
  const paidBeforeGate = await balanceOf(alice.address);
  await withdrawFromAlice(
    "withdraw inside the instant budget (no second proof)",
    gateInstant,
  );
  check(
    "an exit inside the instant budget needs no second proof",
    (await balanceOf(alice.address)) - paidBeforeGate,
    gateInstant,
  );
  const gated = await rp.withdrawProof({
    input: hatchNote,
    value: booked,
    recipient: alice.address,
  });
  const gatedCall = () =>
    pool
      .connect(alice)
      .withdraw.staticCall(
        gated.proof.proof,
        gated.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      );
  const word = await guards.secondProofWord(
    WITHDRAW_CIRCUIT_ID,
    gated.proof.publicInputs,
  );
  const unproven = await revertName(gatedCall(), iface);
  check(
    "a booked exit without its second proof refused with",
    unproven.name,
    "SecondProofRequired",
  );
  check("the refusal names the statement word", unproven.args[0], word);
  const wrong = await revertName(
    guards
      .connect(carol)
      .recordSecondProof.staticCall(
        word,
        await second.proofFor(ethers.toBeHex(1n, 32)),
      ),
    iface,
  );
  check(
    "a second proof of another word refused with",
    wrong.name,
    "InvalidProof",
  );
  const recordReceipt = await mined(
    "recordSecondProof",
    guards.connect(carol).recordSecondProof(word, await second.proofFor(word)),
  );
  gas.push({
    step: "recordSecondProof (any sender)",
    gasUsed: recordReceipt.gasUsed.toString(),
    txHash: recordReceipt.hash,
  });
  check(
    "the second proof is recorded for the word",
    await guards.secondProof(word),
    secondAddr,
  );
  const queuedBeforeGate = await queue.payoutCount();
  const gatedReceipt = await sendWithdraw(pool, alice, gated.proof);
  gas.push({
    step: "withdraw past the instant budget with its second proof (booked)",
    gasUsed: gatedReceipt.gasUsed.toString(),
    txHash: gatedReceipt.hash,
  });
  hatchNote = await ownedAt(
    rp,
    await rp.mirror.follow(gatedReceipt),
    gated.change.note,
    aliceKey,
    "alice gated withdraw change",
  );
  check(
    "the gated exit booked",
    await queue.payoutCount(),
    queuedBeforeGate + 1n,
  );
  check(
    "its second proof is spent",
    await guards.secondProof(word),
    ethers.ZeroAddress,
  );
  const gatedPayout = await queue.payout(queuedBeforeGate);
  await warpTo(gatedPayout.releaseAt);
  const beforeGateRelease = await balanceOf(alice.address);
  await mined("release", queue.connect(carol).release(queuedBeforeGate));
  check(
    "the gated booking released to its recipient",
    (await balanceOf(alice.address)) - beforeGateRelease,
    booked,
  );

  console.log("18. Main-door hold on the declaration, ended by release alone");
  check("pool open before the hold", await pool.paused(), false);
  const holdReceipt = await mined(
    "holdMainDoor",
    guards.connect(carol).holdMainDoor(),
  );
  gas.push({
    step: "holdMainDoor (any sender)",
    gasUsed: holdReceipt.gasUsed.toString(),
    txHash: holdReceipt.hash,
  });
  const heldAt = await blockTime(holdReceipt.hash);
  const [holdSince, holdKeyedOn, holdPaused] = await guards.mainDoorHold();
  check("hold recorded at its block", holdSince, heldAt);
  check("hold keyed on the declaration", holdKeyedOn, declaredAt);
  check("the hold set the pause", holdPaused, true);
  check("pool paused by the hold", await pool.paused(), true);
  const { hardPausedUntil: holdExitsUntil } = await exitState(pool);
  const pastExitHold = heldAt + HARD_PAUSE_DURATION;
  await warpTo(holdExitsUntil > pastExitHold ? holdExitsUntil : pastExitHold);
  check(
    "pool still paused past the hold's exit hold",
    await pool.paused(),
    true,
  );
  const heldUnpause = await revertName(
    readPool.unpause.staticCall({ from: timelock }),
    iface,
  );
  check(
    "governance unpause under the standing hold refused with",
    heldUnpause.name,
    "MainDoorStillHeld",
  );
  check("the refusal names the hold's start", heldUnpause.args[0], heldAt);
  gas.push(
    ...(await governThroughTimelock({
      label: "main-door release",
      batch: {
        calls: [
          {
            to: poolAddr,
            value: 0n,
            data: guards.interface.encodeFunctionData("releaseMainDoor"),
          },
        ],
        predecessor: ethers.ZeroHash,
        salt: ethers.id("local-rehearsal-main-door-release"),
      },
    })),
  );
  const [releasedSince] = await guards.mainDoorHold();
  check("hold ended by the release", releasedSince, 0n);
  check("pool open after the release", await pool.paused(), false);
  const reheld = await revertName(
    guards.connect(carol).holdMainDoor.staticCall(),
    iface,
  );
  check(
    "a second hold on the released declaration refused with",
    reheld.name,
    "EmergencyHoldReleased",
  );
  check("the refusal names the declaration", reheld.args[0], declaredAt);

  console.log("Final accounting");
  check("alice joined note", aliceNote.note.value, DEPOSIT - TRANSFER);
  check(
    "bob notes",
    bobNote.note.value,
    TRANSFER - WITHDRAW - LAPSED_WITHDRAW - SUSPENDED_WITHDRAW,
  );
  unspent.set("alice", aliceNote);
  unspent.set("alice capped deposit", hatchNote);
  unspent.set("bob", bobNote);
  unspent.set("bob completed note", postedNote);
  unspent.set("account", accountNote);
  const held = (asset: bigint): bigint =>
    [...unspent.values()]
      .filter((o) => o.note.assetId === asset)
      .reduce((sum, o) => sum + o.note.value, 0n);
  check(
    "pool holds every unspent give-asset note, no escrow left open",
    await balanceOf(poolAddr),
    held(rp.asset),
  );
  check(
    "pool holds every unspent want-asset note",
    await want.balanceOf(poolAddr),
    held(assetWant),
  );

  fs.writeFileSync(
    out,
    JSON.stringify(
      {
        chainId: Number(chainId),
        tokens: { give: tokenAddr, want: wantAddr },
        gas: await withCheckpoints(gas, poolAddr),
        checks,
      },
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
