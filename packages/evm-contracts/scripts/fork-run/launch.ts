/**
 * The launch of a fresh deployment and nothing after it: the guardian's launch soft pause, then the deploy's queued
 * governance batch through Gov Safe -> Timelock (refused before the stage-0 delay, executed after it), with the
 * funding readiness checks holding afterwards. The same first step as scripts/rehearse-local-flows.ts, for a run
 * that goes on with wallets of its own. Run by scripts/rehearse-sepolia-fork.sh after deploy.ts.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   OWNER_KEYS_FILE  the Safe owner keys (mode 600)
 *   LAUNCH_OUT       where the gas rows and the check list are written
 */
import { ethers, network } from "hardhat";
import * as fs from "fs";
import { DarkPool__factory } from "../../typechain-types";
import { fundingReadiness, readinessRecord } from "../funding-readiness";
import { assertLocalChain } from "../gov/install-safe-stack";
import {
  Operation,
  execSafeTransaction,
  loadOwnerKeys,
  readJsonObject,
  requireEnv,
} from "../gov/safe";
import {
  RehearsalMismatch,
  check,
  checks,
  governanceQueue,
  stringField,
  timelockGovernor,
  type GasRow,
} from "../rehearse-local-flows";

async function main(): Promise<void> {
  assertLocalChain(network.name, (await ethers.provider.getNetwork()).chainId);
  const record = readJsonObject(
    requireEnv("DEPLOYMENT_FILE"),
    "DEPLOYMENT_FILE",
  );
  const keys = loadOwnerKeys(requireEnv("OWNER_KEYS_FILE"));
  const out = requireEnv("LAUNCH_OUT");
  const [submitter] = await ethers.getSigners();
  const address = (section: string, name: string): string =>
    ethers.getAddress(stringField(record, section, name));
  const poolAddr = address("contracts", "darkPool");
  const pool = DarkPool__factory.connect(poolAddr, ethers.provider);
  const readiness = readinessRecord(record);
  const queued = governanceQueue(record);

  check("pool paused before the launch pause", await pool.paused(), false);
  const openBefore = (await fundingReadiness(readiness, ethers.provider))
    .filter((c) => !c.ok)
    .map((c) => c.label);
  check(
    "funding readiness has open checks before the batch",
    openBefore.length > 0,
    true,
  );
  const pause = await execSafeTransaction({
    safe: address("governance", "guardianSafe"),
    call: {
      to: poolAddr,
      value: 0n,
      data: pool.interface.encodeFunctionData("pause"),
    },
    operation: Operation.Call,
    keys,
    submitter,
    dryRun: false,
    label: "guardian launch pause",
    log: (line) => console.log(line),
  });
  if (pause.txHash === null)
    throw new RehearsalMismatch("guardian launch pause: no transaction sent");
  check("pool paused under the launch pause", await pool.paused(), true);
  const gas: GasRow[] = [
    {
      step: "launch soft pause (guardian Safe)",
      gasUsed: pause.gasUsed.toString(),
      txHash: pause.txHash,
    },
  ];
  gas.push(
    ...(await timelockGovernor({
      govSafe: address("governance", "govSafe"),
      timelock: address("governance", "timelock"),
      keys,
      submitter,
    })({
      label: "deploy queue",
      batch: queued.batch,
      expectedOperationId: queued.operationId,
    })),
  );
  check("pool open once the batch has run", await pool.paused(), false);
  for (const c of await fundingReadiness(readiness, ethers.provider))
    check(`funding readiness: ${c.label}`, c.ok ? "ok" : c.detail, "ok");
  fs.writeFileSync(
    out,
    JSON.stringify({ batchCalls: queued.labels, gas, checks }, null, 2),
  );
  console.log(`LAUNCH PASSED (${checks.length} checks); ${out}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
