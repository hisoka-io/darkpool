/**
 * A keystore failover on the local rehearsal's deployment, the way it runs on a live pool: the council's failover to
 * the deploy's standby, refused once the live keystore has moved past its seed for a root window; the registry's
 * standby refresh through Gov Safe -> Timelock (refused before the Timelock delay, executed after it), which deploys a
 * SeededKeystore at the live keystore's root at execution; then the security council Safe switching the pool's spends
 * to it. Run by
 * scripts/rehearse-local.sh between two runs of the wallet client, so the second run restores the client's keystore
 * account from both keystores and spends its note under the successor. Local development chain only.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   OWNER_KEYS_FILE  the Safe owner keys (mode 600)
 *   FAILOVER_OUT     where { "successor", "seedRoot", "gas": [...] } is written
 *
 * Usage:
 *   DEPLOYMENT_FILE=.. OWNER_KEYS_FILE=.. FAILOVER_OUT=.. npx hardhat run scripts/rehearse-local-failover.ts --network localhost
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import {
  Operation,
  execSafeTransaction,
  executeThroughTimelock,
  loadOwnerKeys,
  readJsonObject,
  requireEnv,
} from "./gov/safe";
import { assertLocalChain } from "./gov/install-safe-stack";
import {
  DarkPool__factory,
  Keystore__factory,
  SeededKeystore__factory,
  VerifierRegistry__factory,
} from "../typechain-types";

class FailoverMismatch extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FailoverMismatch";
  }
}

function addressAt(
  record: Record<string, unknown>,
  section: string,
  key: string,
): string {
  const value = (record[section] as Record<string, unknown> | undefined)?.[key];
  if (typeof value !== "string" || !ethers.isAddress(value))
    throw new FailoverMismatch(
      `deployment record ${section}.${key} is not an address`,
    );
  return ethers.getAddress(value);
}

async function main(): Promise<void> {
  assertLocalChain(network.name, (await ethers.provider.getNetwork()).chainId);
  const record = readJsonObject(
    requireEnv("DEPLOYMENT_FILE"),
    "DEPLOYMENT_FILE",
  );
  const keys = loadOwnerKeys(requireEnv("OWNER_KEYS_FILE"));
  const out = requireEnv("FAILOVER_OUT");
  const [submitter] = await ethers.getSigners();
  const log = (line: string) => console.log(line);

  const poolAddr = addressAt(record, "contracts", "darkPool");
  const registryAddr = addressAt(record, "contracts", "verifierRegistry");
  const liveAddr = addressAt(record, "contracts", "keystore");
  const timelock = addressAt(record, "governance", "timelock");
  const govSafe = addressAt(record, "governance", "govSafe");
  const councilSafe = addressAt(record, "governance", "securityCouncilSafe");
  const pool = DarkPool__factory.connect(poolAddr, submitter);
  const registry = VerifierRegistry__factory.connect(registryAddr, submitter);
  const live = Keystore__factory.connect(liveAddr, submitter);
  const gas: { step: string; gasUsed: string; txHash: string }[] = [];

  const staleStandby = await registry.standbyKeystore();
  try {
    await VerifierRegistry__factory.connect(
      registryAddr,
      ethers.provider,
    ).failoverKeystore.staticCall({ from: councilSafe });
    throw new FailoverMismatch(
      `the council's failover to the stale standby ${staleStandby} did not revert`,
    );
  } catch (error) {
    if (error instanceof FailoverMismatch) throw error;
    const data = (error as { data?: unknown }).data;
    const parsed =
      typeof data === "string" ? registry.interface.parseError(data) : null;
    if (parsed?.name !== "StandbyKeystoreStale")
      throw new FailoverMismatch(
        `the council's failover to the stale standby reverted with ${parsed?.name ?? String(error)}, not StandbyKeystoreStale`,
      );
  }
  log(`Failover to the stale standby ${staleStandby} refused`);

  const batch = {
    calls: [
      {
        to: registryAddr,
        value: 0n,
        data: registry.interface.encodeFunctionData("refreshStandbyKeystore", [
          1n,
        ]),
      },
    ],
    predecessor: ethers.ZeroHash,
    salt: ethers.id("local-rehearsal-standby-refresh"),
  };
  const refreshRun = (waitForDelay: boolean) =>
    executeThroughTimelock({
      safe: govSafe,
      timelock,
      batch,
      keys,
      submitter,
      dryRun: false,
      waitForDelay,
      label: "gov standby refresh",
      log,
    });
  const scheduled = await refreshRun(false);
  if (scheduled.outcome !== "scheduled" || scheduled.readyAt === null)
    throw new FailoverMismatch(
      `the refresh batch was ${scheduled.outcome}, not scheduled`,
    );
  for (const e of scheduled.safeExecutions)
    if (e.txHash !== null)
      gas.push({
        step: "standby refresh schedule (Gov Safe -> Timelock)",
        gasUsed: e.gasUsed.toString(),
        txHash: e.txHash,
      });
  if ((await registry.standbyKeystore()) !== staleStandby)
    throw new FailoverMismatch("the standby moved before the Timelock delay");
  const head = await ethers.provider.getBlock("latest");
  if (head === null) throw new FailoverMismatch("no latest block");
  if (scheduled.readyAt > BigInt(head.timestamp))
    await ethers.provider.send("evm_setNextBlockTimestamp", [
      Number(scheduled.readyAt),
    ]);
  await ethers.provider.send("evm_mine", []);
  const executed = await refreshRun(true);
  if (executed.outcome !== "executed")
    throw new FailoverMismatch(
      `the refresh batch was ${executed.outcome} after its delay, not executed`,
    );
  for (const e of executed.safeExecutions)
    if (e.txHash !== null)
      gas.push({
        step: "standby refresh execute (Gov Safe -> Timelock)",
        gasUsed: e.gasUsed.toString(),
        txHash: e.txHash,
      });
  const successorAddr = ethers.getAddress(await registry.standbyKeystore());
  if (successorAddr === ethers.getAddress(staleStandby))
    throw new FailoverMismatch("the refresh left the stale standby in place");
  const successor = SeededKeystore__factory.connect(successorAddr, submitter);
  const seedRoot = await successor.seedRoot();
  if (ethers.getAddress(await successor.predecessor()) !== liveAddr)
    throw new FailoverMismatch(
      `the refreshed standby ${successorAddr} does not continue the live keystore ${liveAddr}`,
    );
  if (seedRoot !== (await live.currentRoot()))
    throw new FailoverMismatch(
      `the refreshed standby's seed ${seedRoot} is not the live keystore's root`,
    );
  log(`Registry standby is ${successorAddr}, seeded from root ${seedRoot}`);

  const failover = await execSafeTransaction({
    safe: councilSafe,
    call: {
      to: registryAddr,
      value: 0n,
      data: registry.interface.encodeFunctionData("failoverKeystore"),
    },
    operation: Operation.Call,
    keys,
    submitter,
    dryRun: false,
    label: "council keystore failover",
    log,
  });
  if (failover.txHash === null)
    throw new FailoverMismatch("the council failover sent nothing");
  gas.push({
    step: "council keystore failover",
    gasUsed: failover.gasUsed.toString(),
    txHash: failover.txHash,
  });
  const [spendKeystore] = await pool.spendContext();
  if (ethers.getAddress(spendKeystore) !== successorAddr)
    throw new FailoverMismatch(
      `the pool's spends read ${spendKeystore}, not the successor ${successorAddr}`,
    );
  log(`Pool spends read ${successorAddr}`);
  fs.writeFileSync(
    out,
    JSON.stringify({ successor: successorAddr, seedRoot, gas }, null, 2),
  );
  console.log("FAILOVER PASSED");
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
