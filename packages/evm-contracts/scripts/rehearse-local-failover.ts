/**
 * A keystore failover on the local rehearsal's deployment after the flows' cryptographic emergency declaration, the
 * way it runs on a live pool: the council's standby refresh is refused once an emergency is declared (and refused to
 * the Timelock and the Gov Safe at any time), so a SeededKeystore started from the live keystore's current root is
 * set as a pinned standby through Gov Safe -> Timelock (refused before the Timelock delay, executed after it), then
 * the security council Safe switches the pool's spends to it. Run by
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

  const refreshCall = registry.interface.encodeFunctionData(
    "refreshStandbyKeystore",
  );
  for (const [who, from, expected] of [
    ["the Timelock", timelock, "NotSecurityCouncil"],
    ["the Gov Safe", govSafe, "NotSecurityCouncil"],
    ["the council Safe", councilSafe, "StandbyRefreshAfterEmergency"],
  ] as const) {
    try {
      await ethers.provider.call({ to: registryAddr, data: refreshCall, from });
      throw new FailoverMismatch(
        `a standby refresh from ${who} did not revert`,
      );
    } catch (error) {
      if (error instanceof FailoverMismatch) throw error;
      const data = (error as { data?: unknown }).data;
      const parsed =
        typeof data === "string" ? registry.interface.parseError(data) : null;
      if (parsed?.name !== expected)
        throw new FailoverMismatch(
          `a standby refresh from ${who} reverted with ${parsed?.name ?? String(error)}, not ${expected}`,
        );
    }
  }
  log(
    "Standby refresh refused to the Timelock and the Gov Safe, and to the council after the declaration",
  );

  const seedRoot = await live.currentRoot();
  const successor = await new SeededKeystore__factory(submitter).deploy(
    await live.registerVerifier(),
    await live.rotateVerifier(),
    await live.rootWindow(),
    liveAddr,
    seedRoot,
  );
  const deployTx = successor.deploymentTransaction();
  const successorAddr = await successor.getAddress();
  const deployed = await deployTx?.wait();
  if (deployed === null || deployed === undefined)
    throw new FailoverMismatch("the seeded keystore deployment has no receipt");
  gas.push({
    step: "seeded standby keystore deploy",
    gasUsed: deployed.gasUsed.toString(),
    txHash: deployed.hash,
  });
  log(`Seeded standby ${successorAddr} from root ${seedRoot}`);

  const batch = {
    calls: [
      {
        to: registryAddr,
        value: 0n,
        data: registry.interface.encodeFunctionData("setStandbyKeystore", [
          successorAddr,
          false,
        ]),
      },
    ],
    predecessor: ethers.ZeroHash,
    salt: ethers.id("local-rehearsal-fresh-standby"),
  };
  const standbyRun = (waitForDelay: boolean) =>
    executeThroughTimelock({
      safe: govSafe,
      timelock,
      batch,
      keys,
      submitter,
      dryRun: false,
      waitForDelay,
      label: "gov fresh standby",
      log,
    });
  const scheduled = await standbyRun(false);
  if (scheduled.outcome !== "scheduled" || scheduled.readyAt === null)
    throw new FailoverMismatch(
      `the standby batch was ${scheduled.outcome}, not scheduled`,
    );
  for (const e of scheduled.safeExecutions)
    if (e.txHash !== null)
      gas.push({
        step: "standby schedule (Gov Safe -> Timelock)",
        gasUsed: e.gasUsed.toString(),
        txHash: e.txHash,
      });
  if ((await registry.standbyKeystore()) === successorAddr)
    throw new FailoverMismatch("the standby moved before the Timelock delay");
  const head = await ethers.provider.getBlock("latest");
  if (head === null) throw new FailoverMismatch("no latest block");
  if (scheduled.readyAt > BigInt(head.timestamp))
    await ethers.provider.send("evm_setNextBlockTimestamp", [
      Number(scheduled.readyAt),
    ]);
  await ethers.provider.send("evm_mine", []);
  const executed = await standbyRun(true);
  if (executed.outcome !== "executed")
    throw new FailoverMismatch(
      `the standby batch was ${executed.outcome} after its delay, not executed`,
    );
  for (const e of executed.safeExecutions)
    if (e.txHash !== null)
      gas.push({
        step: "standby execute (Gov Safe -> Timelock)",
        gasUsed: e.gasUsed.toString(),
        txHash: e.txHash,
      });
  if ((await registry.standbyKeystore()) !== successorAddr)
    throw new FailoverMismatch("the registry does not name the new standby");
  if (await registry.standbyRefreshable())
    throw new FailoverMismatch(
      "the governor's pinned standby is open to the council's refresh",
    );
  log(`Registry standby is ${successorAddr}`);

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
