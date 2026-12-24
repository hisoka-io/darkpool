/**
 * Nox's paid route over the fork run's pool: a NoxRegistry, the reward pool, the EntryPoint with its sandbox and the
 * Howl payment adapter, taking fees in the run's fee asset. The first account holds every Nox role and stands where
 * the registry's Timelock would, so test/nox/register_paid_mesh.ts can register the mesh's nodes. Local development
 * chain only. Run by scripts/rehearse-sepolia-fork.sh.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   FEE_TOKEN_FILE   the fee asset (scripts/fork-run/fee-token.ts)
 *   NOX_RECORD_OUT   where the record of the route is written, in the shape the mesh's scripts read
 */
import { ethers, network, upgrades } from "hardhat";
import * as fs from "fs";
import { assertLocalChain } from "../gov/install-safe-stack";
import { readJsonObject, requireEnv } from "../gov/safe";
import { stringField } from "../rehearse-local-flows";
import { deployNoxPaymentStack } from "../../test/helpers/noxStack";
import { NoxRegistry__factory } from "../../typechain-types";

const MIN_STAKE = 10n ** 18n;
const UNSTAKE_DELAY = 24 * 60 * 60;

async function main(): Promise<void> {
  assertLocalChain(network.name, (await ethers.provider.getNetwork()).chainId);
  const record = readJsonObject(
    requireEnv("DEPLOYMENT_FILE"),
    "DEPLOYMENT_FILE",
  );
  const feeAsset = ethers.getAddress(
    String(readJsonObject(requireEnv("FEE_TOKEN_FILE"), "FEE_TOKEN_FILE").fee),
  );
  const out = requireEnv("NOX_RECORD_OUT");
  const pool = ethers.getAddress(stringField(record, "contracts", "darkPool"));
  const [admin] = await ethers.getSigners();
  const startBlock = await ethers.provider.getBlockNumber();

  const registry = await upgrades.deployProxy(
    new NoxRegistry__factory(admin),
    [
      [
        0,
        admin.address,
        feeAsset,
        MIN_STAKE,
        UNSTAKE_DELAY,
        MIN_STAKE,
        admin.address,
        admin.address,
        admin.address,
      ],
    ],
    { kind: "uups" },
  );
  await registry.waitForDeployment();
  const noxRegistry = await registry.getAddress();
  const nox = await deployNoxPaymentStack({
    pool,
    feeAsset,
    registry: noxRegistry,
    admin,
  });
  const noxEntryPoint = await nox.entryPoint.getAddress();
  const howlPaymentAdapter = await nox.adapter.getAddress();

  fs.writeFileSync(
    out,
    `${JSON.stringify(
      {
        meta: { startBlock: Number(stringField(record, "meta", "startBlock")) },
        noxStartBlock: startBlock,
        governance: { timelock: admin.address },
        contracts: {
          darkPool: pool,
          keystore: ethers.getAddress(
            stringField(record, "contracts", "keystore"),
          ),
          noxRegistry,
          noxRewardPool: await nox.rewardPool.getAddress(),
          noxEntryPoint,
          howlPaymentAdapter,
          stakingToken: feeAsset,
        },
      },
      null,
      2,
    )}\n`,
  );
  console.log(
    `Nox route: registry ${noxRegistry}, EntryPoint ${noxEntryPoint}, adapter ${howlPaymentAdapter}`,
  );
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
