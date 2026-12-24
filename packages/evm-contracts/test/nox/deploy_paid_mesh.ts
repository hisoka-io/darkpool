import { ethers, upgrades } from "hardhat";
import { writeFileSync } from "node:fs";
import { deployNoxPaymentStack } from "../helpers/noxStack";
import { RealProofPool } from "../helpers/realProofPool";

// The pool on its generated verifiers, a NoxRegistry and the paid execution stack on a local chain, for the paid
// mesh: the first account holds the fee token and every Nox role, so it registers the mesh's nodes.

const LOCAL_CHAIN_ID = 31337n;
const COMPLIANCE_SECRET = 987654321n;
const MIN_STAKE = 10n ** 18n;
const UNSTAKE_DELAY = 24 * 60 * 60;

async function main(): Promise<void> {
  const recordPath = process.env["DEPLOYMENT_RECORD_PATH"];
  if (!recordPath) throw new Error("DEPLOYMENT_RECORD_PATH is required");
  const chainId = (await ethers.provider.getNetwork()).chainId;
  if (chainId !== LOCAL_CHAIN_ID)
    throw new Error(
      `the paid mesh pool uses a test compliance key and deploys on chain ${LOCAL_CHAIN_ID} only, not ${chainId}`,
    );
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const startBlock = await ethers.provider.getBlockNumber();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: COMPLIANCE_SECRET,
  });
  const feeAsset = await rp.token.getAddress();
  const registry = await upgrades.deployProxy(
    await ethers.getContractFactory("NoxRegistry", admin),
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
    pool: rp.addresses.pool,
    feeAsset,
    registry: noxRegistry,
    admin,
  });
  writeFileSync(
    recordPath,
    `${JSON.stringify(
      {
        meta: { startBlock },
        governance: { timelock: admin.address },
        contracts: {
          darkPool: rp.addresses.pool,
          keystore: rp.addresses.keystore,
          noxRegistry,
          noxRewardPool: await nox.rewardPool.getAddress(),
          noxEntryPoint: await nox.entryPoint.getAddress(),
          howlPaymentAdapter: await nox.adapter.getAddress(),
          stakingToken: feeAsset,
        },
      },
      null,
      2,
    )}\n`,
  );
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
