/**
 * The asset the fork run pays Nox fees in: a third test asset, with the 18 decimals the paid mesh prices its fee
 * token at. Deployed before deploy.ts so the entry policy can list it. Local development chain only. Run by
 * scripts/rehearse-sepolia-fork.sh.
 *
 * Env:
 *   FEE_TOKEN_OUT  where { "fee": "<address>", "decimals": 18 } is written
 */
import { ethers, network } from "hardhat";
import * as fs from "fs";
import { assertLocalChain } from "../gov/install-safe-stack";
import { requireEnv } from "../gov/safe";
import { MockERC20__factory } from "../../typechain-types";

const FEE_TOKEN_DECIMALS = 18;

async function main(): Promise<void> {
  assertLocalChain(network.name, (await ethers.provider.getNetwork()).chainId);
  const out = requireEnv("FEE_TOKEN_OUT");
  const [issuer] = await ethers.getSigners();
  const token = await new MockERC20__factory(issuer).deploy(
    "Rehearsal Fee",
    "RFEE",
    FEE_TOKEN_DECIMALS,
  );
  await token.waitForDeployment();
  const fee = await token.getAddress();
  fs.writeFileSync(
    out,
    JSON.stringify({ fee, decimals: FEE_TOKEN_DECIMALS }, null, 2),
  );
  console.log(`Fee token: RFEE ${fee}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
