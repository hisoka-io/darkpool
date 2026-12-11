/**
 * The two test assets of the local rehearsal, deployed before deploy.ts so its entry policy can list them with their
 * caps: "Rehearsal Dollar" and "Rehearsal Want" (contracts/mocks/MockERC20.sol, the token the real-proof helpers
 * drive), 6 decimals each. Local development chain only. Run by scripts/rehearse-local.sh.
 *
 * Env:
 *   TOKENS_OUT  where { "give": "<address>", "want": "<address>", "decimals": 6 } is written
 *
 * Usage:
 *   TOKENS_OUT=<file> npx hardhat run scripts/rehearse-local-tokens.ts --network localhost
 */

import { ethers, network } from "hardhat";
import * as fs from "fs";
import { assertLocalChain } from "./gov/install-safe-stack";
import { requireEnv } from "./gov/safe";
import { MockERC20__factory } from "../typechain-types";

export const REHEARSAL_TOKEN_DECIMALS = 6;

async function main(): Promise<void> {
  assertLocalChain(network.name, (await ethers.provider.getNetwork()).chainId);
  const out = requireEnv("TOKENS_OUT");
  const [issuer] = await ethers.getSigners();
  const deploy = async (name: string, symbol: string): Promise<string> => {
    const token = await new MockERC20__factory(issuer).deploy(
      name,
      symbol,
      REHEARSAL_TOKEN_DECIMALS,
    );
    await token.waitForDeployment();
    return token.getAddress();
  };
  const give = await deploy("Rehearsal Dollar", "RUSD");
  const want = await deploy("Rehearsal Want", "RWNT");
  fs.writeFileSync(
    out,
    JSON.stringify({ give, want, decimals: REHEARSAL_TOKEN_DECIMALS }, null, 2),
  );
  console.log(`Rehearsal tokens: RUSD ${give}, RWNT ${want}`);
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
