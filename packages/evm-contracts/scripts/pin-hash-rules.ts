/**
 * Writes .storage-layout/hash-rules.json from this build's contracts, deployed on the in-process chain. Run it only
 * when a rule changes on purpose: a pool filled under another tree, leaf or escrow rule can never take the new build, and
 * under another bound hash no wallet's proof passes until the wallet changes too (docs/deploy.md).
 * test/upgrade/HashRules.test.ts refuses pins the wallet library does not compute too.
 *
 *   npx hardhat run scripts/pin-hash-rules.ts
 */

import { network } from "hardhat";
import * as fs from "fs";
import { deployStubbedPool } from "../test/helpers/settlementFixtures";
import { HASH_RULES_FILE, hashRulesOf } from "./hash-rules";

async function main(): Promise<void> {
  if (network.name !== "hardhat")
    throw new Error(
      `the pins come from the in-process chain, not from ${network.name}`,
    );
  const { darkPool } = await deployStubbedPool();
  const rules = await hashRulesOf(darkPool);
  fs.writeFileSync(HASH_RULES_FILE, `${JSON.stringify(rules, null, 2)}\n`);
  console.log(`wrote ${HASH_RULES_FILE}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
