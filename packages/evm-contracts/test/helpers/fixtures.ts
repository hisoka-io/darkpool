import { ethers } from "hardhat";
import type { Signer } from "ethers";
import { DarkPool, RegistryStandIn__factory } from "../../typechain-types";
import {
  Fr,
  LeanIMT,
  genesisLeaf as walletsGenesisLeaf,
  newSeededTree as walletsNewSeededTree,
} from "@hisoka/wallets";
import { KEY_7G } from "./complianceKey";

/** The compliance key test pools start with. */
export const COMPLIANCE_PK = KEY_7G;

// Hardhat's in-process network chain id; the DarkPool binds its tree genesis leaf to block.chainid.
export const HARDHAT_CHAIN_ID = 31337n;

/** The hardhat chain id default lives HERE, in the test fixture. `genesisLeaf` in @hisoka/wallets requires
 *  the argument, because a wrong chain id silently produces a tree the pool disagrees with. */
export async function genesisLeaf(
  chainId: bigint = HARDHAT_CHAIN_ID,
): Promise<Fr> {
  return walletsGenesisLeaf(chainId);
}

export async function newSeededTree(
  chainId: bigint = HARDHAT_CHAIN_ID,
): Promise<LeanIMT> {
  return walletsNewSeededTree(chainId);
}

/**
 * Writes `verifier` into `circuitId`'s slot through a fresh RegistryStandIn admitted to VERIFIER_REGISTRY_ROLE by
 * `holder`, a holder of that role: an exit circuit's slot takes only the writing registry's live verifier.
 */
export async function writeVerifierSlot(
  pool: DarkPool,
  holder: Signer,
  circuitId: number | bigint,
  verifier: string,
) {
  const standIn = await new RegistryStandIn__factory(holder).deploy();
  await standIn.waitForDeployment();
  const standInAddr = await standIn.getAddress();
  await (
    await pool
      .connect(holder)
      .grantRole(ethers.id("VERIFIER_REGISTRY_ROLE"), standInAddr)
  ).wait();
  return standIn.writeSlot(await pool.getAddress(), circuitId, verifier);
}
