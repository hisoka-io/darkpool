/**
 * Installs the canonical Safe v1.4.1 stack (SafeL2 singleton, SafeProxyFactory, CompatibilityFallbackHandler,
 * MultiSendCallOnly) at its canonical addresses on a local development chain, which has none. The runtime code comes
 * from safe-v141-runtime.json and is written only when its keccak256 equals the code hash SAFE_V141 pins, so the
 * Safes create-safes.ts then makes run exactly the code a public chain runs. The singleton also gets the threshold of 1
 * its constructor writes, which keeps setup() closed on the singleton itself.
 *
 * Local chain 31337 only (anvil or the in-process Hardhat chain); every other chain is refused before any write.
 *
 * Usage:
 *   npx hardhat run scripts/gov/install-safe-stack.ts --network localhost
 */

import { ethers, network } from "hardhat";
import * as path from "path";
import type { Provider } from "ethers";
import {
  SAFE_V141,
  SAFE_VERSION,
  assertCanonicalSafeStack,
  readJsonObject,
} from "./safe";

export const LOCAL_CHAIN_ID = 31337n;
const LOCAL_NETWORKS: ReadonlySet<string> = new Set(["hardhat", "localhost"]);
// Safe.sol v1.4.1 storage: slot 0 singleton, 1 modules, 2 owners, 3 ownerCount, 4 threshold.
const THRESHOLD_SLOT = 4n;
const RUNTIME_FILE = path.join(__dirname, "safe-v141-runtime.json");

type SafeStackName = keyof typeof SAFE_V141;

type LocalProvider = Provider & {
  send(method: string, params: unknown[]): Promise<unknown>;
};

export class SafeStackInstallError extends Error {}

/** Refuses anything but the local development chain, before any state is written. */
export function assertLocalChain(networkName: string, chainId: bigint): void {
  if (!LOCAL_NETWORKS.has(networkName) || chainId !== LOCAL_CHAIN_ID) {
    throw new SafeStackInstallError(
      `install-safe-stack writes contract code and runs only on a local development chain (network hardhat or ` +
        `localhost, chain id ${LOCAL_CHAIN_ID}); got network ${networkName}, chain id ${chainId}.`,
    );
  }
}

/** Reads the runtime code file and checks every entry against the pinned code hash. */
export function canonicalRuntimeCode(
  file: string = RUNTIME_FILE,
): ReadonlyMap<SafeStackName, string> {
  const runtime = readJsonObject(file, "Safe runtime code file").runtimeCode;
  if (typeof runtime !== "object" || runtime === null) {
    throw new SafeStackInstallError(`${file} has no "runtimeCode" object.`);
  }
  const entries = runtime as Record<string, unknown>;
  const code = new Map<SafeStackName, string>();
  for (const [name, { codeHash }] of Object.entries(SAFE_V141) as [
    SafeStackName,
    (typeof SAFE_V141)[SafeStackName],
  ][]) {
    const bytes = entries[name];
    if (typeof bytes !== "string" || !ethers.isHexString(bytes)) {
      throw new SafeStackInstallError(
        `${file} runtimeCode.${name} is missing or not hex.`,
      );
    }
    const got = ethers.keccak256(bytes);
    if (got !== codeHash) {
      throw new SafeStackInstallError(
        `${file} runtimeCode.${name} hashes to ${got}, not the canonical Safe v${SAFE_VERSION} code hash ` +
          `${codeHash}; refusing to install it.`,
      );
    }
    code.set(name, bytes);
  }
  return code;
}

/** Writes the canonical stack and confirms it with the same check create-safes.ts runs. */
export async function installSafeStack(
  networkName: string,
  provider: LocalProvider,
  file: string = RUNTIME_FILE,
): Promise<void> {
  assertLocalChain(networkName, (await provider.getNetwork()).chainId);
  const code = canonicalRuntimeCode(file);
  for (const [name, bytes] of code) {
    await provider.send("hardhat_setCode", [SAFE_V141[name].address, bytes]);
  }
  await provider.send("hardhat_setStorageAt", [
    SAFE_V141.safeL2Singleton.address,
    ethers.toQuantity(THRESHOLD_SLOT),
    ethers.zeroPadValue("0x01", 32),
  ]);
  await assertCanonicalSafeStack(provider);
}

async function main(): Promise<void> {
  await installSafeStack(network.name, ethers.provider);
  console.log(`Safe v${SAFE_VERSION} stack installed on ${network.name}:`);
  for (const [name, { address }] of Object.entries(SAFE_V141)) {
    console.log(`  [ok] ${name} ${address} holds the canonical code`);
  }
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
