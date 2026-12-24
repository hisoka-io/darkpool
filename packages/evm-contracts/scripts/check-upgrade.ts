/**
 * Refuses a DarkPool implementation under which the pool's notes could not be spent, before the upgrade is scheduled.
 *
 * Every leaf, root and nullifier a pool holds was made with one set of hash rules, and no storage-layout check sees
 * them. Four checks, in this order:
 *   1. The implementation and its four libraries run this checkout's compiled code, byte for byte.
 *   2. The pool was seeded with the genesis leaf of the implementation's hash library.
 *   3. On the pool's own state, the live implementation and this one save the same roots over the same leaves: the
 *      leaves pending now, two deposits, a posting, a change note and an adaptor completion.
 *   4. The same on a tree placed one leaf short of its left half, so every level's node is hashed.
 * 3 and 4 install the implementation through the pool's own upgradeToAndCall, once before the sequence and once
 * between an escrow's payment and its completion, inside one eth_call that is undone (scripts/hash-rules.ts). Nothing
 * is sent and no key is needed; the node must take state overrides on eth_call. When the live implementation refuses a
 * step or the node cannot run the replay, the script fails and says why.
 *
 * Env:
 *   UPGRADE_POOL            the pool's proxy address
 *   UPGRADE_IMPLEMENTATION  the deployed DarkPool implementation, built from this checkout
 *
 * Usage:
 *   UPGRADE_POOL=0x.. UPGRADE_IMPLEMENTATION=0x.. npx hardhat run scripts/check-upgrade.ts --network <net>
 */

import { artifacts, ethers, network } from "hardhat";
import { FR_MODULUS } from "@hisoka/wallets/note";
import {
  DARK_POOL_LIBRARIES,
  libraryCodeProblems,
  type DarkPoolLibraries,
  type DarkPoolLibraryName,
} from "./darkpool-libraries";
import { replayProblems } from "./hash-rules";

const GENESIS_DOMAIN = "hisoka.darkpool.genesis";

/** The genesis leaf of `chainId` under the Poseidon2 library deployed at `poseidon2` (DarkPoolAdmin._genesisLeaf). */
async function genesisLeafUnder(
  poseidon2: string,
  chainId: bigint,
): Promise<string> {
  const { abi } = await artifacts.readArtifact("Poseidon2");
  const library = new ethers.Contract(poseidon2, abi, ethers.provider);
  const leaf: bigint = await library.getFunction("hash(uint256[])")([
    BigInt(ethers.id(GENESIS_DOMAIN)) % FR_MODULUS,
    chainId,
  ]);
  return ethers.toBeHex(leaf, 32);
}

const DARK_POOL = "contracts/DarkPool.sol:DarkPool";

/** The byte ranges of the compiled DarkPool that hold an immutable: only UUPSUpgradeable's own address. */
async function selfAddressSlots(): Promise<
  { start: number; length: number }[]
> {
  const info = await artifacts.getBuildInfo(DARK_POOL);
  const [source, name] = DARK_POOL.split(":");
  const compiled = info?.output.contracts[source]?.[name];
  if (compiled === undefined) throw new Error(`no build info of ${DARK_POOL}`);
  const immutables = Object.values(
    compiled.evm.deployedBytecode.immutableReferences ?? {},
  );
  if (immutables.length !== 1)
    throw new Error(
      `${DARK_POOL} has ${immutables.length} immutables, expected one: check the new ones here too`,
    );
  return immutables[0];
}

/** One line when `code`, deployed at `implementation`, is not the compiled DarkPool linked to `libraries`. */
async function implementationCodeProblems(
  implementation: string,
  code: string,
  libraries: DarkPoolLibraries,
): Promise<string[]> {
  const { deployedBytecode, deployedLinkReferences } =
    await artifacts.readArtifact("DarkPool");
  let expected = deployedBytecode.toLowerCase().replace(/^0x/, "");
  const put = (start: number, length: number, address: string): void => {
    const word = ethers.zeroPadValue(address, length).slice(2);
    expected =
      expected.slice(0, start * 2) +
      word.toLowerCase() +
      expected.slice((start + length) * 2);
  };
  for (const libs of Object.values(deployedLinkReferences))
    for (const [name, slots] of Object.entries(libs))
      for (const { start, length } of slots)
        put(start, length, libraries[name as DarkPoolLibraryName]);
  for (const { start, length } of await selfAddressSlots())
    put(start, length, implementation);
  if (code.toLowerCase() === `0x${expected}`) return [];
  return [
    `DarkPool at ${implementation} runs code ${ethers.keccak256(code)}, expected ${ethers.keccak256(`0x${expected}`)} (this checkout's DarkPool linked to the same libraries)`,
  ];
}

/** The libraries an implementation built from this checkout links, read from its deployed code. */
async function linkedLibraries(
  implementation: string,
  code: string,
): Promise<DarkPoolLibraries> {
  const { deployedLinkReferences, deployedBytecode } =
    await artifacts.readArtifact("DarkPool");
  if (ethers.dataLength(code) !== (deployedBytecode.length - 2) / 2)
    throw new Error(
      `${implementation} is not this checkout's DarkPool: ${ethers.dataLength(code)} bytes of code, expected ${(deployedBytecode.length - 2) / 2}`,
    );
  const address = (name: DarkPoolLibraryName): string => {
    const slots = deployedLinkReferences[DARK_POOL_LIBRARIES[name]]?.[name];
    const found = new Set(
      (slots ?? []).map(({ start, length }) =>
        ethers.dataSlice(code, start, start + length),
      ),
    );
    const [only] = found;
    if (only === undefined || found.size !== 1)
      throw new Error(
        `${implementation} links ${found.size} addresses as ${name}, expected one`,
      );
    return ethers.getAddress(only);
  };
  return {
    Poseidon2: address("Poseidon2"),
    DarkPoolAdmin: address("DarkPoolAdmin"),
    DarkPoolModules: address("DarkPoolModules"),
    OutflowLedger: address("OutflowLedger"),
  };
}

/** One line per reason `implementation` must not be installed on `pool`; throws when the pool or node cannot tell. */
export async function upgradeTreeProblems(
  pool: string,
  implementation: string,
): Promise<string[]> {
  const code = await ethers.provider.getCode(implementation);
  if (code === "0x") throw new Error(`no code at ${implementation}`);
  const libraries = await linkedLibraries(implementation, code);
  const problems = await implementationCodeProblems(
    implementation,
    code,
    libraries,
  );
  for (const name of Object.keys(
    DARK_POOL_LIBRARIES,
  ) as DarkPoolLibraryName[]) {
    const artifact = await artifacts.readArtifact(name);
    problems.push(
      ...libraryCodeProblems(
        name,
        await ethers.provider.getCode(libraries[name]),
        artifact.deployedBytecode,
        artifact.deployedLinkReferences,
        libraries,
      ),
    );
  }
  if (problems.length > 0) return problems;
  const { chainId } = await ethers.provider.getNetwork();
  const leaf = await genesisLeafUnder(libraries.Poseidon2, chainId);
  const live = await ethers.getContractAt("DarkPool", pool);
  if (!(await live.isKnownRoot(leaf)))
    return [
      `pool ${pool} was not seeded with ${leaf}, the genesis leaf of chain ${chainId} under this implementation's hash: its notes could not be spent after the upgrade; deploy a fresh pool instead`,
    ];
  return replayProblems(pool, implementation);
}

function addressEnv(name: string): string {
  const raw = (process.env[name] ?? "").trim();
  if (!ethers.isAddress(raw))
    throw new Error(`${name}=${raw} must be a contract address.`);
  return ethers.getAddress(raw);
}

async function main(): Promise<void> {
  const pool = addressEnv("UPGRADE_POOL");
  const implementation = addressEnv("UPGRADE_IMPLEMENTATION");
  const problems = await upgradeTreeProblems(pool, implementation);
  if (problems.length > 0)
    throw new Error(`upgrade refused:\n  ${problems.join("\n  ")}`);
  console.log(
    `${implementation} is this checkout's DarkPool, and pool ${pool} on ${network.name} saves the same roots under it as under its live implementation.`,
  );
}

if (require.main === module) {
  main()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
