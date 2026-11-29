/**
 * The external libraries the DarkPool implementation links, and how to deploy and check them. deploy.ts,
 * validate-upgrade-safety.ts and every test fixture that builds a DarkPool factory read this one list.
 */

import { ethers } from "hardhat";
import { keccak256, type Signer } from "ethers";

/** Every library the DarkPool implementation links, by name, with its source file. */
export const DARK_POOL_LIBRARIES = {
  Poseidon2: "contracts/Poseidon/Poseidon2.sol",
  DarkPoolAdmin: "contracts/libraries/DarkPoolAdmin.sol",
  PublicMemoLib: "contracts/libraries/PublicMemoLib.sol",
} as const;

export type DarkPoolLibraryName = keyof typeof DARK_POOL_LIBRARIES;
export type DarkPoolLibraries = Record<DarkPoolLibraryName, string>;

/** A compiled artifact's link slots: source -> library -> byte ranges holding its 20-byte address. */
export type LinkReferences = Record<
  string,
  Record<string, readonly { readonly start: number; readonly length: number }[]>
>;

/** Deploys DarkPoolAdmin and PublicMemoLib beside an already deployed Poseidon2, which both also link. */
export async function deployDarkPoolLibraries(
  poseidon2: string,
  signer?: Signer,
): Promise<DarkPoolLibraries> {
  // Each deploy is mined before the next is sent, so a lagging RPC cannot hand both the same pending nonce.
  const admin = await (
    await ethers.getContractFactory("DarkPoolAdmin", {
      signer,
      libraries: { Poseidon2: poseidon2 },
    })
  ).deploy();
  await admin.waitForDeployment();
  const memo = await (
    await ethers.getContractFactory("PublicMemoLib", {
      signer,
      libraries: { Poseidon2: poseidon2 },
    })
  ).deploy();
  await memo.waitForDeployment();
  return {
    Poseidon2: poseidon2,
    DarkPoolAdmin: await admin.getAddress(),
    PublicMemoLib: await memo.getAddress(),
  };
}

/**
 * One line per way the runtime code of a deployed DarkPool implementation fails to link exactly `libraries`: a link
 * slot holding another address, a library the artifact links that this list does not name, or the reverse.
 */
export function darkPoolLinkProblems(
  runtimeCode: string,
  deployedLinkReferences: LinkReferences,
  libraries: DarkPoolLibraries,
): string[] {
  const problems: string[] = [];
  const code = runtimeCode.toLowerCase().replace(/^0x/, "");
  const linked = new Set<string>();
  for (const [source, libs] of Object.entries(deployedLinkReferences)) {
    for (const [name, slots] of Object.entries(libs)) {
      linked.add(name);
      if (!(name in DARK_POOL_LIBRARIES)) {
        problems.push(
          `links ${source}:${name}, which DARK_POOL_LIBRARIES does not name`,
        );
        continue;
      }
      const libName = name as DarkPoolLibraryName;
      if (DARK_POOL_LIBRARIES[libName] !== source) {
        problems.push(
          `links ${name} from ${source}, expected ${DARK_POOL_LIBRARIES[libName]}`,
        );
      }
      const want = libraries[libName].toLowerCase().replace(/^0x/, "");
      for (const { start, length } of slots) {
        const got = code.slice(start * 2, (start + length) * 2);
        if (got !== want) {
          problems.push(
            `${name} link slot at byte ${start} holds 0x${got}, expected 0x${want}`,
          );
        }
      }
    }
  }
  for (const name of Object.keys(DARK_POOL_LIBRARIES)) {
    if (!linked.has(name)) problems.push(`does not link ${name}`);
  }
  return problems;
}

/**
 * One line per way the runtime code at `libraries[name]` differs from the compiled library linked to `libraries`.
 * solc writes a library's own address into its call-protection PUSH20 (bytes 1..20) at deploy time, so that slot is
 * filled with the deployed address before the comparison.
 */
export function libraryCodeProblems(
  name: DarkPoolLibraryName,
  runtimeCode: string,
  deployedBytecode: string,
  deployedLinkReferences: LinkReferences,
  libraries: DarkPoolLibraries,
): string[] {
  const hex = (value: string): string => value.toLowerCase().replace(/^0x/, "");
  const problems: string[] = [];
  let expected = hex(deployedBytecode);
  const put = (start: number, address: string): void => {
    expected =
      expected.slice(0, start * 2) +
      hex(address) +
      expected.slice((start + 20) * 2);
  };
  for (const [source, libs] of Object.entries(deployedLinkReferences)) {
    for (const [linked, slots] of Object.entries(libs)) {
      if (!(linked in DARK_POOL_LIBRARIES)) {
        problems.push(
          `${name} links ${source}:${linked}, which DARK_POOL_LIBRARIES does not name`,
        );
        continue;
      }
      for (const { start } of slots) {
        put(start, libraries[linked as DarkPoolLibraryName]);
      }
    }
  }
  if (!expected.startsWith("73" + "0".repeat(40))) {
    problems.push(
      `${name} artifact does not open with the library call-protection PUSH20`,
    );
    return problems;
  }
  put(1, libraries[name]);
  const code = hex(runtimeCode);
  if (code !== expected) {
    problems.push(
      `${name} at ${libraries[name]} runs code ${keccak256("0x" + code)}, ` +
        `expected ${keccak256("0x" + expected)} (the compiled artifact linked to the deployed libraries)`,
    );
  }
  return problems;
}
