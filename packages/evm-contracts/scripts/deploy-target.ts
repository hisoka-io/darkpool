/**
 * Which chain a deploy may send to, and with which signer. A default invocation reaches only the local development
 * chain (31337) and signs with its development account. Any other chain id needs both:
 *   DEPLOY_TO_CHAIN_ID=<that chain id>  an explicit flag naming the chain the run is connected to, and
 *   a signer supplied at run time, never a key from the hardhat network config or a .env file:
 *     DEPLOY_SIGNER_KEY_FILE=<path>     one 0x-prefixed 32-byte hex key in a mode-600 file outside the repository, or
 *     DEPLOY_SIGNER_RPC_URL=<url> and DEPLOY_SIGNER_ADDRESS=<address>
 *                                       an external signer (a hardware-wallet bridge or clef) that signs and sends.
 * The connected chain must also be the chain the network's config file names.
 */

import * as fs from "fs";
import * as path from "path";
import { ethers } from "ethers";

export const LOCAL_CHAIN_ID = 31337n;
const CHAIN_FLAG = "DEPLOY_TO_CHAIN_ID";
const KEY_FILE = "DEPLOY_SIGNER_KEY_FILE";
const SIGNER_RPC = "DEPLOY_SIGNER_RPC_URL";
const SIGNER_ADDRESS = "DEPLOY_SIGNER_ADDRESS";

export class DeployTargetError extends Error {
  constructor(detail: string) {
    super(detail);
    this.name = "DeployTargetError";
  }
}

export type SignerSource =
  | { readonly kind: "local-account" }
  | { readonly kind: "key-file"; readonly file: string }
  | {
      readonly kind: "external";
      readonly rpcUrl: string;
      readonly address: string;
    };

export interface DeployTarget {
  readonly chainId: bigint;
  readonly local: boolean;
  readonly signer: SignerSource;
}

export interface TargetInputs {
  /** The chain id the provider reports. */
  readonly chainId: bigint;
  /** The chain id the network's config file names. */
  readonly configChainId: bigint;
  readonly networkName: string;
  /** Whether the hardhat network config carries accounts (keys, a mnemonic or the node's own). */
  readonly networkHasAccounts: boolean;
  readonly env: NodeJS.ProcessEnv;
}

function set(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const raw = env[name];
  return raw === undefined || raw.trim() === "" ? undefined : raw.trim();
}

/** Decides the target or refuses; it reads nothing but its inputs, so every refusal is testable offline. */
export function resolveDeployTarget(inputs: TargetInputs): DeployTarget {
  const { chainId, configChainId, networkName, env } = inputs;
  if (chainId !== configChainId) {
    throw new DeployTargetError(
      `network ${networkName} is connected to chain id ${chainId}, but its deploy config names chain id ` +
        `${configChainId}; refusing to deploy to a chain the config was not written for.`,
    );
  }
  const flag = set(env, CHAIN_FLAG);
  const keyFile = set(env, KEY_FILE);
  const rpcUrl = set(env, SIGNER_RPC);
  const address = set(env, SIGNER_ADDRESS);
  if (chainId === LOCAL_CHAIN_ID) {
    if (flag !== undefined && flag !== LOCAL_CHAIN_ID.toString()) {
      throw new DeployTargetError(
        `${CHAIN_FLAG}=${flag} names a chain other than the connected local chain ${LOCAL_CHAIN_ID}.`,
      );
    }
    if (
      keyFile !== undefined ||
      rpcUrl !== undefined ||
      address !== undefined
    ) {
      throw new DeployTargetError(
        `${KEY_FILE}, ${SIGNER_RPC} and ${SIGNER_ADDRESS} are for a public chain; the local chain ${LOCAL_CHAIN_ID} ` +
          "signs with its development account.",
      );
    }
    return { chainId, local: true, signer: { kind: "local-account" } };
  }
  if (flag !== chainId.toString()) {
    throw new DeployTargetError(
      `network ${networkName} is chain id ${chainId}, which is not the local chain ${LOCAL_CHAIN_ID}. A deploy ` +
        `there needs ${CHAIN_FLAG}=${chainId} (got ${flag === undefined ? "nothing" : flag}) and a signer ` +
        `supplied at run time (${KEY_FILE}, or ${SIGNER_RPC} with ${SIGNER_ADDRESS}).`,
    );
  }
  if (inputs.networkHasAccounts) {
    throw new DeployTargetError(
      `network ${networkName} carries accounts in hardhat.config.ts; a public-chain deploy signs only with a ` +
        `signer supplied at run time, so set that network's accounts to [].`,
    );
  }
  if (
    keyFile !== undefined &&
    (rpcUrl !== undefined || address !== undefined)
  ) {
    throw new DeployTargetError(
      `set ${KEY_FILE} or ${SIGNER_RPC} with ${SIGNER_ADDRESS}, not both.`,
    );
  }
  if (keyFile !== undefined) {
    return {
      chainId,
      local: false,
      signer: { kind: "key-file", file: keyFile },
    };
  }
  if (rpcUrl !== undefined && address !== undefined) {
    if (!ethers.isAddress(address)) {
      throw new DeployTargetError(
        `${SIGNER_ADDRESS}=${address} is not an address.`,
      );
    }
    return {
      chainId,
      local: false,
      signer: { kind: "external", rpcUrl, address: ethers.getAddress(address) },
    };
  }
  throw new DeployTargetError(
    `chain id ${chainId} needs a signer supplied at run time: ${KEY_FILE}=<mode-600 key file outside the ` +
      `repository>, or ${SIGNER_RPC} with ${SIGNER_ADDRESS} for an external signer.`,
  );
}

/**
 * The checkout `from` sits in and, when that checkout is a linked worktree (its `.git` is a file naming a gitdir),
 * the main checkout that holds the shared git directory: a key file in either is inside the repository.
 */
function repositoryRoots(from: string): string[] {
  let dir = path.resolve(from);
  for (;;) {
    const dotGit = path.join(dir, ".git");
    if (fs.existsSync(dotGit)) {
      const roots = [fs.realpathSync(dir)];
      if (fs.statSync(dotGit).isFile()) {
        const main = mainCheckout(dotGit);
        if (main !== null && !roots.includes(main)) roots.push(main);
      }
      return roots;
    }
    const parent = path.dirname(dir);
    if (parent === dir) return [];
    dir = parent;
  }
}

/** The main checkout behind a worktree's `.git` file (`gitdir: <dir>`, whose `commondir` names the shared .git). */
function mainCheckout(dotGitFile: string): string | null {
  const pointer = /^gitdir:\s*(.+)$/m.exec(fs.readFileSync(dotGitFile, "utf8"));
  if (pointer === null) {
    throw new DeployTargetError(
      `${dotGitFile} is a file without a gitdir line; cannot tell where the repository ends.`,
    );
  }
  const gitDir = path.resolve(path.dirname(dotGitFile), pointer[1].trim());
  const commonFile = path.join(gitDir, "commondir");
  const commonDir = fs.existsSync(commonFile)
    ? path.resolve(gitDir, fs.readFileSync(commonFile, "utf8").trim())
    : gitDir;
  if (!fs.existsSync(commonDir)) {
    throw new DeployTargetError(
      `${dotGitFile} points at ${commonDir}, which does not exist; cannot tell where the repository ends.`,
    );
  }
  return path.basename(commonDir) === ".git"
    ? fs.realpathSync(path.dirname(commonDir))
    : null;
}

/**
 * Reads the key file of a key-file signer. The file must sit outside the repository (the main checkout included
 * when the run starts in a linked worktree), must not be a .env file, and
 * must be readable by its owner only. The key never reaches a log or an error.
 */
export function readSignerKey(
  file: string,
  repoFrom: string = __dirname,
): string {
  const resolved = fs.realpathSync(path.resolve(file));
  for (const repo of repositoryRoots(repoFrom)) {
    const rel = path.relative(repo, resolved);
    if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
      throw new DeployTargetError(
        `${KEY_FILE} ${resolved} is inside the repository (${repo}); keep the key outside it.`,
      );
    }
  }
  if (path.basename(resolved).startsWith(".env")) {
    throw new DeployTargetError(
      `${KEY_FILE} ${resolved} is a .env file; a deploy key never sits in one.`,
    );
  }
  const mode = fs.statSync(resolved).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new DeployTargetError(
      `${KEY_FILE} ${resolved} is mode ${mode.toString(8)}; restrict it to 600.`,
    );
  }
  const key = fs.readFileSync(resolved, "utf8").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) {
    throw new DeployTargetError(
      `${KEY_FILE} ${resolved} does not hold one 0x-prefixed 32-byte hex key.`,
    );
  }
  return key;
}

/** The signer a public-chain deploy sends with, checked against the target chain. */
export async function runTimeSigner(
  target: DeployTarget,
  provider: ethers.Provider,
): Promise<ethers.Signer> {
  if (target.signer.kind === "key-file") {
    return new ethers.Wallet(readSignerKey(target.signer.file), provider);
  }
  if (target.signer.kind === "external") {
    const external = new ethers.JsonRpcProvider(target.signer.rpcUrl);
    const externalChain = (await external.getNetwork()).chainId;
    if (externalChain !== target.chainId) {
      throw new DeployTargetError(
        `${SIGNER_RPC} answers for chain id ${externalChain}, not the target chain id ${target.chainId}.`,
      );
    }
    return external.getSigner(target.signer.address);
  }
  throw new DeployTargetError(
    "the local chain signs with its development account, not a run-time signer.",
  );
}
