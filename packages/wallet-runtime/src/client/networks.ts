import { getAddress, isAddress } from "ethers";
import {
  LOCAL_CHAIN_ID,
  type PoolConfig,
  poolConfigFromJson,
} from "./config.js";
import { isThisMachine } from "../config.js";
import { ClientError } from "./errors.js";
import type { WalletToken } from "./wallet.js";

/** Everything public a wallet needs to use one deployment. */
export interface HowlNetwork {
  readonly name: string;
  readonly config: PoolConfig;
  readonly tokens: readonly WalletToken[];
  /** Read in this order: the second is asked when the first refuses or fails. */
  readonly rpcUrls: readonly [string, string];
  /** `explorer + txHash` shows a transaction; empty for a chain that has no explorer. */
  readonly explorer: string;
}

const DECIMAL = /^(?:0|[1-9][0-9]*)$/;

/**
 * The network of a pool on the local development chain, from the record `deploy.ts` writes there (`meta`, `contracts`,
 * `compliance`). The record names no tokens, so the caller does. Refused for any other chain and for a node that is
 * not this machine: a deployment elsewhere gets an entry of its own, reviewed like `HOWL_SEPOLIA`.
 */
export function localNetwork(
  deployment: string,
  at: { readonly rpcUrl: string; readonly tokens: readonly WalletToken[] },
): HowlNetwork {
  const config = poolConfigFromJson(deployment);
  if (config.chainId !== LOCAL_CHAIN_ID)
    throw new ClientError(
      "CONFIG",
      `the deployment record is of chain ${config.chainId}; a local network is chain ${LOCAL_CHAIN_ID}`,
      { chainId: config.chainId.toString() },
    );
  if (!isThisMachine(at.rpcUrl))
    throw new ClientError(
      "CONFIG",
      `a local network reads from this machine, and ${at.rpcUrl} is not on it`,
      { rpcUrl: at.rpcUrl },
    );
  const record = JSON.parse(deployment) as {
    readonly compliance?: {
      readonly publicKeyX?: unknown;
      readonly publicKeyY?: unknown;
    };
    readonly contracts?: { readonly exitQueue?: unknown };
  };
  const { publicKeyX: x, publicKeyY: y } = record.compliance ?? {};
  if (
    typeof x !== "string" ||
    typeof y !== "string" ||
    !DECIMAL.test(x) ||
    !DECIMAL.test(y)
  )
    throw new ClientError(
      "CONFIG",
      "the deployment record names no compliance key (compliance.publicKeyX, compliance.publicKeyY)",
    );
  const queue = record.contracts?.exitQueue;
  if (typeof queue !== "string" || !isAddress(queue))
    throw new ClientError(
      "CONFIG",
      "the deployment record names no payout queue (contracts.exitQueue)",
    );
  return {
    name: "Local development chain",
    config: {
      ...config,
      complianceKey: { x: BigInt(x), y: BigInt(y) },
      exitQueue: getAddress(queue),
    },
    tokens: at.tokens,
    rpcUrls: [at.rpcUrl, at.rpcUrl],
    explorer: "",
  };
}

/** A pool on the local development chain as a page's build or a script is told of it: the text of the record
 *  `deploy.ts` wrote, the node on this machine and the tokens. */
export interface LocalPool {
  readonly deployment: string;
  readonly rpcUrl: string;
  readonly tokens: readonly WalletToken[];
}

const TOKEN =
  /^([A-Za-z][A-Za-z0-9]{0,15}):(0x[0-9a-fA-F]{40}):(0|[1-9][0-9]?)$/;

/**
 * The local pool the settings name, or null when `HOWL_DEPLOYMENT` is not set: that is the file of the deployment
 * record, `HOWL_LOCAL_RPC` the node on this machine, `HOWL_LOCAL_TOKENS` the tokens as `symbol:address:decimals` with
 * commas between. `read` gives a file's text. Refused unless the three make a local network.
 */
export function localPoolFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  read: (file: string) => string,
): LocalPool | null {
  const file = env.HOWL_DEPLOYMENT;
  if (file === undefined || file === "") return null;
  const need = (name: string): string => {
    const value = env[name];
    if (value === undefined || value === "")
      throw new ClientError(
        "CONFIG",
        `HOWL_DEPLOYMENT names the local pool of ${file}, which also needs ${name}`,
        { setting: name },
      );
    return value;
  };
  const rpcUrl = need("HOWL_LOCAL_RPC");
  const tokens = need("HOWL_LOCAL_TOKENS")
    .split(",")
    .map((text): WalletToken => {
      const parts = TOKEN.exec(text.trim());
      if (parts === null || !isAddress(parts[2]))
        throw new ClientError(
          "CONFIG",
          `HOWL_LOCAL_TOKENS holds "${text.trim()}", which is not symbol:address:decimals`,
          { setting: "HOWL_LOCAL_TOKENS" },
        );
      return {
        symbol: parts[1] as string,
        address: getAddress(parts[2] as string),
        decimals: Number(parts[3]),
      };
    });
  let deployment: string;
  try {
    deployment = read(file);
  } catch (cause) {
    throw new ClientError(
      "CONFIG",
      `the deployment record ${file} that HOWL_DEPLOYMENT names does not read (${cause instanceof Error ? cause.message : String(cause)})`,
      { file },
      cause,
    );
  }
  const local = { deployment, rpcUrl, tokens };
  localNetwork(deployment, local);
  return local;
}

/** The network a page was built for or a script was started for: the local pool it was given, else Sepolia's. */
export const networkFor = (local: LocalPool | null): HowlNetwork =>
  local === null ? HOWL_SEPOLIA : localNetwork(local.deployment, local);

/** The pool on Ethereum Sepolia, a testnet: its tokens are test tokens. */
export const HOWL_SEPOLIA: HowlNetwork = {
  name: "Ethereum Sepolia testnet",
  config: {
    chainId: 11_155_111n,
    pool: "0x17621323035148285F78638da2E28312f92D6250",
    keystore: "0xCE8F0E59111ee1D3439512f4f0f13E354999f2cb",
    startBlock: 12_327_852,
    complianceKey: {
      x: 18604301489252911956688064676268491345537111734359105391835431414221219321203n,
      y: 15768034366834153934133843529518548063232325439702290551159932623803807552672n,
    },
    exitQueue: "0x4E4dFbf3b2Ca54d89c716bEDc5C02BEF9b6AE44E",
  },
  tokens: [
    {
      symbol: "hUSD",
      address: "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8",
      decimals: 6,
    },
    {
      symbol: "hETH",
      address: "0x2426267d9458EA3BC88b01D23fB2A211A9da8E4A",
      decimals: 18,
    },
  ],
  rpcUrls: [
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://rpc.sepolia.ethpandaops.io",
  ],
  explorer: "https://sepolia.etherscan.io/tx/",
};
