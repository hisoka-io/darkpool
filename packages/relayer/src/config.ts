import { getAddress, parseEther, parseUnits } from "ethers";

/** The chain this service runs on unless told otherwise. */
export const SEPOLIA_CHAIN_ID = 11_155_111n;

/** The local development chain: taken only when every RPC server is this machine, so a public deployment cannot be
 *  pointed at it by a setting. */
export const LOCAL_CHAIN_ID = 31_337n;

/** Whether `url` names this machine: `localhost` or a loopback address. */
export const isThisMachine = (url: string): boolean => {
  const { hostname } = new URL(url);
  return (
    hostname === "localhost" ||
    hostname === "[::1]" ||
    /^127(?:\.\d{1,3}){3}$/.test(hostname)
  );
};

export interface RelayerConfig {
  /** Sepolia, or the local development chain when every RPC server is this machine. */
  readonly chainId: bigint;
  /** Asked in order; a signed transaction goes to all of them. */
  readonly rpcUrls: readonly string[];
  readonly pool: string;
  readonly host: string;
  readonly port: number;
  /** Holds the key, the record of what was sent, and the operator's `pause` file. */
  readonly stateDir: string;
  readonly maxGasPriceWei: bigint;
  /** The most gas money any 24 hours may cost. */
  readonly maxWeiPerDay: bigint;
  readonly maxSpendsPerHour: number;
  /** Test money, or `null` when the service gives none. */
  readonly drip: DripConfig | null;
}

export interface DripConfig {
  readonly token: string;
  readonly tokenAmount: bigint;
  /** The least ETH a visitor gets, and the most: between them the gift follows the base fee. */
  readonly wei: bigint;
  readonly maxWei: bigint;
  readonly perDay: number;
  /** ETH the drip leaves for landing spends. */
  readonly keepWei: bigint;
}

/** Twice the largest tip the service pays, so the ceiling leaves room for a base fee. */
const LEAST_CEILING_WEI = 200_000_000n;

type Env = Readonly<Record<string, string | undefined>>;

export function configFromEnv(env: Env): RelayerConfig {
  const text = (name: string, otherwise?: string): string => {
    const value = env[name] ?? otherwise;
    if (value === undefined || value === "")
      throw new Error(`${name} is not set`);
    return value;
  };
  const count = (name: string, otherwise: number): number => {
    const value = Number(text(name, String(otherwise)));
    if (!Number.isSafeInteger(value) || value < 0)
      throw new Error(`${name} is not a whole number`);
    return value;
  };
  const eth = (name: string, otherwise: string): bigint => {
    const wei = parseEther(text(name, otherwise));
    if (wei <= 0n) throw new Error(`${name} must be above 0`);
    return wei;
  };
  const maxGasPriceWei = parseUnits(
    text("RELAYER_MAX_GAS_PRICE_GWEI", "1"),
    "gwei",
  );
  if (maxGasPriceWei < LEAST_CEILING_WEI)
    throw new Error("RELAYER_MAX_GAS_PRICE_GWEI must be at least 0.2");
  const dripWei = eth("RELAYER_DRIP_ETH", "0.0002");
  const dripMaxWei = eth("RELAYER_DRIP_MAX_ETH", "0.001");
  if (dripMaxWei < dripWei)
    throw new Error("RELAYER_DRIP_MAX_ETH is below RELAYER_DRIP_ETH");
  const rpcUrls = text("RELAYER_RPC_URLS")
    .split(",")
    .map((url) => new URL(url.trim()).href);
  const chain = text("RELAYER_CHAIN_ID", SEPOLIA_CHAIN_ID.toString());
  if (
    chain !== SEPOLIA_CHAIN_ID.toString() &&
    chain !== LOCAL_CHAIN_ID.toString()
  )
    throw new Error(
      `RELAYER_CHAIN_ID is ${chain}; this relayer runs on ${SEPOLIA_CHAIN_ID}, or on ${LOCAL_CHAIN_ID} of this machine`,
    );
  const chainId = BigInt(chain);
  const away = rpcUrls.filter((url) => !isThisMachine(url));
  if (chainId === LOCAL_CHAIN_ID && away.length > 0)
    throw new Error(
      `RELAYER_CHAIN_ID ${LOCAL_CHAIN_ID} is for RPC servers on this machine only, and ${away.map((url) => new URL(url).host).join(", ")} ${away.length === 1 ? "is" : "are"} not`,
    );
  return {
    chainId,
    rpcUrls,
    pool: getAddress(text("RELAYER_POOL")),
    host: text("RELAYER_HOST", "127.0.0.1"),
    port: count("RELAYER_PORT", 18_950),
    stateDir: text("RELAYER_STATE_DIR"),
    maxGasPriceWei,
    maxWeiPerDay: eth("RELAYER_MAX_ETH_PER_DAY", "0.01"),
    maxSpendsPerHour: count("RELAYER_MAX_SPENDS_PER_HOUR", 60),
    drip: env.RELAYER_DRIP_TOKEN
      ? {
          token: getAddress(env.RELAYER_DRIP_TOKEN),
          tokenAmount: BigInt(text("RELAYER_DRIP_TOKEN_UNITS", "100000000")),
          wei: dripWei,
          maxWei: dripMaxWei,
          perDay: count("RELAYER_DRIPS_PER_DAY", 50),
          keepWei: eth("RELAYER_DRIP_KEEP_ETH", "0.005"),
        }
      : null,
  };
}
