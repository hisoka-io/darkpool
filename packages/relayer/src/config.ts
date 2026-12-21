import { getAddress, parseEther, parseUnits } from "ethers";

/** The one chain this service runs on. A local fork of it reports the same id. */
export const SEPOLIA_CHAIN_ID = 11_155_111n;

export interface RelayerConfig {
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
  readonly wei: bigint;
  readonly perDay: number;
  /** ETH the drip leaves for landing spends. */
  readonly keepWei: bigint;
}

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
  const eth = (name: string, otherwise: string) =>
    parseEther(text(name, otherwise));
  return {
    rpcUrls: text("RELAYER_RPC_URLS")
      .split(",")
      .map((url) => new URL(url.trim()).href),
    pool: getAddress(text("RELAYER_POOL")),
    host: text("RELAYER_HOST", "127.0.0.1"),
    port: count("RELAYER_PORT", 18_950),
    stateDir: text("RELAYER_STATE_DIR"),
    maxGasPriceWei: parseUnits(text("RELAYER_MAX_GAS_PRICE_GWEI", "1"), "gwei"),
    maxWeiPerDay: eth("RELAYER_MAX_ETH_PER_DAY", "0.01"),
    maxSpendsPerHour: count("RELAYER_MAX_SPENDS_PER_HOUR", 60),
    drip: env.RELAYER_DRIP_TOKEN
      ? {
          token: getAddress(env.RELAYER_DRIP_TOKEN),
          tokenAmount: BigInt(text("RELAYER_DRIP_TOKEN_UNITS", "100000000")),
          wei: eth("RELAYER_DRIP_ETH", "0.0001"),
          perDay: count("RELAYER_DRIPS_PER_DAY", 50),
          keepWei: eth("RELAYER_DRIP_KEEP_ETH", "0.005"),
        }
      : null,
  };
}
