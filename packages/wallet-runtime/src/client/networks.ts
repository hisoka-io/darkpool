import type { PoolConfig } from "./config.js";
import type { WalletToken } from "./wallet.js";

/** Everything public a wallet needs to use one deployment. */
export interface HowlNetwork {
  readonly name: string;
  readonly config: PoolConfig;
  readonly tokens: readonly WalletToken[];
  /** Read in this order: the second is asked when the first refuses or fails. */
  readonly rpcUrls: readonly [string, string];
  /** `explorer + txHash` shows a transaction. */
  readonly explorer: string;
}

/** The pool on Ethereum Sepolia, a testnet: its tokens are test tokens. */
export const HOWL_SEPOLIA: HowlNetwork = {
  name: "Ethereum Sepolia testnet",
  config: {
    chainId: 11_155_111n,
    pool: "0x17621323035148285F78638da2E28312f92D6250",
    keystore: "0xCE8F0E59111ee1D3439512f4f0f13E354999f2cb",
    startBlock: 12_327_852,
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
