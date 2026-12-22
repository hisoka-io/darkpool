import { Wallet } from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";
import { ERC20_INTERFACE } from "../../abi.js";
import {
  type ClientDeps,
  type ClientProver,
  HowlClient,
  HowlWallet,
  type WalletProgress,
  type WalletToken,
} from "../../client/index.js";
import {
  SIM_CHAIN_ID,
  SIM_KEYSTORE,
  SIM_POOL,
  SIM_START_BLOCK,
  SIM_TOKEN,
  type SimChain,
  SimNode,
  simProver,
} from "./simPool.js";

export const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
export const OTHER_PHRASE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
export const PURSE = 10_000_000_000n;

export const SIM_CONFIG = {
  chainId: SIM_CHAIN_ID,
  pool: SIM_POOL,
  keystore: SIM_KEYSTORE,
  startBlock: SIM_START_BLOCK,
};

/** A wallet on the simulated pool whose reads and sends go through nodes of their own, so a test can tell what each
 *  was told. */
export interface SimWallet {
  readonly client: HowlClient;
  /** The node the wallet reads from. */
  readonly reads: SimNode;
  /** The node behind the wallet's public account. */
  readonly own: SimNode;
  readonly account: string;
  readonly lines: string[];
}

export const approveData = (value: bigint): string =>
  ERC20_INTERFACE.encodeFunctionData("approve", [SIM_POOL, value]);

export const SIM_HUSD = { symbol: "hUSD", address: SIM_TOKEN, decimals: 6 };

type SimOptions = Partial<ClientDeps> & {
  readonly phrase?: string;
  readonly key?: string;
  readonly prover?: ClientProver;
  /** Opens without a public account. */
  readonly noAccount?: boolean;
};

async function simDeps(
  chain: SimChain,
  options: SimOptions,
): Promise<{ deps: ClientDeps } & Omit<SimWallet, "client">> {
  const { phrase, key, noAccount, ...rest } = options;
  const reads = (rest.provider as SimNode | undefined) ?? new SimNode(chain);
  const own = new SimNode(chain);
  const signer = new Wallet(key ?? Wallet.createRandom().privateKey, own);
  if (chain.balanceOf(SIM_TOKEN, signer.address) === 0n)
    chain.mint(SIM_TOKEN, signer.address, PURSE);
  const lines: string[] = [];
  const deps: ClientDeps = {
    config: SIM_CONFIG,
    seed: await SeedRoot.fromMnemonic(phrase ?? PHRASE),
    prover: simProver,
    logSpan: 50_000,
    receiptPollMs: 1,
    receiptTimeoutMs: 400,
    log: (line) => lines.push(line),
    clock: () => Number(chain.time),
    ...rest,
    ...(noAccount === true ? {} : { signer }),
    provider: reads,
  };
  return { deps, reads, own, account: signer.address, lines };
}

/** The same wallet by amount, with every progress event it told. */
export async function openSimCalls(
  chain: SimChain,
  options: SimOptions & { readonly tokens?: readonly WalletToken[] } = {},
): Promise<
  Omit<SimWallet, "client"> & {
    readonly wallet: HowlWallet;
    readonly told: WalletProgress[];
  }
> {
  const { tokens = [SIM_HUSD], ...own } = options;
  const { deps, ...rest } = await simDeps(chain, own);
  const told: WalletProgress[] = [];
  const wallet = await HowlWallet.open({
    ...deps,
    tokens,
    progress: (at) => told.push(at),
  });
  return { ...rest, wallet, told };
}

export async function openSimWallet(
  chain: SimChain,
  options: SimOptions = {},
): Promise<SimWallet> {
  const { deps, ...rest } = await simDeps(chain, options);
  return { ...rest, client: await HowlClient.open(deps) };
}
