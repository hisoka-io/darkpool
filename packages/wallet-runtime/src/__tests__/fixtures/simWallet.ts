import { Wallet } from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  type ClientDeps,
  type ClientProver,
  HowlClient,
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

export async function openSimWallet(
  chain: SimChain,
  options: Partial<ClientDeps> & {
    readonly phrase?: string;
    readonly key?: string;
    readonly prover?: ClientProver;
  } = {},
): Promise<SimWallet> {
  const { phrase, key, ...deps } = options;
  const reads = (deps.provider as SimNode | undefined) ?? new SimNode(chain);
  const own = new SimNode(chain);
  const signer = new Wallet(key ?? Wallet.createRandom().privateKey, own);
  if (chain.balanceOf(SIM_TOKEN, signer.address) === 0n)
    chain.mint(SIM_TOKEN, signer.address, PURSE);
  const lines: string[] = [];
  const client = await HowlClient.open({
    signer,
    config: SIM_CONFIG,
    seed: await SeedRoot.fromMnemonic(phrase ?? PHRASE),
    prover: simProver,
    logSpan: 50_000,
    receiptPollMs: 1,
    receiptTimeoutMs: 400,
    log: (line) => lines.push(line),
    ...deps,
    provider: reads,
  });
  return { client, reads, own, account: signer.address, lines };
}
