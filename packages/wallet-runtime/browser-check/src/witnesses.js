// One witness of each note circuit, taken from the client running against the pool in memory.
import { Wallet } from "ethers";
import { HowlWallet } from "@hisoka/wallet-runtime/browser";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  SIM_CHAIN_ID,
  SIM_KEYSTORE,
  SIM_POOL,
  SIM_START_BLOCK,
  SIM_TOKEN,
  SimChain,
  SimNode,
  simProver,
} from "../../src/__tests__/fixtures/simPool.ts";

const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/** The witness of a 100 unit deposit. */
export async function depositWitness() {
  const chain = await SimChain.start();
  const node = new SimNode(chain);
  const signer = Wallet.createRandom().connect(node);
  chain.mint(SIM_TOKEN, signer.address, 100n);
  let taken;
  const wallet = await HowlWallet.open({
    provider: node,
    signer,
    config: {
      chainId: SIM_CHAIN_ID,
      pool: SIM_POOL,
      keystore: SIM_KEYSTORE,
      startBlock: SIM_START_BLOCK,
    },
    tokens: [{ symbol: "hUSD", address: SIM_TOKEN, decimals: 6 }],
    seed: await SeedRoot.fromMnemonic(PHRASE),
    prover: {
      ...simProver,
      deposit: (witness) => {
        taken = witness;
        return simProver.deposit(witness);
      },
    },
    logSpan: 1_000,
    receiptPollMs: 5,
    receiptTimeoutMs: 10_000,
    log: () => undefined,
  });
  await wallet.shield("hUSD", 100n);
  return taken;
}
