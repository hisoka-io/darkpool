// Would a gift of test money land on Sepolia today? The relayer prices and signs one for a new address against the live
// chain, with money it only has in this question, and the live server simulates exactly what was signed. Sends nothing.
// A local fork cannot answer this: it runs the rules its anvil knows.
// Usage: tsx scripts/live-gift.ts   env: RPC
import {
  AbiCoder,
  keccak256,
  toBeHex,
  toQuantity,
  Transaction,
  Wallet,
} from "ethers";
import { configFromEnv } from "../src/config.js";
import { Relayer } from "../src/relayer.js";
import { rpcOver } from "../src/rpc.js";
import { Store } from "../src/store.js";
import { check, config, HUSD, run, stateDir } from "./fork.js";

interface Simulated {
  readonly calls: readonly {
    readonly status: string;
    readonly gasUsed: string;
    readonly error?: unknown;
  }[];
}

run("LIVE GIFT CHECK", async () => {
  const url = process.env.RPC ?? "https://ethereum-sepolia-rpc.publicnode.com";
  const live = rpcOver([url]);
  const wallet = new Wallet(Wallet.createRandom().privateKey);
  const visitor = Wallet.createRandom().address;
  const balances = AbiCoder.defaultAbiCoder().encode(
    ["address", "uint256"],
    [wallet.address, 0],
  );
  const money = {
    [wallet.address]: { balance: toQuantity(10n ** 18n) },
    [HUSD]: {
      stateDiff: { [keccak256(balances)]: toBeHex(10n ** 12n, 32) },
    },
  };
  const signed: Transaction[] = [];
  const relayer = new Relayer({
    config: configFromEnv({
      RELAYER_RPC_URLS: url,
      RELAYER_POOL: config.pool,
      RELAYER_STATE_DIR: stateDir,
      RELAYER_DRIP_TOKEN: HUSD,
    }),
    wallet,
    store: new Store(stateDir),
    rpc: async (method, params) => {
      if (method === "eth_getBalance" && params[0] === wallet.address)
        return toQuantity(10n ** 18n);
      return method === "eth_call" || method === "eth_estimateGas"
        ? live(method, [params[0], params[1] ?? "latest", money])
        : live(method, params);
    },
    broadcast: async (raw) => void signed.push(Transaction.from(raw)),
    now: () => Date.now(),
    log: () => undefined,
  });
  await relayer.drip({ address: visitor });
  const calls = signed.map(({ to, data, value, gasLimit }) => ({
    from: wallet.address,
    to,
    data,
    value: toQuantity(value),
    gas: toQuantity(gasLimit),
  }));
  const [block] = (await live("eth_simulateV1", [
    { blockStateCalls: [{ stateOverrides: money, calls }] },
    "latest",
  ])) as [Simulated];
  for (const [i, name] of ["100 hUSD", "ETH"].entries()) {
    const seen = block.calls[i];
    check(
      `${name} to a new address: ${Number(seen?.gasUsed)} gas used of ${signed[i]?.gasLimit} allowed`,
      seen?.status === "0x1",
      JSON.stringify(seen?.error),
    );
  }
});
