import { Wallet } from "ethers";
import { DARK_POOL_INTERFACE } from "../../abi.js";
import type { ClientProver, HowlWallet } from "../../client/index.js";
import type { SubmitterPort } from "../../submit/ports.js";
import { SIM_POOL, SimChain, type SimOptions, simProver } from "./simPool.js";
import { openSimCalls } from "./simWallet.js";

export const PAYOUT = Wallet.createRandom().address;
export const RELAYER = Wallet.createRandom().address;

export const total = async (w: HowlWallet): Promise<bigint> =>
  (await w.balance()).tokens[0].total;
export const calls = (chain: SimChain): string[] =>
  chain.sent.map(
    (t) =>
      DARK_POOL_INTERFACE.parseTransaction({ data: t.data })?.name ?? "approve",
  );

/** The pool's circuits, counting the proofs asked for. */
export function counted(): { prover: ClientProver; proofs: () => number } {
  let made = 0;
  const count =
    <W, R>(prove: (w: W) => Promise<R>) =>
    (w: W): Promise<R> => {
      made++;
      return prove(w);
    };
  return {
    proofs: () => made,
    prover: {
      runsOn: simProver.runsOn,
      deposit: count(simProver.deposit),
      transfer: count(simProver.transfer),
      split: count(simProver.split),
      join: count(simProver.join),
      withdraw: count(simProver.withdraw),
    },
  };
}

export async function shielded(
  amounts: readonly bigint[],
  pool: SimOptions = {},
  options: Parameters<typeof openSimCalls>[1] = {},
) {
  const chain = await SimChain.start(pool);
  const opened = await openSimCalls(chain, options);
  for (const amount of amounts) await opened.wallet.shield("hUSD", amount);
  return { chain, ...opened };
}

export const saveRoot = (chain: SimChain): Promise<string> =>
  chain.submit(
    RELAYER,
    SIM_POOL,
    DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
  );

export const relayerOn = (chain: SimChain): SubmitterPort => ({
  sender: "relayer",
  submit: async (call) => ({
    status: "included",
    txHash: await chain.submit(RELAYER, call.to, call.data),
    blockNumber: chain.head,
  }),
});
