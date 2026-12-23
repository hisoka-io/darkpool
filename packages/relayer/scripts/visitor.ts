// One visitor's whole path through the transport and the relayer, on whatever chain the RPC URL serves: test money, a
// shield from the visitor's own account, then spends that the relayer lands. fork-check.ts runs it on a local fork.
import {
  proveDeposit,
  proveJoin,
  proveKeystoreRegister,
  proveSplit,
  proveTransfer,
  proveWithdraw,
} from "@hisoka/prover";
import type { Transport } from "@hisoka/nox-transport";
import {
  type ClientProver,
  HowlClient,
  type LandedAction,
  type PoolConfig,
} from "@hisoka/wallet-runtime/client";
import { SeedRoot } from "@hisoka/wallets/keys";
import { Contract, type HDNodeWallet, type Provider, Wallet } from "ethers";

export const PROVER: ClientProver = {
  runsOn: "device",
  deposit: proveDeposit,
  transfer: proveTransfer,
  split: proveSplit,
  join: proveJoin,
  withdraw: proveWithdraw,
  keystoreRegister: proveKeystoreRegister,
};

export interface Visitor {
  readonly wallet: HDNodeWallet;
  readonly provider: Provider;
  readonly token: Contract;
  /** Every call that went to the relayer, in order. */
  readonly relayed: { to: string; data: string }[];
  /** The visitor's own account shields; the relayer lands the rest. */
  readonly client: HowlClient;
}

export async function openVisitor(
  transport: Transport,
  config: PoolConfig,
  tokenAddress: string,
  log: (line: string) => void,
): Promise<Visitor> {
  const provider = transport.providers[0]!;
  const wallet = Wallet.createRandom().connect(transport.account);
  const relayed: Visitor["relayed"] = [];
  const relayer = transport.relayer!;
  const client = await HowlClient.open({
    provider,
    signer: wallet,
    submitter: {
      sender: relayer.sender,
      submit: (call, context) => {
        relayed.push({ to: call.to, data: call.data });
        return relayer.submit(call, context);
      },
    },
    config,
    seed: await SeedRoot.fromMnemonic(Wallet.createRandom().mnemonic!.phrase),
    prover: PROVER,
    logSpan: 50_000,
    receiptPollMs: 1_000,
    receiptTimeoutMs: 180_000,
    log,
  });
  const token = new Contract(
    tokenAddress,
    ["function balanceOf(address) view returns (uint256)"],
    provider,
  );
  return { wallet, provider, token, relayed, client };
}

/** The leaf of the wallet's unspent note worth `value`, read back from the chain. */
export async function noteWorth(
  client: HowlClient,
  value: bigint,
): Promise<bigint> {
  const state = await client.sync();
  const found = HowlClient.unspent(state).find((n) => n.note.value === value);
  if (found === undefined) throw new Error(`no unspent note worth ${value}`);
  return found.leafIndex;
}

export type { LandedAction };
