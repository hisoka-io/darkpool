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
import {
  AbstractSigner,
  Contract,
  HDNodeWallet,
  type Provider,
  type TransactionRequest,
  type TransactionResponse,
  Wallet,
} from "ethers";

export const PROVER: ClientProver = {
  deposit: proveDeposit,
  transfer: proveTransfer,
  split: proveSplit,
  join: proveJoin,
  withdraw: proveWithdraw,
  keystoreRegister: proveKeystoreRegister,
};

/** Stands in for the client's submitter slot: hands what the client would sign to the relayer instead. */
class RelayerSigner extends AbstractSigner {
  constructor(
    private readonly transport: Transport,
    private readonly address: string,
    readonly provider: Provider,
    readonly calls: { to: string; data: string }[],
  ) {
    super(provider);
  }
  getAddress = async () => this.address;
  connect = () => this;
  signTransaction = () => Promise.reject(new Error("the relayer signs"));
  signMessage = () => Promise.reject(new Error("the relayer signs"));
  signTypedData = () => Promise.reject(new Error("the relayer signs"));

  override async sendTransaction(
    tx: TransactionRequest,
  ): Promise<TransactionResponse> {
    const call = { to: String(tx.to), data: String(tx.data) };
    this.calls.push(call);
    const outcome = await this.transport.relayer!.submit(call, {
      planId: "visitor",
      nullifiers: [],
      commitments: [],
    });
    if (outcome.status !== "included")
      throw Object.assign(new Error(JSON.stringify(outcome)), {
        // The client reads this code as "nothing was sent", which only a refusal means.
        code: outcome.status === "not-sent" ? "ACTION_REJECTED" : "UNKNOWN",
      });
    const response = await this.provider.getTransaction(outcome.txHash);
    if (response === null) throw new Error("the landed transaction is gone");
    return response;
  }
}

export interface Visitor {
  readonly wallet: HDNodeWallet;
  readonly provider: Provider;
  readonly token: Contract;
  /** Every call that went to the relayer, in order. */
  readonly relayed: { to: string; data: string }[];
  /** The visitor's own account shields. */
  readonly shields: HowlClient;
  /** The same seed; the relayer lands what it sends. */
  readonly spends: HowlClient;
}

export async function openVisitor(
  transport: Transport,
  config: PoolConfig,
  tokenAddress: string,
  relayer: string,
  log: (line: string) => void,
): Promise<Visitor> {
  const provider = transport.providers[0]!;
  const wallet = Wallet.createRandom().connect(transport.account);
  // Pays what the chain asks: some nodes suggest a tip that the visitor's test money could not cover.
  const send = wallet.sendTransaction.bind(wallet);
  wallet.sendTransaction = async (tx) => {
    const { baseFeePerGas } = (await provider.getBlock("latest"))!;
    return send({
      ...tx,
      maxPriorityFeePerGas: 1_000_000n,
      maxFeePerGas: baseFeePerGas! * 4n + 1_000_000n,
    });
  };
  const phrase = Wallet.createRandom().mnemonic!.phrase;
  const relayed: Visitor["relayed"] = [];
  const open = async (signer: AbstractSigner) =>
    HowlClient.open({
      provider,
      signer,
      config,
      seed: await SeedRoot.fromMnemonic(phrase),
      prover: PROVER,
      logSpan: 50_000,
      receiptPollMs: 1_000,
      receiptTimeoutMs: 180_000,
      log,
    });
  const shields = await open(wallet);
  const spends = await open(
    new RelayerSigner(transport, relayer, provider, relayed),
  );
  // Opens the spending session's payment log before the first shield, so its first payment needs no split.
  await spends.sync();
  const token = new Contract(
    tokenAddress,
    ["function balanceOf(address) view returns (uint256)"],
    provider,
  );
  return { wallet, provider, token, relayed, shields, spends };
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
