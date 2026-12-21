import "./globals.js";
import { BrowserProver } from "@hisoka/prover/browser";
import {
  type ClientDeps,
  DEFAULT_LOG_SPAN,
  HowlClient,
} from "@hisoka/wallet-runtime/browser";
import type { Provider, Signer } from "ethers";
import { openTransport, type TransportOptions } from "../src/index.js";
import { noirWasm } from "./noir.js";

type Own = Pick<ClientDeps, "config" | "seed" | "store" | "progress">;

export async function openWallet(
  road: TransportOptions,
  account: (provider: Provider) => Signer,
  own: Own,
  show: Parameters<ReturnType<typeof openTransport>["subscribe"]>[0],
) {
  const transport = openTransport(road);
  transport.subscribe(show);
  await transport.ready;
  const [provider, spare] = transport.providers;
  const wallet = await HowlClient.open({
    ...own,
    provider: provider!,
    spare,
    signer: account(transport.account),
    submitter: transport.relayer ?? undefined,
    prover: new BrowserProver({
      noirWasm,
      srsHosts: [`${location.origin}/crs`],
    }),
    logSpan: DEFAULT_LOG_SPAN,
    receiptPollMs: 3_000,
    receiptTimeoutMs: 120_000,
    log: () => undefined,
  });
  return { transport, wallet };
}

/** A visitor's first minutes: test money once, a shield from their own account, a withdraw that the relayer lands. */
export async function firstVisit(
  { transport, wallet }: Awaited<ReturnType<typeof openWallet>>,
  token: string,
  payee: string,
) {
  await transport.relayer!.drip(wallet.sender);
  // The ETH is the second half of the gift, so the tokens are there when it is.
  while ((await transport.account.getBalance(wallet.sender)) === 0n)
    await new Promise((ok) => setTimeout(ok, 3_000));
  await wallet.deposit(token, 90_000_000n);
  const [note] = HowlClient.unspent(await wallet.sync());
  return wallet.withdraw(note!.leafIndex, 10_000_000n, payee);
}
