import {
  newPhrase,
  openPageWallet,
  savedPhrase,
  type WalletProgress,
} from "@hisoka/wallet-runtime/page";
import type { NonceManager } from "ethers";
import {
  lendTransport,
  openTransport,
  RelayerRefusal,
  type TransportOptions,
  type TransportStatus,
} from "../src/index.js";

/** Opens this browser's wallet, with a switch that turns the mixnet on and off while the wallet stays open. */
export async function openWallet(
  road: TransportOptions,
  show: (now: TransportStatus | WalletProgress) => void,
) {
  let transport = openTransport(road);
  transport.subscribe(show);
  const worker = new Worker(new URL("./wallet.worker.ts", import.meta.url), {
    type: "module",
  });
  lendTransport(worker, () => transport);
  const phrase = (await savedPhrase()) ?? newPhrase();
  const wallet = await openPageWallet({ phrase, worker, progress: show });
  return {
    wallet,
    transport: () => transport,
    flip(mode: "nox" | "direct") {
      transport.close();
      transport = openTransport({ ...road, mode });
      transport.subscribe(show);
    },
  };
}

/** A visitor's first minutes: test money once, a shield from their own account, a cash out that the relayer lands. */
export async function firstVisit(
  { wallet, transport }: Awaited<ReturnType<typeof openWallet>>,
  account: NonceManager,
  payee: string,
) {
  try {
    const { relayer, account: node } = transport();
    const gift = await relayer!.drip(await account.getAddress());
    await node.waitForTransaction(gift.txHashes.at(-1)!, 1, 120_000);
  } catch (cause) {
    // Given on an earlier try, or the account has money of its own: go on.
    const { error } = cause as Partial<RelayerRefusal>;
    if (error !== "already-given" && error !== "holds-money") throw cause;
  }
  await wallet.connect(account);
  await wallet.shield("hUSD", 90_000_000n);
  return wallet.cashOut("hUSD", 10_000_000n, payee);
}
