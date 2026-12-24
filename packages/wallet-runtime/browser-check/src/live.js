// One visit to a page that holds a wallet: it opens the wallet in its worker and makes the calls run-live.mjs hands over
// through `howlJob`, so neither the key nor the phrase sits in the page's address. Without a phrase in the job the page
// opens the one this browser kept. It leaves without closing the wallet, as people do. `howlSay` hears each transaction hash as soon as the node returns it.
import { JsonRpcProvider, NonceManager, Wallet } from "ethers";
import {
  networkFor,
  openPageWallet,
  savedPhrase,
} from "@hisoka/wallet-runtime/page";

/** Counts its nonces itself, so a node one block behind cannot repeat one. */
class Sender extends NonceManager {
  hashes = [];
  async sendTransaction(tx) {
    const sent = await super.sendTransaction(tx);
    this.hashes.push(sent.hash);
    await window.howlSay(`  sent ${sent.hash}`);
    return sent;
  }
}

function account({ key, rpcUrl }) {
  if (key === undefined) return undefined;
  const network = networkFor(__HOWL_LOCAL_POOL__);
  const chain = network.config.chainId;
  return new Sender(
    new Wallet(
      key,
      new JsonRpcProvider(rpcUrl ?? network.rpcUrls[0], chain, {
        staticNetwork: true,
        cacheTimeout: -1,
        pollingInterval: 1_000,
      }),
    ),
  );
}

export async function run(_query, log) {
  const job = await window.howlJob();
  const frozen = { ms: 0 };
  new PerformanceObserver((list) => {
    for (const e of list.getEntries())
      frozen.ms = Math.max(frozen.ms, e.duration);
  }).observe({ type: "longtask", buffered: true });

  const phrase = job.phrase ?? (await savedPhrase());
  if (phrase === null) throw new Error("this browser kept no phrase");
  const signer = account(job);
  const steps = [];
  const start = performance.now();
  const wallet = await openPageWallet({
    phrase,
    ...(signer === undefined ? {} : { signer }),
    worker: new Worker(new URL("./wallet.worker.js", import.meta.url), {
      type: "module",
      name: JSON.stringify({
        ...(job.rpcUrl === undefined
          ? {}
          : { rpcUrls: [job.rpcUrl, job.rpcUrl] }),
        flipProof: job.flipProof,
      }),
    }),
    progress: (at) => {
      steps.push({ ...at, ms: performance.now() - start });
      log(JSON.stringify(at));
    },
  });
  const openMs = performance.now() - start;

  const answers = [];
  for (const [call, ...args] of job.calls) {
    const from = performance.now();
    const answer = await wallet[call](...args);
    answers.push({ call, answer, ms: performance.now() - from });
  }
  return {
    openMs,
    answers,
    steps,
    hashes: signer?.hashes ?? [],
    longestFreezeMs: frozen.ms,
  };
}
