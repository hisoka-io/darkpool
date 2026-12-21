// One visit of a page whose wallet spends through a relayer. Everything that crosses the worker's channel, every progress
// event and every refusal is handed back beside the answers, with the stored rows and the cached files.
import "./globals.js";
import { JsonRpcProvider, Wallet } from "ethers";
import {
  HOWL_SEPOLIA,
  openPageWallet,
  savedPhrase,
} from "@hisoka/wallet-runtime/page";

const words = (value) =>
  JSON.stringify(value, (_, v) => (typeof v === "bigint" ? `${v}` : v));

/** Every row and record of every database of this origin, and every cached URL. */
async function kept() {
  const out = [];
  for (const { name } of await indexedDB.databases()) {
    const db = await new Promise((ok, no) => {
      const r = indexedDB.open(name);
      r.onsuccess = () => ok(r.result);
      r.onerror = () => no(r.error);
    });
    for (const table of db.objectStoreNames) {
      const ask = (r) =>
        new Promise((ok) => (r.onsuccess = () => ok(r.result)));
      const store = () => db.transaction(table).objectStore(table);
      const keys = await ask(store().getAllKeys());
      const values = await ask(store().getAll());
      values.forEach((v, i) =>
        out.push([
          `${name}/${table}/${keys[i]}`,
          typeof v === "string"
            ? v
            : new TextDecoder("latin1").decode(v.sealed),
        ]),
      );
    }
    db.close();
  }
  const cached = [];
  for (const name of await caches.keys())
    for (const r of await (await caches.open(name)).keys()) cached.push(r.url);
  return {
    rows: out,
    cached,
    local: { ...localStorage },
    session: { ...sessionStorage },
    locks: (await navigator.locks.query()).held.map((l) => l.name),
  };
}

async function run() {
  const job = await window.howlJob();
  const crossed = [];
  const worker = new Worker(new URL("./parties.worker.js", import.meta.url), {
    type: "module",
    name: words({ rpcUrls: job.rpcUrls, relay: job.relay, srs: job.srs }),
  });
  worker.addEventListener("message", ({ data }) =>
    crossed.push(["to page", words(data)]),
  );
  const channel = {
    postMessage: (m) => {
      crossed.push(["to worker", words(m)]);
      worker.postMessage(m);
    },
    terminate: () => worker.terminate(),
    addEventListener: (type, listener) =>
      worker.addEventListener(type, listener),
  };
  const told = [];
  const phrase = job.phrase ?? (await savedPhrase());
  const wallet = await openPageWallet({
    phrase,
    worker: channel,
    progress: (at) => told.push(words(at)),
    ...(job.key === undefined
      ? {}
      : {
          signer: new Wallet(
            job.key,
            new JsonRpcProvider(job.ownUrl, HOWL_SEPOLIA.config.chainId, {
              staticNetwork: true,
              cacheTimeout: -1,
              pollingInterval: 1_000,
            }),
          ),
        }),
  });
  const answers = [];
  for (const [call, ...args] of job.calls) {
    await window.howlMark(call);
    answers.push(
      await wallet[call](...args).then(
        (answer) => ({ call, answer }),
        (err) => ({
          call,
          refused: {
            code: err.code,
            message: err.message,
            context: err.context,
            stack: err.stack,
          },
        }),
      ),
    );
  }
  const stored = await kept();
  await wallet.close();
  return { answers, told, crossed, stored };
}

window.result = run().then(
  (value) => ({ ok: true, value }),
  (err) => ({ ok: false, error: String(err?.stack ?? err) }),
);
