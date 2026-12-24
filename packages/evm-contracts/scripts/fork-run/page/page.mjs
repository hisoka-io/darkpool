// The page of the fork run: one visitor's wallet in its worker (wallet.worker.mjs), reached through the Nox transport
// with the switch off, so reads go to the local node and spends to the local relayer when one is named. A payment with a
// fee leaves from the worker itself, through the mesh the page is given. The driver
// (../drive.mjs) calls `forkRun` step by step.
import { openPageWallet } from "@hisoka/wallet-runtime/page";
import { lendTransport, openTransport } from "@hisoka/nox-transport";
import { NonceManager, Wallet } from "ethers";

/** EIP-1193's code for a request the account's holder turned down: the wallet then knows nothing was sent. */
const TURNED_DOWN = 4001;

let wallet;
let transport;
let channel;
let asked = 0;
const waiting = new Map();
const progress = [];
/** Calls of the selector `holding` that the public account was asked to send, kept and not sent. */
const held = [];
let holding = null;

const plain = (value) =>
  JSON.parse(
    JSON.stringify(value, (_, v) => (typeof v === "bigint" ? v.toString() : v)),
  );

/** Asks the wallet's worker for something of the run's own: its records, or to hold the relayer's calls. */
const askWorker = (name, value) =>
  new Promise((resolve) => {
    const id = asked++;
    waiting.set(id, resolve);
    channel.postMessage({ ask: id, name, value });
  });

globalThis.forkRun = {
  /** setup: { rpc, relayer, raven, chainId, phrase, accountKey, mesh, plant }; mesh, when the wallet may pay the exits
   *  of one: { registry, entryPoint, adapter, feeToken } */
  async open(setup) {
    transport = openTransport({
      mode: "direct",
      relayerUrl: setup.relayer,
      rpcUrls: [setup.rpc],
      chainId: BigInt(setup.chainId),
    });
    const name = crypto.randomUUID();
    channel = new BroadcastChannel(name);
    channel.onmessage = ({ data }) => {
      waiting.get(data.reply)?.(data.value);
      waiting.delete(data.reply);
    };
    const worker = new Worker(new URL("./wallet.worker.mjs", import.meta.url), {
      /* @vite-ignore */
      type: "module",
      name: JSON.stringify({
        channel: name,
        raven: setup.raven,
        rpc: setup.rpc,
        mesh: setup.mesh,
        plant: setup.plant,
      }),
    });
    lendTransport(worker, () => transport);
    wallet = await openPageWallet({
      phrase: setup.phrase,
      worker,
      progress: (at) => progress.push({ ...plain(at), ms: performance.now() }),
    });
    const account = new NonceManager(
      new Wallet(setup.accountKey, transport.account),
    );
    await wallet.connect({
      provider: account.provider,
      getAddress: () => account.getAddress(),
      sendTransaction: (tx) => {
        if (holding === null || !tx.data.startsWith(holding))
          return account.sendTransaction(tx);
        held.push({ to: tx.to, data: tx.data });
        throw Object.assign(new Error("held by the fork run"), {
          code: TURNED_DOWN,
        });
      },
    });
    return {
      isolated: crossOriginIsolated,
      tokens: wallet.tokens,
      spendsBy: wallet.spendsBy,
      account: wallet.account,
    };
  },

  /** One of the wallet's calls; amounts arrive as decimal text. */
  async call(name, ...args) {
    const amounts = {
      shield: [1],
      pay: [1],
      cashOut: [1],
      payWithFee: [1, 3],
    };
    const given = args.map((arg, i) =>
      amounts[name]?.includes(i) ? BigInt(arg) : arg,
    );
    const start = performance.now();
    try {
      const result = await wallet[name](...given);
      return { ok: plain(result ?? null), ms: performance.now() - start };
    } catch (cause) {
      return {
        error: {
          name: cause?.name ?? "",
          code: cause?.code ?? "",
          message: cause instanceof Error ? cause.message : String(cause),
        },
        ms: performance.now() - start,
      };
    }
  },

  /** From now on a call of `selector` is kept and not sent, by the public account or by the worker in place of the
   *  relayer; null lets every call through again. */
  async hold(where, selector) {
    if (where === "account") holding = selector;
    else await askWorker("hold", selector);
  },

  async records() {
    const worker = await askWorker("records");
    return { ...worker, held: [...held, ...worker.held], progress };
  },

  async close() {
    await wallet.close();
    transport.close();
    channel.close();
  },
};
