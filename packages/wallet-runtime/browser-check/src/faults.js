// A page as HANDOVER.md writes it, with a stand-in for the visitor's browser wallet that the driver can break. The
// driver (faults.mjs) calls `page.*` and reads what each call ended in.
import "./globals.js";
import { BrowserProvider } from "ethers";
import {
  newPhrase,
  openPageWallet,
  savedPhrase,
} from "@hisoka/wallet-runtime/page";

const never = () => new Promise(() => undefined);

/** The browser wallet: signs as `address` through a local fork that impersonates it. */
const extension = {
  address: null,
  url: null,
  asked: [],
  /** method -> "hang" | "refuse" | { code, message } | { answer } */
  faults: {},
  /** { to, faults }: once a transaction to `to` is signed, `faults` take over. */
  afterSend: null,
  /** "hold" leaves the prompt open until `release`. */
  prompt: "accept",
  release: null,
  /** The transactions whose prompt was left open, as the page asked for them. */
  held: [],
  /** Answers as an account whose network is another one; what it is asked to sign for this one it refuses. */
  elsewhere: false,
  /** Requests of this method that get no answer at all, counted down. */
  lose: {},
  /** Accounts that no longer answer for this page. */
  gone: [],
  other({ method, params }) {
    switch (method) {
      case "eth_chainId":
        return "0x1";
      case "eth_call":
        return "0x";
      case "eth_estimateGas":
        return "0x5208";
      case "eth_blockNumber":
        return "0x1700000";
      case "eth_sendTransaction":
        throw Object.assign(
          new Error(
            `Invalid transaction params: chainId must match the network client, got: ${params[0].chainId}, expected: 0x1`,
          ),
          { code: -32602 },
        );
      default:
        return null;
    }
  },
  async request({ method, params = [] }) {
    extension.asked.push(method);
    if (extension.lose[method] > 0) {
      extension.lose[method]--;
      return never();
    }
    if (method === "eth_accounts" || method === "eth_requestAccounts")
      return [extension.address];
    if (
      method === "eth_sendTransaction" &&
      extension.gone.includes(params[0].from.toLowerCase())
    )
      throw Object.assign(
        new Error(
          "The requested account and/or method has not been authorized by the user.",
        ),
        { code: 4100 },
      );
    if (extension.elsewhere) return extension.other({ method, params });
    if (
      method === "eth_sendTransaction" &&
      (extension.prompt === "hold" ||
        extension.prompt === params[0].to.toLowerCase())
    ) {
      extension.held.push(params[0]);
      await new Promise((go) => {
        extension.release = go;
      });
    }
    const fault = extension.faults[method] ?? extension.faults.all;
    if (fault === "hang") return never();
    if (fault === "refuse") throw new TypeError("Failed to fetch");
    if (fault?.code !== undefined)
      throw Object.assign(new Error(fault.message), { code: fault.code });
    if (fault?.answer !== undefined) return fault.answer;
    const res = await fetch(extension.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const { result, error } = await res.json();
    if (error)
      throw Object.assign(new Error(error.message), {
        code: error.code,
        data: error.data,
      });
    if (method === "eth_sendTransaction") {
      const then = extension.afterSend;
      if (then && params[0].to.toLowerCase() === then.to.toLowerCase()) {
        extension.afterSend = null;
        extension.faults = then.faults;
      }
    }
    return result;
  },
};

const seen = (cause) => ({
  ok: false,
  name: cause?.name,
  code: cause?.code ?? null,
  sentence: cause?.sentence ?? null,
  message: String(cause?.message ?? cause).slice(0, 300),
  context: cause?.context,
});

const signerOf = async (address) => {
  extension.address = address;
  return new BrowserProvider(extension, "any").getSigner();
};

const page = {
  extension,
  signerOf,
  /** { step, action, run }: `run` is the name of a change below, made at that progress event. */
  change: null,
  changes: {
    network: () => {
      extension.elsewhere = true;
    },
    account: () => page.connects(page.spare),
    accountGone: () => {
      extension.gone.push(extension.address.toLowerCase());
      return page.connects(page.spare);
    },
    disconnect: () => page.wallet.connect(null),
    close: () => {
      page.closed = page.wallet.close();
      return page.closed;
    },
  },
  spare: null,
  async connects(address) {
    await page.wallet.connect(await signerOf(address));
  },
  /** { step, action, nth, how, ms }: at that progress event every node and the extension go away for `ms`. */
  outage: null,
  wallet: null,
  worker: null,
  told: [],
  opened: null,

  async goAway({ how, ms, after = 0 }) {
    await new Promise((go) => setTimeout(go, after));
    extension.faults = { all: how };
    await window.nodes(how);
    await new Promise((go) => setTimeout(go, ms));
    extension.faults = {};
    await window.nodes("ok");
  },

  async phrase() {
    return savedPhrase();
  },

  /** Opens the wallet: the kept phrase, else `phrase`, else a new one. */
  async open({
    phrase,
    account,
    node,
    worker = {},
    reuse = false,
    early = 0,
    replace = false,
  } = {}) {
    const start = performance.now();
    const words = phrase ?? (await savedPhrase()) ?? newPhrase();
    if (!reuse)
      page.worker = new Worker(new URL("./faults.worker.js", import.meta.url), {
        type: "module",
        name: JSON.stringify(worker),
      });
    // A page that starts its worker ahead of time, to be ready sooner.
    if (early) await new Promise((go) => setTimeout(go, early));
    try {
      const wallet = await openPageWallet({
        phrase: words,
        worker: page.worker,
        progress: (at) => {
          page.told.push({ ...at, ms: Math.round(performance.now() - start) });
          const c = page.change;
          if (
            c &&
            at.step === c.step &&
            (!c.action || at.action === c.action)
          ) {
            page.change = null;
            setTimeout(
              () => void page.changes[c.run]()?.catch(() => undefined),
              c.after ?? 0,
            );
          }
          const o = page.outage;
          if (
            o &&
            at.step === o.step &&
            (!o.action || at.action === o.action)
          ) {
            page.outage = null;
            void page.goAway(o);
          }
        },
      });
      if (account) {
        extension.address = account;
        extension.url = node;
        await wallet.connect(
          await new BrowserProvider(extension, "any").getSigner(),
        );
      }
      if (replace) page.wallet = null;
      page.wallet ??= wallet;
      page.opened = wallet;
      return { ok: true, ms: Math.round(performance.now() - start) };
    } catch (cause) {
      return { ...seen(cause), ms: Math.round(performance.now() - start) };
    }
  },

  async call(name, ...args) {
    const start = performance.now();
    const end = (r) => ({ ...r, ms: Math.round(performance.now() - start) });
    try {
      return end({ ok: true, value: await page.wallet[name](...args) });
    } catch (cause) {
      return end(seen(cause));
    }
  },

  /** `open`, given up after `ms`. */
  opens(ms, options) {
    return Promise.race([
      page.open(options),
      new Promise((ok) => setTimeout(() => ok({ hung: true, ms }), ms)),
    ]);
  },

  /** The same call, given up after `ms`. */
  within(ms, name, ...args) {
    return Promise.race([
      page.call(name, ...args),
      new Promise((ok) => setTimeout(() => ok({ hung: true, ms }), ms)),
    ]);
  },
};
window.page = page;
window.ready = true;
