// The wallet's worker as HANDOVER.md writes it; its settings and its faults come in its name.
import "./globals.js";
import {
  HOWL_SEPOLIA,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { noirWasm } from "./noir.js";

const { rpcUrls, rows, relayer, fullDisk, big } = JSON.parse(self.name || "{}");
const network = {
  ...HOWL_SEPOLIA,
  ...(rpcUrls ? { rpcUrls } : {}),
  ...(big
    ? {
        config: { ...big.config, chainId: BigInt(big.config.chainId) },
        tokens: big.tokens,
      }
    : {}),
};
const prover = new BrowserProver({
  noirWasm,
  srsHosts: [`${self.location.origin}/srs`],
});

if (fullDisk) {
  const put = IDBObjectStore.prototype.put;
  IDBObjectStore.prototype.put = function (value, key) {
    if (this.name === "rows" && String(value).length > fullDisk)
      throw new DOMException("the quota is full", "QuotaExceededError");
    return put.call(this, value, key);
  };
}

// What a crash looks like from outside: an error nobody caught, or a worker that is simply gone.
self.addEventListener("message", ({ data }) => {
  if (data === "throw")
    setTimeout(() => {
      throw new Error("planted");
    });
  if (data === "vanish") self.close();
  if (data === "spin") for (;;);
});

serveWallet(
  (ask) =>
    openBrowserWallet({
      network,
      prover,
      ...(rows ? { rows: () => fetch(rows).then((r) => r.json()) } : {}),
      ...(relayer === "silent"
        ? {
            submitter: {
              sender: "relayer",
              submit: () => new Promise(() => undefined),
            },
          }
        : {}),
      ...ask,
    }),
  self,
);
