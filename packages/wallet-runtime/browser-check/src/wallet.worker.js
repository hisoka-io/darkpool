// The wallet's worker, the way a page writes it. The check hands its node over in the worker's name, so none is built in.
import "@hisoka/wallet-runtime/shims";
import {
  networkFor,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { proverSite } from "./proverSite.js";

const { rpcUrls, flipProof } = JSON.parse(self.name);
const built = networkFor(__HOWL_LOCAL_POOL__);
const network = rpcUrls ? { ...built, rpcUrls } : built;
const real = new BrowserProver(proverSite());
const prover = !flipProof
  ? real
  : new Proxy(real, {
      get: (_, circuit) => async (witness) => {
        const proved = await real[circuit](witness);
        proved.proof[proved.proof.length >> 1] ^= 1;
        return proved;
      },
    });

serveWallet((ask) => openBrowserWallet({ network, prover, ...ask }), self);
