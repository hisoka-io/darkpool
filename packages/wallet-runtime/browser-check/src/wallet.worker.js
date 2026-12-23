// The wallet's worker, the way a page writes it. The check hands its node over in the worker's name, so none is built in.
import "@hisoka/wallet-runtime/shims";
import {
  HOWL_SEPOLIA,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { noirWasm } from "@hisoka/wallet-runtime/noir-wasm";

const { rpcUrls, flipProof } = JSON.parse(self.name);
const network = rpcUrls ? { ...HOWL_SEPOLIA, rpcUrls } : HOWL_SEPOLIA;
const real = new BrowserProver({ noirWasm });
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
