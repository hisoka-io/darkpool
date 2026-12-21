// The wallet's worker the way HANDOVER asks a page to write it, with a relayer behind an HTTP port. The nodes and the
// relayer come in the worker's name.
import "./globals.js";
import {
  HOWL_SEPOLIA,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { noirWasm } from "./noir.js";

const { rpcUrls, relay, srs } = JSON.parse(self.name);
const submitter = {
  sender: "relayer",
  submit: async (call, context) => {
    const res = await fetch(relay, {
      method: "POST",
      body: JSON.stringify({
        call,
        context: {
          planId: context.planId,
          nullifiers: context.nullifiers.map(String),
          commitments: context.commitments.map(String),
        },
      }),
    });
    return res.json();
  },
};
const prover = new BrowserProver({ noirWasm, srsHosts: [srs] });

serveWallet(
  (ask) =>
    openBrowserWallet({
      network: { ...HOWL_SEPOLIA, rpcUrls },
      prover,
      submitter,
      log: (line) => console.log(line),
      ...ask,
    }),
  self,
);
