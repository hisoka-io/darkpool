// The wallet's own thread: reading, hashing and proving never hold up the page.
import "./globals.js";
import { BrowserProver, parseProverManifest } from "@hisoka/prover/browser";
import {
  type LocalPool,
  networkFor,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { borrowTransport } from "../src/index.js";

declare const __PROVER_MANIFEST__: unknown;
declare const __HOWL_LOCAL_POOL__: LocalPool | null;

const prover = new BrowserProver({
  files: `${location.origin}/prover`,
  manifest: parseProverManifest(__PROVER_MANIFEST__),
});
const rows = async () => (await fetch("/howl-rows.json")).json();

serveWallet(async (ask) => {
  const { nodes, submitter } = await borrowTransport(self);
  return openBrowserWallet({
    network: networkFor(__HOWL_LOCAL_POOL__),
    prover,
    rows,
    nodes,
    submitter,
    ...ask,
  });
}, self);
