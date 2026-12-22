import "./globals.js";
import {
  HOWL_SEPOLIA,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { noirWasm } from "./noir.js";

const trial = self.name ? JSON.parse(self.name) : {};
const network = trial.rpcUrls
  ? { ...HOWL_SEPOLIA, rpcUrls: trial.rpcUrls }
  : HOWL_SEPOLIA;
const prover = new BrowserProver({ noirWasm });
const rows = trial.rows
  ? () => fetch(trial.rows).then((r) => r.json())
  : undefined;
serveWallet(
  (ask) =>
    openBrowserWallet({ network, prover, ...(rows ? { rows } : {}), ...ask }),
  self,
);
