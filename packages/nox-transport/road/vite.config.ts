import fs from "node:fs";
import path from "node:path";
import { localPoolFromEnv } from "@hisoka/wallet-runtime/client";
import { defineConfig } from "vite";

/** The manifest of the folder `packages/prover/scripts/browser-site.mjs` wrote, which `PROVER_SITE` names. It is built
 *  into the page, which checks every prover file against it; `road/serve.mjs` serves the folder at `/prover`. */
const proverManifest = (): string => {
  const site = process.env.PROVER_SITE;
  const file = site === undefined ? "" : path.join(site, "manifest.json");
  if (!fs.existsSync(file))
    throw new Error(
      "set PROVER_SITE to the folder packages/prover/scripts/browser-site.mjs wrote: it holds the prover's files and their manifest.json",
    );
  return fs.readFileSync(file, "utf8");
};

export default defineConfig({
  root: import.meta.dirname,
  define: {
    __PROVER_MANIFEST__: proverManifest(),
    // The pool on the local development chain that HOWL_DEPLOYMENT, HOWL_LOCAL_RPC and HOWL_LOCAL_TOKENS name, or null:
    // the wallet page then opens the Sepolia network.
    __HOWL_LOCAL_POOL__: JSON.stringify(
      localPoolFromEnv(process.env, (file) => fs.readFileSync(file, "utf8")),
    ),
  },
  build: {
    target: "esnext",
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: [
        "road/index.html",
        "road/sync.html",
        "road/open.html",
        "road/break.html",
        "road/wallet.html",
      ],
    },
  },
  optimizeDeps: { esbuildOptions: { target: "esnext" } },
  server: {
    headers: {
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-embedder-policy": "require-corp",
    },
  },
  worker: { format: "es" },
});
