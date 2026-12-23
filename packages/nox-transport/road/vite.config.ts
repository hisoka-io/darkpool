import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";

const shims = path.join(import.meta.dirname, "../../wallets/browser-shims");

/** The folder `packages/prover/scripts/browser-site.mjs` wrote. Its manifest is built into the page, which checks every
 *  prover file against it; `road/serve.mjs` serves the folder at `/prover`. */
const proverSite =
  process.env.PROVER_SITE ?? path.join(import.meta.dirname, "prover-site");
const proverManifest = (): string => {
  const file = path.join(proverSite, "manifest.json");
  if (!fs.existsSync(file))
    throw new Error(
      `${file} is missing: write the prover's files with packages/prover/scripts/browser-site.mjs and name the folder in PROVER_SITE`,
    );
  return fs.readFileSync(file, "utf8");
};

export default defineConfig({
  root: import.meta.dirname,
  define: { __PROVER_MANIFEST__: proverManifest() },
  resolve: {
    alias: { util: `${shims}/util.js`, tty: `${shims}/tty.js` },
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
  // For Vite's dev server: the field library under the wallet stays out of its pre-bundling, and three CommonJS parts
  // of that library go in.
  optimizeDeps: {
    exclude: ["@aztec/foundation"],
    include: ["pino", "sha3", "hash.js"].map(
      (name) => `@hisoka/wallets > @aztec/foundation > ${name}`,
    ),
    esbuildOptions: { target: "esnext" },
  },
  server: {
    headers: {
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-embedder-policy": "require-corp",
    },
  },
  worker: { format: "es" },
});
