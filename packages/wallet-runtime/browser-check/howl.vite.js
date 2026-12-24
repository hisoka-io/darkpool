// The bundler settings a page needs for the wallet (a page's own config copies `howl`):
//  - `util` and `tty` resolve to the shims of packages/wallets/browser-shims, and src/globals.js runs first;
//  - @aztec/foundation, the field library under the wallet, stays out of Vite's dependency pre-bundling; the CommonJS
//    parts under it go in, or the dev server cannot load them;
//  - the manifest of the prover's files is built into the page, which checks every prover file against it;
//  - so is the pool on the local development chain that HOWL_DEPLOYMENT, HOWL_LOCAL_RPC and HOWL_LOCAL_TOKENS name, or
//    null: the wallet then opens the Sepolia network.
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const PACKAGES = join(HERE, "../..");
const SHIMS = join(PACKAGES, "wallets/browser-shims");
const fromWallets = createRequire(join(PACKAGES, "wallets/package.json"));
// CommonJS parts beside @aztec/foundation: the dev server has to bundle these ahead.
const FOUNDATION = realpathSync(
  join(PACKAGES, "wallets/node_modules/@aztec/foundation"),
);
const COMMONJS = [
  "pino",
  "sha3",
  "hash.js",
  "detect-node",
  "bn.js",
  "pako",
  "lodash.clonedeepwith",
  "lodash.chunk",
];
const built = (file) => {
  const path = join(PACKAGES, file);
  if (!existsSync(path)) throw new Error(`${file} is missing: run pnpm build`);
  return path;
};

/** The folder `packages/prover/scripts/browser-site.mjs` wrote, which `PROVER_SITE` names; check.mjs serves it at
 *  `/prover`. */
export const PROVER_SITE = process.env.PROVER_SITE ?? "";
const proverManifest = () => {
  const file = join(PROVER_SITE, "manifest.json");
  if (PROVER_SITE === "" || !existsSync(file))
    throw new Error(
      "set PROVER_SITE to the folder packages/prover/scripts/browser-site.mjs wrote: it holds the prover's files and their manifest.json",
    );
  return readFileSync(file, "utf8");
};

const { localPoolFromEnv } = await import(
  built("wallet-runtime/dist/client.js")
);

export const howl = {
  define: {
    __PROVER_MANIFEST__: proverManifest(),
    __HOWL_LOCAL_POOL__: JSON.stringify(
      localPoolFromEnv(process.env, (file) => readFileSync(file, "utf8")),
    ),
  },
  resolve: {
    alias: [
      { find: /^util$/, replacement: join(SHIMS, "util.js") },
      { find: /^tty$/, replacement: join(SHIMS, "tty.js") },
      { find: /^buffer$/, replacement: fromWallets.resolve("buffer/") },
      {
        find: "@hisoka/prover/browser",
        replacement: built("prover/dist/browser.js"),
      },
      {
        find: "@hisoka/wallet-runtime/browser",
        replacement: built("wallet-runtime/dist/browser.js"),
      },
      {
        find: "@hisoka/wallet-runtime/page",
        replacement: built("wallet-runtime/dist/page.js"),
      },
      {
        find: "@hisoka/wallet-runtime/fake",
        replacement: built("wallet-runtime/dist/fake.js"),
      },
      // The worker's first import.
      {
        find: "@hisoka/wallet-runtime/shims",
        replacement: join(HERE, "src/globals.js"),
      },
      ...COMMONJS.map((name) => ({
        find: name,
        replacement: realpathSync(join(FOUNDATION, "../..", name)),
      })),
    ],
  },
  worker: { format: "es" },
  optimizeDeps: {
    exclude: ["@aztec/foundation"],
    include: COMMONJS,
  },
};
