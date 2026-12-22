// The bundler settings a page needs for the wallet (a page's own config copies `howl`):
//  - `util` and `tty` resolve to the shims of packages/wallets/browser-shims, and src/globals.js runs first;
//  - bb.js and noir_js stay out of Vite's dependency pre-bundling, which breaks their workers and WASM. The dev server
//    still cannot load the worker's CommonJS parts: use `vite build --watch` with `vite preview` for the real wallet, and
//    the dev server for screens on the stand-in;
//  - the two noir_js WASM files come from the copies noir_js itself uses.
import { existsSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const PACKAGES = join(HERE, "../..");
const SHIMS = join(PACKAGES, "wallets/browser-shims");
const NOIR = join(
  realpathSync(join(PACKAGES, "prover/node_modules/@noir-lang/noir_js")),
  "..",
);
const fromWallets = createRequire(join(PACKAGES, "wallets/package.json"));
const built = (file) => {
  const path = join(PACKAGES, file);
  if (!existsSync(path)) throw new Error(`${file} is missing: run pnpm build`);
  return path;
};

export const howl = {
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
      // The worker's first import, and what `BrowserProver` takes as `noirWasm`.
      {
        find: "@hisoka/wallet-runtime/shims",
        replacement: join(HERE, "src/globals.js"),
      },
      {
        find: "@hisoka/wallet-runtime/noir-wasm",
        replacement: join(HERE, "src/noir.js"),
      },
      { find: /^@noir-lang\/(acvm_js|noirc_abi)/, replacement: `${NOIR}/$1` },
    ],
  },
  worker: { format: "es" },
  optimizeDeps: {
    exclude: [
      "@aztec/bb.js",
      "@noir-lang/noir_js",
      "@noir-lang/acvm_js",
      "@noir-lang/noirc_abi",
    ],
  },
};
