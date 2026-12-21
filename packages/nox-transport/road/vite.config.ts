import path from "node:path";
import { defineConfig, type Plugin } from "vite";

const shims = path.join(import.meta.dirname, "../../wallets/browser-shims");

/** The prover library names two setup-point hosts in its code; the page serves the pinned points itself. */
const localSetupPoints = (): Plugin => ({
  name: "local-setup-points",
  transform(code, id) {
    if (!id.includes("@aztec/bb.js") || !code.includes("https://crs.aztec-"))
      return null;
    return code.replace(
      /(['"])https:\/\/crs\.aztec-[a-z.]+\1/g,
      "(self.location.origin + '/crs')",
    );
  },
});

export default defineConfig({
  root: import.meta.dirname,
  plugins: [localSetupPoints()],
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
  // For Vite's dev server: the prover's workers and WASM break when it bundles them ahead, and three of its CommonJS parts
  // need it.
  optimizeDeps: {
    exclude: [
      "@aztec/bb.js",
      "@aztec/foundation",
      "@noir-lang/noir_js",
      "@noir-lang/acvm_js",
      "@noir-lang/noirc_abi",
    ],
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
  worker: { format: "es", plugins: () => [localSetupPoints()] },
});
