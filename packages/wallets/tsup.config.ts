import { defineConfig } from "tsup";

// The base entry (`.`) never pulls the FROST surface; `./frost`, `./tx`, `./keystore`, `./threshold` and `./unsafe-sim` are opt-in. `splitting: true` lets the
// ESM builds share common chunks instead of duplicating them.
export default defineConfig({
  entry: {
    index: "src/index.ts",
    "frost/index": "src/frost/index.ts",
    "tx/index": "src/tx/index.ts",
    "keystore/index": "src/keystore/index.ts",
    "threshold/index": "src/threshold/index.ts",
    "unsafe-sim/index": "src/unsafe-sim/index.ts",
  },
  format: ["cjs", "esm"],
  dts: true,
  splitting: true,
  sourcemap: true,
  clean: true,
});
