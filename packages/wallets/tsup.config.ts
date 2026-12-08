import { defineConfig } from "tsup";

// The base entry (`.`) never pulls the FROST surface; `./frost`, `./tx`, `./keystore`, `./keys`, `./note`, `./state`,
// `./threshold` and `./unsafe-sim` are opt-in. `splitting: true` lets the ESM builds share common chunks instead of
// duplicating them.
export default defineConfig({
  entry: {
    index: "src/index.ts",
    "frost/index": "src/frost/index.ts",
    "tx/index": "src/tx/index.ts",
    "keystore/index": "src/keystore/index.ts",
    "keys/index": "src/keys/index.ts",
    "note/index": "src/note/index.ts",
    "state/index": "src/state/index.ts",
    "threshold/index": "src/threshold/index.ts",
    "unsafe-sim/index": "src/unsafe-sim/index.ts",
  },
  format: ["cjs", "esm"],
  dts: true,
  splitting: true,
  sourcemap: true,
  clean: true,
});
