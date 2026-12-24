import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    // A test that opens wallets derives real keys and hashes, twenty times over in the longest ones; a busy machine
    // stretches that well past the default 5 s, and past a minute for those.
    testTimeout: 240_000,
  },
});
