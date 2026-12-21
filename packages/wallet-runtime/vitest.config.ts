import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    // A test that opens wallets derives real keys and hashes; a busy machine stretches that well past the default 5 s.
    testTimeout: 60_000,
  },
});
