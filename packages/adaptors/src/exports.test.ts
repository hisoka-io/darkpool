import { describe, expect, it } from "vitest";
import * as adaptors from "./index.js";

// Chain addresses are deploy-time configuration (the adaptor constructor, the deploy script's per-chain table),
// so the package must not export a hardcoded one a caller could pick up on the wrong chain.
describe("package exports", () => {
  it("exports no hardcoded EVM address", () => {
    const addressLike = Object.entries(adaptors).filter(
      ([, value]) =>
        typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value),
    );
    expect(addressLike).toEqual([]);
  });
});
