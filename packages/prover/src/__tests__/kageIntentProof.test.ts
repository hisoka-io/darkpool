import { describe, it, expect } from "vitest";
import { proveSwapIntent } from "../provers/kage/swapIntent.js";
import {
  INTENT_PI_LEN,
  INTENT_PROOF_LEN,
  INTENT_VK_HASH,
  INTENT_VK_LEN,
} from "../config.js";
import { swapFixture } from "./fixtures/kageSwap.js";

describe("swap_intent on bb.js (noir-recursive)", () => {
  it("proves the fixture swap with every public word the wallet primitives compute, under the pinned key", async () => {
    const f = await swapFixture();
    const r = await proveSwapIntent(f.intent);
    expect(r.verified).toBe(true);
    expect(r.publicInputs).toEqual(f.intentWords);
    expect(r.vkHash).toBe(INTENT_VK_HASH);
    expect(r.vkAsFields).toHaveLength(INTENT_VK_LEN);
    expect(r.proofAsFields).toHaveLength(INTENT_PROOF_LEN);
    expect(r.publicInputs).toHaveLength(INTENT_PI_LEN);
  }, 300_000);
});
