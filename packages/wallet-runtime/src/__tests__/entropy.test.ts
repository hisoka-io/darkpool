import { describe, expect, it } from "vitest";
import { newPlanId } from "../spend/entropy.js";
import { CountingEntropy } from "./fixtures/env.js";

describe("entropy", () => {
  it("gives distinct plan ids", () => {
    const entropy = new CountingEntropy();
    const a = newPlanId(entropy);
    expect(a).toMatch(/^0x[0-9a-f]{32}$/);
    expect(newPlanId(entropy)).not.toBe(a);
  });
});
