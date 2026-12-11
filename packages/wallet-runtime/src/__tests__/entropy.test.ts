import { describe, expect, it } from "vitest";
import { newPlanId, type EntropyPort } from "../spend/entropy.js";

/** Deterministic entropy: each call fills its bytes from a counter that never repeats. */
class CountingEntropy implements EntropyPort {
  private next = 0;

  randomBytes(n: number): Uint8Array {
    return Uint8Array.from({ length: n }, () => this.next++ & 0xff);
  }
}

describe("entropy", () => {
  it("gives distinct plan ids", () => {
    const entropy = new CountingEntropy();
    const a = newPlanId(entropy);
    expect(a).toMatch(/^0x[0-9a-f]{32}$/);
    expect(newPlanId(entropy)).not.toBe(a);
  });
});
