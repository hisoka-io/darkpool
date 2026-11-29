import { describe, expect, it } from "vitest";
import { AdaptorError } from "../errors.js";
import {
  CHECKPOINT_BASE_GAS,
  CHECKPOINT_GAS_PER_SET_BIT,
  checkpointGasHeadroom,
} from "./checkpoint.js";

describe("checkpoint gas headroom", () => {
  it("is the dearest checkpoint below the next power of two: every bit of the count's bit length set", () => {
    expect(checkpointGasHeadroom(1n)).toBe(CHECKPOINT_BASE_GAS);
    expect(checkpointGasHeadroom(2n)).toBe(
      CHECKPOINT_BASE_GAS + CHECKPOINT_GAS_PER_SET_BIT,
    );
    expect(checkpointGasHeadroom(3n)).toBe(checkpointGasHeadroom(2n));
    for (const n of [1n << 20n, (1n << 20n) + 1n, (1n << 21n) - 1n]) {
      expect(checkpointGasHeadroom(n)).toBe(
        CHECKPOINT_BASE_GAS + CHECKPOINT_GAS_PER_SET_BIT * 20n,
      );
    }
    expect(checkpointGasHeadroom((1n << 32n) - 1n)).toBe(
      CHECKPOINT_BASE_GAS + CHECKPOINT_GAS_PER_SET_BIT * 31n,
    );
  });

  it("never falls below the checkpoint at the count itself, whatever its popcount", () => {
    for (let n = 1n; n < 1n << 12n; n += 1n) {
      const popcount = BigInt(
        n
          .toString(2)
          .split("")
          .filter((b) => b === "1").length,
      );
      const atCount =
        CHECKPOINT_BASE_GAS + CHECKPOINT_GAS_PER_SET_BIT * (popcount - 1n);
      expect(checkpointGasHeadroom(n) >= atCount, `count ${n}`).toBe(true);
    }
  });

  it("refuses a count outside the depth-32 tree", () => {
    for (const n of [0n, -1n, 1n << 32n]) {
      expect(() => checkpointGasHeadroom(n)).toThrow(AdaptorError);
    }
  });
});
