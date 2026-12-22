import { describe, it, expect } from "vitest";
import { swapBoundHash } from "../provers/kage/bound.js";
import { ProofInputError } from "../errors.js";

const SIX_HOURS = 21_600n;
const NOW = 1_900_000_000n;
const DATA_HASH =
  "0x6710460ea6891edb14f1c81acbc2a36bbbb50ea4d816210e461bb5a9a2aad9d2";
const CTX = {
  chainId: 1n,
  pool: "0x000000000000000000000000000000000000dEaD",
  settleCircuitId: 7n,
  settlementModule: "0x00000000000000000000000000000000000000fe",
  keystoreWindow: SIX_HOURS,
};

describe("a swap side's bound hash", () => {
  // keccak256(abi.encode(keccak256("hisoka.howl.bound"), 1, pool, 7, module, 1900000600,
  // keccak256(abi.encode(keccak256("hisoka.howl.action.swap"))), DATA_HASH)) mod r, from cast.
  it("names the settle circuit, the settlement module as submitter and the bare swap action, as KageSettlement rebuilds it", () => {
    const side = { now: NOW, expiry: NOW + 600n, dataHash: DATA_HASH };
    expect(swapBoundHash(CTX, side)).toBe(
      0x34fdfa5841a55191eac2dc8d46c4b046a994387f19bd03963647a1e18b1a9208n,
    );
    const moved = [
      swapBoundHash({ ...CTX, settlementModule: CTX.pool }, side),
      swapBoundHash({ ...CTX, settleCircuitId: 8n }, side),
      swapBoundHash({ ...CTX, chainId: 2n }, side),
      swapBoundHash(CTX, { ...side, expiry: NOW + 601n }),
      swapBoundHash(CTX, { ...side, dataHash: DATA_HASH.replace(/2$/, "3") }),
    ];
    expect(new Set([swapBoundHash(CTX, side), ...moved]).size).toBe(6);
  });

  it("caps the expiry at the keystore window of the proof time: an intent living past 6 h is refused", () => {
    const side = {
      now: NOW,
      expiry: NOW + SIX_HOURS,
      dataHash: DATA_HASH,
    };
    expect(() => swapBoundHash(CTX, side)).not.toThrow();
    expect(() =>
      swapBoundHash(CTX, { ...side, expiry: NOW + SIX_HOURS + 1n }),
    ).toThrow(ProofInputError);
    expect(() =>
      swapBoundHash(CTX, { ...side, expiry: NOW + SIX_HOURS + 1n }),
    ).toThrow("more than the keystore window (21600 s) after the proof time");
  });

  it("refuses an expiry of zero or at the proof time, and a window that is not positive", () => {
    const side = {
      now: NOW,
      expiry: 0n,
      dataHash: DATA_HASH,
    };
    expect(() => swapBoundHash(CTX, side)).toThrow(ProofInputError);
    expect(() => swapBoundHash(CTX, { ...side, expiry: NOW })).toThrow(
      ProofInputError,
    );
    expect(() =>
      swapBoundHash(
        { ...CTX, keystoreWindow: 0n },
        { ...side, expiry: NOW + 1n },
      ),
    ).toThrow("keystore window 0 s must be positive");
  });
});
