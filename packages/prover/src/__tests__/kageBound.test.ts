import { describe, it, expect } from "vitest";
import { boundParamsHash, swapActionParams } from "@hisoka/wallets/note";
import { swapBoundHash } from "../provers/kage/bound.js";
import { ProofInputError } from "../errors.js";

const SIX_HOURS = 21_600n;
const NOW = 1_900_000_000n;
const TERMS =
  0x164fafd1bd02ad8e055fe24c94a59147dcf3d2f19fdce00d69f038b03c478460n;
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
  it("names the settle circuit, the settlement module as submitter and the side's terms commitment", () => {
    const side = {
      now: NOW,
      expiry: NOW + 600n,
      termsCommitment: TERMS,
      dataHash: DATA_HASH,
    };
    expect(swapBoundHash(CTX, side)).toBe(
      boundParamsHash({
        chainId: 1n,
        pool: CTX.pool,
        circuitId: 7n,
        submitter: CTX.settlementModule,
        expiry: NOW + 600n,
        actionParams: swapActionParams(TERMS),
        dataHash: DATA_HASH,
      }),
    );
    expect(
      swapBoundHash(CTX, { ...side, termsCommitment: TERMS + 1n }),
    ).not.toBe(swapBoundHash(CTX, side));
    expect(
      swapBoundHash({ ...CTX, settlementModule: CTX.pool }, side),
    ).not.toBe(swapBoundHash(CTX, side));
  });

  it("caps the expiry at the keystore window of the proof time: an intent living past 6 h is refused", () => {
    const side = {
      now: NOW,
      expiry: NOW + SIX_HOURS,
      termsCommitment: TERMS,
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
      termsCommitment: TERMS,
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
