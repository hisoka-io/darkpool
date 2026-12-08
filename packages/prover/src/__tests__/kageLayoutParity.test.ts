import { describe, it, expect } from "vitest";
import { circuit } from "../generated/swap_settle_circuit.js";
import { SETTLE_PI_LEN } from "../config.js";
import { SETTLE_LAYOUT } from "../provers/kage/layout.js";

type AbiType = {
  kind: string;
  length?: number;
  type?: AbiType;
  fields?: { type: AbiType }[];
};

describe("swap_settle public-input layout", () => {
  const abi = (
    circuit as {
      abi: {
        parameters: { name: string; visibility: string; type: AbiType }[];
        return_type?: { abi_type: AbiType };
      };
    }
  ).abi;

  it("starts with the maker's spend statement prefix, as every spend does", () => {
    expect(
      abi.parameters
        .filter((p) => p.visibility === "public")
        .map((p) => p.name),
    ).toEqual([
      "bound_params_hash",
      "time_word",
      "ks_root",
      "hook_root",
      "compliance_pubkey_x",
      "compliance_pubkey_y",
    ]);
    expect([
      SETTLE_LAYOUT.makerBound,
      SETTLE_LAYOUT.makerTimeWord,
      SETTLE_LAYOUT.makerKsRoot,
      SETTLE_LAYOUT.makerHookRoot,
      SETTLE_LAYOUT.complianceX,
      SETTLE_LAYOUT.complianceY,
    ]).toEqual([0, 1, 2, 3, 4, 5]);
  });

  it("returns one flat word array that ends exactly at SETTLE_PI_LEN", () => {
    const ret = abi.return_type?.abi_type;
    expect(ret?.kind).toBe("array");
    expect(ret?.type?.kind).toBe("field");
    expect(6 + (ret?.length ?? 0)).toBe(SETTLE_PI_LEN);
    const lastOutput = SETTLE_LAYOUT.outputs[SETTLE_LAYOUT.outputs.length - 1]!;
    expect(lastOutput.ciphertext + 5).toBe(SETTLE_PI_LEN);
  });

  it("places every word the settlement module reads without overlap", () => {
    const scalars = [
      SETTLE_LAYOUT.takerBound,
      SETTLE_LAYOUT.takerTimeWord,
      SETTLE_LAYOUT.takerKsRoot,
      SETTLE_LAYOUT.takerHookRoot,
      SETTLE_LAYOUT.takerTerms,
      SETTLE_LAYOUT.makerTerms,
      SETTLE_LAYOUT.takerFeeTag,
      SETTLE_LAYOUT.takerFeeCekWrap,
      SETTLE_LAYOUT.makerFeeTag,
      SETTLE_LAYOUT.makerFeeCekWrap,
      SETTLE_LAYOUT.takerNullifier,
      SETTLE_LAYOUT.makerNullifier,
      SETTLE_LAYOUT.root,
    ];
    expect(scalars).toEqual([6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]);
    expect(
      SETTLE_LAYOUT.outputs.map((o) => [o.leaf, o.ephX, o.ciphertext]),
    ).toEqual([
      [19, 20, 21],
      [26, 27, 28],
      [33, 34, 35],
      [40, 41, 42],
      [47, 48, 49],
      [54, 55, 56],
    ]);
  });
});
