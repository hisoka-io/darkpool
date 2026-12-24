import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import { WETH_ROUTER_INTERFACE } from "../executor/abi.js";
import {
  WETH_UNWRAP_DOMAIN,
  encodeDepositETH,
  encodeWithdrawETH,
  wethUnwrapIntent,
} from "./router.js";

const FR_MODULUS =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const PAYEE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

describe("WETH router intent and calldata", () => {
  it("pins the unwrap domain to its label", () => {
    expect(WETH_UNWRAP_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.router.weth.unwrap"))) % FR_MODULUS,
    );
    expect(WETH_UNWRAP_DOMAIN).toBe(
      0x1bcbb00e939d0d799d181ea438d45c84436a436465316d94bcefa47fa2e46c96n,
    );
  });

  it("binds the payee into a golden intent hash, shared with WethRouter.unwrapIntent", async () => {
    expect((await wethUnwrapIntent(PAYEE)).toString()).toBe(
      "0x549b95ce16fa82688b9d2adbe2f327b2763f8652acea85ffe3c2d73b4b942729",
    );
  });

  it("gives every payee its own intent", async () => {
    const other = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
    expect(
      (await wethUnwrapIntent(PAYEE)).equals(await wethUnwrapIntent(other)),
    ).toBe(false);
  });

  it("encodes the router calls with the proof's bound context", () => {
    const inputs = [`0x${"11".repeat(32)}`];
    const context = {
      submitter: PAYEE,
      expiry: 77n,
      record: [5n, 6n] as const,
    };
    const proof = { proof: "0xabcd", publicInputs: inputs, context };
    const withdraw = WETH_ROUTER_INTERFACE.decodeFunctionData(
      "withdrawETH",
      encodeWithdrawETH(proof, PAYEE),
    );
    expect(withdraw[0]).toBe("0xabcd");
    expect([...withdraw[1]]).toEqual(inputs);
    expect(withdraw[2].submitter).toBe(PAYEE);
    expect(withdraw[2].expiry).toBe(77n);
    expect([...withdraw[2].record]).toEqual([5n, 6n]);
    expect(withdraw[3]).toBe(PAYEE);
    const deposit = WETH_ROUTER_INTERFACE.decodeFunctionData(
      "depositETH",
      encodeDepositETH(proof),
    );
    expect(deposit[0]).toBe("0xabcd");
    expect([...deposit[1]]).toEqual(inputs);
    expect([...deposit[2].record]).toEqual([5n, 6n]);
    expect(() =>
      encodeDepositETH({ ...proof, context: { ...context, expiry: -1n } }),
    ).toThrow(/must fit uint64/);
  });
});
