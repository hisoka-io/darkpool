import { describe, expect, it } from "vitest";
import { TREE_DEPTH } from "@hisoka/wallets";
import {
  FR_MODULUS,
  GENERATOR as G,
  NOTE_VERSION,
  type Note,
} from "@hisoka/wallets/note";
import { ProofInputError } from "../errors.js";
import {
  KEY_OWNER_KEYSTORE,
  proveJoin,
  proveWithdraw,
  type SpendContext,
  type Spender,
} from "../notes.js";

const NOTE: Note = {
  noteVersion: NOTE_VERSION,
  assetId: 1n,
  noteType: 0n,
  conditionsHash: 0n,
  value: 10n,
  owner: 2n,
  psi: 3n,
  parents: 0n,
  cMintX: 1n,
};
const PATH = Array.from({ length: TREE_DEPTH }, () => 0n);
const CONTEXT: SpendContext = {
  boundParamsHash: 1n,
  timeWord: 2n,
  ksRoot: 3n,
  hookRoot: 0n,
  compliancePk: G,
};
const SPENDER: Spender = {
  ak: G,
  nk: 8n,
  ownerTag: 0x5e0001n,
  keystore: KEY_OWNER_KEYSTORE,
  cMint: G,
  signature: { r: G, z: 1n },
};
const OUT = { note: NOTE, eph: 5n, blind: 0n };

describe("note prover inputs", () => {
  it("refuses a join whose inputs are not strictly index-ordered before proving", async () => {
    for (const [a, b] of [
      [2n, 2n],
      [3n, 2n],
    ])
      await expect(
        proveJoin({
          context: CONTEXT,
          spender: SPENDER,
          inputs: [
            { note: NOTE, index: a, path: PATH },
            { note: NOTE, index: b, path: PATH },
          ],
          blindB: 0n,
          output: OUT,
        }),
      ).rejects.toThrow(
        /inputs must be strictly index-ordered; pass the lower leaf index first$/,
      );
  });

  it("refuses a path of the wrong depth, a value past u128 and a negative word before proving", async () => {
    const withdraw = (over: Partial<Parameters<typeof proveWithdraw>[0]>) =>
      proveWithdraw({
        context: CONTEXT,
        recipient: 1n,
        withdrawValue: 1n,
        spender: SPENDER,
        input: { note: NOTE, index: 1n, path: PATH },
        change: OUT,
        ...over,
      });
    await expect(
      withdraw({ input: { note: NOTE, index: 1n, path: PATH.slice(1) } }),
    ).rejects.toBeInstanceOf(ProofInputError);
    await expect(withdraw({ withdrawValue: 1n << 128n })).rejects.toThrow(
      /u128/,
    );
    await expect(
      withdraw({ change: { ...OUT, note: { ...NOTE, value: 1n << 128n } } }),
    ).rejects.toThrow(/u128/);
    const negative = withdraw({ recipient: -1n });
    await expect(negative).rejects.toBeInstanceOf(ProofInputError);
    await expect(negative).rejects.toThrow(/recipient is negative/);
  });

  it("refuses a key outside the prime-order subgroup and names it without its value", async () => {
    const keyed = (over: Partial<Spender>) =>
      proveWithdraw({
        context: CONTEXT,
        recipient: 1n,
        withdrawValue: 1n,
        spender: { ...SPENDER, ...over },
        input: { note: NOTE, index: 1n, path: PATH },
        change: OUT,
      });
    // The identity, the point of order 2, and the generator plus that point.
    const small = { x: FR_MODULUS - 1n, y: 0n };
    const mixed = { x: FR_MODULUS - G.x, y: FR_MODULUS - G.y };
    for (const bad of [{ x: 1n, y: 0n }, small, mixed, { x: 5n, y: 5n }])
      for (const name of ["ak", "cMint"] as const) {
        const attempt = keyed({ [name]: bad });
        await expect(attempt).rejects.toBeInstanceOf(ProofInputError);
        await expect(attempt).rejects.toThrow(
          name === "ak" ? /: ak is not a key/ : /: c_mint is not a key/,
        );
      }
    const secret = FR_MODULUS + 12345n;
    const attempt = keyed({ nk: secret });
    await expect(attempt).rejects.toThrow(/nk is not below the field order/);
    await expect(attempt).rejects.not.toThrow(secret.toString());
  });
});
