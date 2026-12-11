import { describe, expect, it } from "vitest";
import { TREE_DEPTH } from "@hisoka/wallets";
import type { Note } from "@hisoka/wallets/note";
import { ProofInputError } from "../errors.js";
import {
  KEY_OWNER_KEYSTORE,
  proveJoin,
  proveWithdraw,
  type SpendContext,
  type Spender,
} from "../notes.js";

const G = {
  x: 1n,
  y: 17631683881184975370165255887551781615748388533673675138860n,
};
const NOTE: Note = {
  noteVersion: 1n,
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
      ).rejects.toThrow(/strictly index-ordered/);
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
    await expect(withdraw({ recipient: -1n })).rejects.toThrow(/negative/);
  });
});
