import { describe, expect, it } from "vitest";
import { KS_DEPTH, KeystoreOp } from "@hisoka/wallets/keystore";
import { ProofInputError } from "../errors.js";
import { proveKeystoreRegister, proveKeystoreRotate } from "../keystore.js";

const G = {
  x: 1n,
  y: 17631683881184975370165255887551781615748388533673675138860n,
};
const PATH = Array.from({ length: KS_DEPTH }, () => 0n);
const LEAF = {
  accountId: 1n,
  version: 1n,
  spendCommit: 2n,
  recoveryCommit: 0n,
  pendingCommit: 0n,
  pendingEta: 0n,
};

describe("keystore prover inputs", () => {
  it("refuses a path of the wrong depth and a slot outside the tree before proving", async () => {
    await expect(
      proveKeystoreRegister({
        slot: 1n,
        path: PATH.slice(1),
        accSecret: 5n,
        spendKey: G,
      }),
    ).rejects.toBeInstanceOf(ProofInputError);
    await expect(
      proveKeystoreRegister({
        slot: 1n << BigInt(KS_DEPTH),
        path: PATH,
        accSecret: 5n,
        spendKey: G,
      }),
    ).rejects.toThrow(/slot/);
  });

  it("refuses a time or eta that does not fit in u64 before proving", async () => {
    const base = {
      chainId: 31337n,
      slot: 1n,
      op: KeystoreOp.Schedule,
      path: PATH,
      signer: G,
      signature: { r: G, z: 1n },
      newCommit: 3n,
    };
    const late = proveKeystoreRotate({ ...base, now: 1n << 64n, leaf: LEAF });
    await expect(late).rejects.toBeInstanceOf(ProofInputError);
    await expect(late).rejects.toThrow(/now/);
    const negative = proveKeystoreRotate({
      ...base,
      now: 1n,
      leaf: { ...LEAF, pendingEta: -1n },
    });
    await expect(negative).rejects.toBeInstanceOf(ProofInputError);
    await expect(negative).rejects.toThrow(/pending_eta|pendingEta/);
  });
});
