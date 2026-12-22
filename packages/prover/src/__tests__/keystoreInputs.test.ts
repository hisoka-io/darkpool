import { describe, expect, it } from "vitest";
import { KS_DEPTH, KeystoreOp } from "@hisoka/wallets/keystore";
import { GENERATOR as G } from "@hisoka/wallets/note";
import { ProofInputError } from "../errors.js";
import { proveKeystoreRegister, proveKeystoreRotate } from "../keystore.js";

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

  it("refuses to register a spend or recovery key no signature could answer for", async () => {
    const args = { slot: 1n, path: PATH, accSecret: 5n, spendKey: G };
    const identity = { x: 1n, y: 0n };
    await expect(
      proveKeystoreRegister({ ...args, spendKey: identity }),
    ).rejects.toThrow(/spend_key is not a key/);
    await expect(
      proveKeystoreRegister({ ...args, recoveryKey: identity }),
    ).rejects.toThrow(/recovery_key is not a key/);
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
