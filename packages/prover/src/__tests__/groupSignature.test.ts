import { describe, expect, it } from "vitest";
import { encodeGrumpkinMessage } from "@hisoka/wallets/frost";
import {
  actionMessage,
  keyCommit,
  KeystoreOp,
  KeystoreTree,
  leafHash,
  nextLeaf,
  registrationLeaf,
} from "@hisoka/wallets/keystore";
import { fixedBase, GRUMPKIN_ORDER } from "@hisoka/wallets/note";
import { localFrostSign, runLocalGroupDkg } from "@hisoka/wallets/unsafe-sim";
import { circuitArtifacts } from "../circom/artifacts.js";
import {
  type KeystoreRotateInputs,
  keystoreRotateInputs,
} from "../circom/inputs.js";
import { CircomWitnessCalculator } from "../circom/witness.js";

const MEMBERS = [1n, 2n, 3n];
const THRESHOLD = 2;
const CHAIN = 31337n;
const SLOT = 777n;
const NOW = 1_900_000_000n;
const ROOT_WORDS = { old: 5, new: 6 };

describe("a FROST group signature in the keystore circuit", () => {
  it("every quorum of a guardian group recovers an account, and a changed response is refused", async () => {
    const { keys } = await runLocalGroupDkg(MEMBERS, THRESHOLD, 0x51n);
    const guardian = keys[0].groupKey;
    const leaf = await registrationLeaf({
      slot: SLOT,
      accSecret: 0x99n,
      spendKey: await fixedBase(0x1234567n),
      recoveryKey: guardian,
    });
    const tree = await KeystoreTree.create();
    await tree.set(5n, 0xabcn);
    const oldRoot = await tree.set(SLOT, await leafHash(leaf));
    const path = tree.path(SLOT);
    const newCommit = await keyCommit(leaf.accountId, await fixedBase(0x7777n));
    const recovered = await leafHash(
      nextLeaf(KeystoreOp.Recover, leaf, NOW, newCommit),
    );
    const newRoot = await tree.set(SLOT, recovered);
    const message = encodeGrumpkinMessage(
      await actionMessage({
        chainId: CHAIN,
        op: KeystoreOp.Recover,
        slot: SLOT,
        oldLeaf: await leafHash(leaf),
        newLeaf: recovered,
      }),
    );
    const { wasm } = await circuitArtifacts("keystore_rotate");
    const calculator = await CircomWitnessCalculator.load(wasm);
    const witness = (z: bigint, R: KeystoreRotateInputs["signer"]) =>
      calculator.calculate(
        keystoreRotateInputs({
          chainId: CHAIN,
          slot: SLOT,
          now: NOW,
          op: KeystoreOp.Recover,
          path,
          leaf,
          signer: guardian,
          signature: { r: R, z },
          newCommit,
        }),
      );
    for (const quorum of [
      [1n, 2n],
      [1n, 3n],
      [2n, 3n],
    ]) {
      const { R, z } = await localFrostSign(keys, quorum, THRESHOLD, () =>
        Promise.resolve(message),
      );
      const { values } = await witness(z, R);
      expect(values[ROOT_WORDS.old]).toBe(oldRoot);
      expect(values[ROOT_WORDS.new]).toBe(newRoot);
      await expect(witness((z + 1n) % GRUMPKIN_ORDER, R)).rejects.toThrow(
        /SchnorrVerify/,
      );
    }
  });
});
