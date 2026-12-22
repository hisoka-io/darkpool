import { describe, expect, it } from "vitest";
import { ruleDepositInputs, ruleWithdrawInputs } from "../circom/inputs.js";
import { proveComplianceKey } from "../compliance.js";
import { proveKeystoreRegister, proveKeystoreRotate } from "../keystore.js";
import {
  proveDeposit,
  proveJoin,
  provePosting,
  proveSplit,
  proveTransfer,
  proveWithdraw,
} from "../notes.js";
import { generateProof } from "../prover-base.js";
import type { ProofData } from "../types.js";
import { VectorReader, vector, type Owner } from "./fixtures/vectors.js";

const PROVE_TIMEOUT_MS = 300_000;

const PROVERS: [string, Owner, (r: VectorReader) => Promise<ProofData>][] = [
  ["deposit", "account", (r) => proveDeposit(r.deposit())],
  ["posting", "key", (r) => provePosting(r.deposit())],
  ["withdraw", "account", (r) => proveWithdraw(r.withdraw())],
  ["transfer", "key", (r) => proveTransfer(r.transfer())],
  ["split", "account", (r) => proveSplit(r.split())],
  ["join", "key", (r) => proveJoin(r.join())],
  ["keystore_register", "key", (r) => proveKeystoreRegister(r.register())],
  ["keystore_rotate", "key", (r) => proveKeystoreRotate(r.rotate())],
  [
    "rule_deposit",
    "key",
    (r) =>
      generateProof(
        "rule_deposit",
        ruleDepositInputs(r.deposit(), r.words("rule_words")),
      ),
  ],
  [
    "rule_withdraw",
    "account",
    (r) =>
      generateProof(
        "rule_withdraw",
        ruleWithdrawInputs(r.withdraw(), r.words("rule_words")),
      ),
  ],
];

describe("verified proofs of the wallet's witnesses", () => {
  for (const [circuit, owner, prove] of PROVERS)
    it(
      `${circuit} (${owner} owner) proves the model's public words`,
      async () => {
        const v = vector(circuit, owner);
        const proof = await prove(new VectorReader(v));
        expect(proof.verified).toBe(true);
        expect(proof.proof).toHaveLength(512);
        expect(proof.publicInputs.map(BigInt)).toEqual(v.public.map(BigInt));
      },
      PROVE_TIMEOUT_MS,
    );

  it(
    "compliance_key proves the key itself",
    async () => {
      const key = new VectorReader(vector("deposit", "key")).compliance();
      const proof = await proveComplianceKey(key);
      expect(proof.publicInputs.map(BigInt)).toEqual([key.x, key.y]);
    },
    PROVE_TIMEOUT_MS,
  );
});
