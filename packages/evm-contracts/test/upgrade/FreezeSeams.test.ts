import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { readFileSync, readdirSync } from "fs";
import { resolve } from "path";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { SCALAR_ORDER } from "../helpers/groth16";
import {
  ALL_VERIFIERS,
  GENERATED_VERIFIERS,
  publicWordCount,
} from "../helpers/verifiers";
import { STATEMENT_LENGTH, type CircuitId } from "../helpers/statement";

const VERIFIERS_DIR = resolve(process.cwd(), "contracts/verifiers");
const CIRCUIT_LIST = resolve(process.cwd(), "../circuits-circom/circuits.json");

// The pool's circuit ids, in order, against the verifier each slot takes at initialize.
const POOL_SLOTS = [
  "DepositVerifier",
  "WithdrawVerifier",
  "TransferVerifier",
  "JoinVerifier",
  "SplitVerifier",
] as const;
// log2 of the evaluation domain each circuit's constraint ceiling fits. A circuit that crosses a power of two needs a
// larger universal setup file and proves in twice the time, so the pin holds in both directions.
const DOMAIN_LOG2: Record<string, number> = {
  deposit: 13,
  withdraw: 15,
  transfer: 16,
  join: 16,
  split: 15,
  posting: 12,
  keystore_register: 14,
  keystore_rotate: 14,
  kage_side: 16,
  compliance_key: 5,
  rule_deposit: 13,
  rule_withdraw: 15,
};

describe("Freeze seams", function () {
  describe("statement layout manifest", function () {
    for (const { name, words } of GENERATED_VERIFIERS) {
      it(`${name}: N_PUBLIC == ${words}`, function () {
        expect(publicWordCount(name)).to.equal(words);
      });
    }
    it("every pool slot's verifier checks the statement length the pool parses for that circuit", function () {
      for (const [circuitId, name] of POOL_SLOTS.entries()) {
        expect(publicWordCount(name), name).to.equal(
          STATEMENT_LENGTH[circuitId as CircuitId],
        );
      }
    });
    it("contracts/verifiers holds these verifiers and nothing else", function () {
      expect(readdirSync(VERIFIERS_DIR).sort()).to.deep.equal(
        GENERATED_VERIFIERS.map((v) => `${v.name}.sol`).sort(),
      );
    });
  });

  describe("circuit-size boundary tripwire", function () {
    const { circuits } = JSON.parse(readFileSync(CIRCUIT_LIST, "utf8")) as {
      circuits: {
        name: string;
        publicWords: number;
        constraintCeiling: number;
      }[];
    };
    for (const [name, log2] of Object.entries(DOMAIN_LOG2)) {
      it(`${name}: constraint ceiling fits a domain of 2^${log2} and no smaller one`, function () {
        const circuit = circuits.find((c) => c.name === name);
        if (circuit === undefined)
          throw new Error(`${name} is not in ${CIRCUIT_LIST}`);
        // The prover adds one row per public word and one for the constant wire.
        const rows = circuit.constraintCeiling + circuit.publicWords + 1;
        expect(
          Math.ceil(Math.log2(rows)),
          `${name} crossed a power of two at ${rows} rows: confirm the change is intended, then re-pin.`,
        ).to.equal(log2);
      });
    }
    it("covers every circuit with a generated verifier", function () {
      expect(Object.keys(DOMAIN_LOG2).sort()).to.deep.equal(
        ALL_VERIFIERS.map((v) => v.circuit).sort(),
      );
    });
  });

  describe("genesis leaf (chain-binding sentinel)", function () {
    it("domain tag = keccak256('hisoka.darkpool.genesis') % the field order (pinned)", function () {
      const tag =
        BigInt(
          ethers.keccak256(ethers.toUtf8Bytes("hisoka.darkpool.genesis")),
        ) % SCALAR_ORDER;
      expect("0x" + tag.toString(16).padStart(64, "0")).to.equal(
        "0x6f589cff5af0e1f1a8c131de44ae33b9d15c1fc027f61483523c246d368cc35d",
      );
    });
    it("genesis root at index 0 is the pinned chain-bound sentinel (chainId 31337)", async function () {
      const { darkPool } = await loadFixture(deployStubbedPool);
      expect((await ethers.provider.getNetwork()).chainId).to.equal(31337n);
      expect(await darkPool.getCurrentRoot()).to.equal(
        "0x40c506fce8c72478d2abed69e2dc8dbfb6d5aeac832259c927b462686f940536",
      );
    });
  });
});
