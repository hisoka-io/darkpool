import { expect } from "chai";
import * as fs from "fs";
import * as path from "path";
import { artifacts, ethers } from "hardhat";
import {
  CIRCUIT_IDS_SOURCE,
  CircuitTableError,
  circuitConstants,
  circuitTable,
  complianceKeySlot,
  initFieldOf,
  loadCircuitTable,
  registryStatementLength,
} from "../../scripts/circuit-table";

const ROOT = path.join(__dirname, "../..");
const SOURCE = fs.readFileSync(path.join(ROOT, CIRCUIT_IDS_SOURCE), "utf8");

describe("circuit table from CircuitIds.sol", function () {
  it("wires every circuit id the compiled registry knows, or holds it shut on purpose", async function () {
    const table = loadCircuitTable(ROOT);
    const timelock = await (
      await ethers.getContractFactory("TimelockController")
    ).deploy(3600, [], [], ethers.ZeroAddress);
    const stub = await (
      await ethers.getContractFactory("RevertingVerifier")
    ).deploy();
    const [, guardian, council] = await ethers.getSigners();
    const registry = await (
      await ethers.getContractFactory("VerifierRegistry")
    ).deploy(
      await timelock.getAddress(),
      3600,
      guardian.address,
      council.address,
      await stub.getAddress(),
      [],
    );
    expect(await registry.CIRCUIT_COUNT()).to.equal(BigInt(table.circuitCount));
    for (let id = 0; id < table.circuitCount; id++) {
      const slot = table.slots.find((s) => s.circuitId === id);
      const length = await registryStatementLength(registry, id);
      expect(slot?.statementLength ?? 0, `id ${id} length`).to.equal(length);
      expect(slot?.exit ?? false, `id ${id} exit`).to.equal(
        await registry.isExitCircuit(id),
      );
      if (slot === undefined) continue;
      if (slot.rule || slot.constant === "CIRCUIT_DUAL_PROOF") {
        expect(
          slot.verifier,
          `${slot.constant} starts held shut or empty`,
        ).to.equal(null);
      } else {
        expect(
          slot.verifier,
          `${slot.constant} has a generated verifier`,
        ).to.not.equal(null);
        expect(
          fs.existsSync(path.join(ROOT, slot.verifier?.source ?? "")),
        ).to.equal(true);
      }
    }
  });

  it("names the plain circuits by their constants and fills DarkPool's InitParams verifier fields", async function () {
    const table = loadCircuitTable(ROOT);
    const plain = table.slots.filter((s) => !s.rule);
    expect(plain.map((s) => [s.circuitId, s.constant])).to.deep.equal([
      [0, "CIRCUIT_DEPOSIT"],
      [1, "CIRCUIT_WITHDRAW"],
      [2, "CIRCUIT_TRANSFER"],
      [3, "CIRCUIT_JOIN"],
      [4, "CIRCUIT_SPLIT"],
      [5, "CIRCUIT_POSTING"],
      [6, "CIRCUIT_DUAL_PROOF"],
      [7, "CIRCUIT_COMPLIANCE_KEY"],
    ]);
    const second = plain.find((s) => s.constant === "CIRCUIT_DUAL_PROOF");
    expect([second?.verifier, second?.exit]).to.deep.equal([null, false]);
    const init = new ethers.Interface(
      (await artifacts.readArtifact("DarkPool")).abi,
    ).getFunction("initialize");
    const key = complianceKeySlot(table);
    expect([key.circuitId, key.statementLength, key.exit]).to.deep.equal([
      7,
      2,
      false,
    ]);
    expect([key.verifier.name, initFieldOf(key)]).to.deep.equal([
      "ComplianceKeyVerifier",
      "complianceKeyVerifier",
    ]);
    const fields = (init?.inputs[0].components ?? [])
      .map((c) => c.name)
      .filter((n) => n.endsWith("Verifier"));
    expect(
      plain.filter((s) => s.verifier !== null).map(initFieldOf),
    ).to.deep.equal(fields);
    expect(
      table.slots.filter((s) => s.rule).map((s) => s.circuitId),
    ).to.deep.equal([8, 9, 10, 11, 12]);
  });

  it("evaluates the constant grammar and refuses anything outside it", function () {
    const c = circuitConstants(
      "uint256 constant A = 2;\nuint256 constant B = (A << 4) | 1; // note\nuint256 constant C = type(uint256).max;",
    );
    expect(c.get("B")).to.equal(33n);
    expect(c.get("C")).to.equal(2n ** 256n - 1n);
    expect(() => circuitConstants("uint256 constant A = 2 + 1;")).to.throw(
      CircuitTableError,
      'unexpected "+"',
    );
    expect(() => circuitConstants("uint256 constant A = -1;")).to.throw(
      CircuitTableError,
      "outside the grammar",
    );
    expect(() =>
      circuitConstants("uint256 constant A = B;\nuint256 constant B = A;"),
    ).to.throw(CircuitTableError, "refers to itself");
    expect(() =>
      circuitConstants("uint256 constant A = 1;\nuint256 constant A = 2;"),
    ).to.throw(CircuitTableError, "declared twice");
  });

  it("refuses a new plain circuit with no generated verifier, an exit started empty, an id named twice, and a table with no compliance key row", function () {
    // Without its empty-at-genesis mark the second-proof id is a plain circuit, and no DualProofVerifier exists.
    const unmarked = SOURCE.replace(
      "uint256 constant EMPTY_AT_GENESIS = 1 << CIRCUIT_DUAL_PROOF;",
      "uint256 constant EMPTY_AT_GENESIS = 0;",
    );
    expect(unmarked).to.not.equal(SOURCE);
    expect(() => circuitTable(unmarked, ROOT)).to.throw(
      CircuitTableError,
      "CIRCUIT_DUAL_PROOF (id 6)",
    );
    const emptyExit = SOURCE.replace(
      "uint256 constant EMPTY_AT_GENESIS = 1 << CIRCUIT_DUAL_PROOF;",
      "uint256 constant EMPTY_AT_GENESIS = (1 << CIRCUIT_DUAL_PROOF) | (1 << CIRCUIT_WITHDRAW);",
    );
    expect(() => circuitTable(emptyExit, ROOT)).to.throw(
      CircuitTableError,
      "exit circuit and cannot start empty",
    );
    const twice = SOURCE.replace(
      "uint256 constant CIRCUIT_POSTING = 5;",
      "uint256 constant CIRCUIT_POSTING = 5;\nuint256 constant CIRCUIT_EXTRA = 5;",
    );
    expect(() => circuitTable(twice, ROOT)).to.throw(
      CircuitTableError,
      "named by both",
    );
    const noKeySlot = SOURCE.replace("    (2 << 56) |\n", "");
    expect(noKeySlot).to.not.equal(SOURCE);
    expect(() => complianceKeySlot(circuitTable(noKeySlot, ROOT))).to.throw(
      CircuitTableError,
      "CIRCUIT_COMPLIANCE_KEY is no live row",
    );
  });
});
