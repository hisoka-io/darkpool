import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  CircuitKeyError,
  KEY_MANIFEST,
  declaredVkHash,
  loadCircuitKeys,
  requireVerifierKey,
} from "../../scripts/circuit-keys";
import {
  generatedVerifierContract,
  loadCircuitTable,
  type VerifierArtifact,
} from "../../scripts/circuit-table";
import {
  KAGE_VERIFIER,
  KEYSTORE_REGISTER_VERIFIER,
  KEYSTORE_ROTATE_VERIFIER,
  requireTestKeysAllowed,
} from "../../scripts/deploy";

const ROOT = path.join(__dirname, "../..");

describe("key manifest of the generated verifiers", function () {
  let scratch: string;
  let evm: string;

  const deposit: VerifierArtifact = {
    source: "contracts/verifiers/DepositVerifier.sol",
    contract: generatedVerifierContract("DepositVerifier"),
    name: "DepositVerifier",
    circuit: "deposit",
  };

  const edit = (file: string, change: (text: string) => string): void => {
    const at = path.join(evm, file);
    const before = fs.readFileSync(at, "utf8");
    const after = change(before);
    expect(after, `${file} edit`).to.not.equal(before);
    fs.writeFileSync(at, after);
  };

  beforeEach(function () {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), "circuit-keys-"));
    evm = path.join(scratch, "evm-contracts");
    for (const file of [KEY_MANIFEST, deposit.source]) {
      fs.mkdirSync(path.dirname(path.join(evm, file)), { recursive: true });
      fs.copyFileSync(path.join(ROOT, file), path.join(evm, file));
    }
  });

  afterEach(function () {
    fs.rmSync(scratch, { recursive: true, force: true });
  });

  it("names every verifier the deploy places, with its statement length", function () {
    const keys = loadCircuitKeys(ROOT);
    const table = loadCircuitTable(ROOT);
    for (const slot of table.slots) {
      if (slot.verifier === null) continue;
      const key = requireVerifierKey(ROOT, slot.verifier, keys);
      expect(key.publicWords, slot.constant).to.equal(slot.statementLength);
    }
    for (const spec of [
      KEYSTORE_REGISTER_VERIFIER,
      KEYSTORE_ROTATE_VERIFIER,
      KAGE_VERIFIER,
    ])
      expect(requireVerifierKey(ROOT, spec, keys).contract).to.equal(spec.name);
  });

  it("accepts the committed verifier and refuses one with a changed key point or a changed key hash", function () {
    const keys = loadCircuitKeys(evm);
    expect(requireVerifierKey(evm, deposit, keys).vkHash).to.equal(
      keys.get("deposit")?.vkHash,
    );
    // The first key point's low byte: the declared key hash stays, so only the source hash can tell.
    edit(deposit.source, (s) =>
      s.replace(
        /(mstore\([^\n]*0x[0-9a-f]{63})([0-9a-f])\)/,
        (_, head, low) => `${head}${low === "0" ? "1" : "0"})`,
      ),
    );
    expect(() => requireVerifierKey(evm, deposit, keys)).to.throw(
      CircuitKeyError,
      "DepositVerifier.sol has sha256",
    );
    edit(deposit.source, (s) =>
      s.replace(/VK_HASH = 0x[0-9a-f]{64}/, `VK_HASH = 0x${"00".repeat(32)}`),
    );
    expect(() => requireVerifierKey(evm, deposit, keys)).to.throw(
      CircuitKeyError,
      "declares VK_HASH 0x00",
    );
  });

  it("refuses a circuit without a key and a verifier of another circuit", function () {
    const keys = loadCircuitKeys(evm);
    expect(() =>
      requireVerifierKey(evm, { ...deposit, circuit: "no_such" }, keys),
    ).to.throw(CircuitKeyError, "no key for circuit no_such");
    expect(() =>
      requireVerifierKey(evm, { ...deposit, circuit: "withdraw" }, keys),
    ).to.throw(CircuitKeyError, "withdraw names");
  });

  it("refuses a missing manifest, a format it does not know and an entry with a field missing", function () {
    edit(KEY_MANIFEST, (s) => s.replace('"vkHash"', '"hash"'));
    expect(() => loadCircuitKeys(evm)).to.throw(CircuitKeyError, "lacks");
    edit(KEY_MANIFEST, (s) => s.replace(/"format": "[^"]*"/, '"format": "x"'));
    expect(() => loadCircuitKeys(evm)).to.throw(CircuitKeyError, 'format "x"');
    fs.rmSync(path.join(evm, KEY_MANIFEST));
    expect(() => loadCircuitKeys(evm)).to.throw(CircuitKeyError, "missing");
  });

  it("reads a key hash only from a source that declares exactly one", function () {
    const line = `uint256 constant VK_HASH = 0x${"ab".repeat(32)};`;
    expect(declaredVkHash(line)).to.equal(`0x${"ab".repeat(32)}`);
    expect(declaredVkHash(`${line}\n${line}`)).to.equal(null);
    expect(declaredVkHash("contract C {}")).to.equal(null);
  });

  it("test keys deploy on the test chains alone", function () {
    for (const chainId of [31337n, 11155111n, 421614n, 43113n])
      requireTestKeysAllowed(chainId);
    for (const chainId of [1n, 42161n, 43114n])
      expect(() => requireTestKeysAllowed(chainId)).to.throw("test keys");
  });
});
