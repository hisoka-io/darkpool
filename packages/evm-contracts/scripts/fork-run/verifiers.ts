/**
 * Every verifier the deployed pool and its keystore hold carries the code of a verifier generated from the circuits:
 * each circuit slot the code of its own, and the compliance key verifier and the keystore's two of theirs. A slot
 * that holds a stub or any other code fails the run by its name. Run by scripts/rehearse-sepolia-fork.sh.
 *
 * Env:
 *   DEPLOYMENT_FILE  the record deploy.ts wrote
 *   VERIFIERS_OUT    where the slots are written
 */
import { artifacts, ethers } from "hardhat";
import * as fs from "fs";
import { readJsonObject, requireEnv } from "../gov/safe";
import { generatedVerifierName, loadCircuitTable } from "../circuit-table";
import { stringField } from "../rehearse-local-flows";

class VerifierMismatch extends Error {}

const GENERATED = "contracts/verifiers/";

async function main(): Promise<void> {
  const record = readJsonObject(
    requireEnv("DEPLOYMENT_FILE"),
    "DEPLOYMENT_FILE",
  );
  const out = requireEnv("VERIFIERS_OUT");
  const poolAddr = ethers.getAddress(
    stringField(record, "contracts", "darkPool"),
  );
  const pool = await ethers.getContractAt("DarkPool", poolAddr);
  const guards = await ethers.getContractAt("IPoolGuards", poolAddr);
  const [keystoreAddr] = await pool.spendContext();
  const keystore = await ethers.getContractAt("Keystore", keystoreAddr);

  /** The artifact whose deployed code `at` carries, by its fully qualified name. */
  const byCode = new Map<string, string>();
  for (const name of await artifacts.getAllFullyQualifiedNames()) {
    const { deployedBytecode } = await artifacts.readArtifact(name);
    if (deployedBytecode !== "0x" && !byCode.has(deployedBytecode))
      byCode.set(deployedBytecode, name);
  }
  const held: { slot: string; verifier: string; address: string }[] = [];
  const hold = async (slot: string, verifier: string, at: string) => {
    const { deployedBytecode } = await artifacts.readArtifact(
      generatedVerifierName(verifier),
    );
    const code = await ethers.provider.getCode(at);
    if (code !== deployedBytecode)
      throw new VerifierMismatch(
        `${slot} holds ${at}, which carries ${
          code === "0x" ? "no code" : (byCode.get(code) ?? "unknown code")
        }, not the generated ${verifier}`,
      );
    held.push({ slot, verifier, address: at });
    console.log(`  [ok] ${slot}: ${at} carries the generated ${verifier}`);
  };

  const empty: number[] = [];
  for (const { circuitId, constant, verifier } of loadCircuitTable().slots) {
    const at = await pool.verifier(circuitId);
    if (verifier !== null) {
      await hold(constant, verifier.name, at);
      continue;
    }
    if (at === ethers.ZeroAddress) {
      empty.push(circuitId);
      continue;
    }
    // A slot that starts empty and was filled since: only by a generated verifier.
    const name = byCode.get(await ethers.provider.getCode(at));
    if (name === undefined || !name.startsWith(GENERATED))
      throw new VerifierMismatch(
        `${constant} holds ${at}, which carries ${name ?? "unknown code"}, no generated verifier`,
      );
    held.push({ slot: constant, verifier: name, address: at });
    console.log(`  [ok] ${constant}: ${at} carries ${name}`);
  }
  await hold(
    "compliance key",
    "ComplianceKeyVerifier",
    await guards.complianceKeyVerifier(),
  );
  await hold(
    "keystore register",
    "KeystoreRegisterVerifier",
    await keystore.registerVerifier(),
  );
  await hold(
    "keystore rotate",
    "KeystoreRotateVerifier",
    await keystore.rotateVerifier(),
  );
  fs.writeFileSync(out, JSON.stringify({ held, empty }, null, 2));
  console.log(
    `VERIFIERS PASSED (${held.length} slots with generated code, ${empty.length} empty); ${out}`,
  );
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(
      error instanceof VerifierMismatch
        ? `VERIFIERS FAILED: ${error.message}`
        : error,
    );
    process.exit(1);
  });
