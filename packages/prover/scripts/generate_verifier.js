import {
  readFileSync,
  writeFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
} from "fs";
import { execFileSync } from "child_process";
import { resolve, dirname, join } from "path";
import { tmpdir, homedir } from "os";
import { fileURLToPath } from "url";
import { CIRCUITS, KAGE_CIRCUITS, KEYSTORE_CIRCUITS } from "./circuits.js";

// --optimized verifiers are CLI-only; bb.js proofs still verify against them (barretenberg#1649). After any
// .nr change rerun `pnpm build` with native bb on PATH, then re-bless vk-hashes.golden.json.
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const BB_PATH = process.env.BB_NATIVE_PATH ?? resolve(homedir(), ".bb", "bb");
const BB_VERSION = "5.3.0";

const circuitsDir = resolve(__dirname, "../../circuits");
const contractsDir = resolve(__dirname, "../../evm-contracts/contracts");
const verifiersDir = resolve(contractsDir, "verifiers");
const vkHashManifestPath = resolve(verifiersDir, "vk-hashes.json");

// bb's --optimized template reads the pairing result as `and(pairing_success, mload(0x00))` with no return-data
// check. If 0x08 has no code the staticcall succeeds with empty return data, 0x00 still holds an input word, and the
// check passes whenever that word is odd. Require exactly 32 bytes of return data equal to 1 so a missing pairing
// precompile fails closed. A missing 0x05/0x06/0x07 only corrupts values that reach this check.
const PAIRING_CHECK_BARE =
  /^( *)let pairing_success := and\(success, staticcall\(gas\(\), 8, 0x00, 0x180, 0x00, 0x20\)\)\n\1if iszero\(and\(pairing_success, mload\(0x00\)\)\) \{$/gm;
const PAIRING_CHECK_FIXED = (indent) =>
  `${indent}let pairing_success := and(success, staticcall(gas(), 8, 0x00, 0x180, 0x00, 0x20))\n` +
  `${indent}if iszero(and(and(pairing_success, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))) {`;

function requirePairingReturnData(src, verifier) {
  const matches = src.match(PAIRING_CHECK_BARE) ?? [];
  if (matches.length !== 1) {
    throw new Error(
      `${verifier}: expected exactly 1 bare pairing check to rewrite, found ${matches.length}; ` +
        `the bb template changed, so update PAIRING_CHECK_BARE before trusting this verifier`,
    );
  }
  return src.replace(PAIRING_CHECK_BARE, (_, indent) =>
    PAIRING_CHECK_FIXED(indent),
  );
}

function assertNativeBb() {
  let version = "";
  try {
    version = execFileSync(BB_PATH, ["--version"], { encoding: "utf8" }).trim();
  } catch {
    throw new Error(
      `native bb not found at ${BB_PATH} (set BB_NATIVE_PATH; install via bbup -v ${BB_VERSION}). ` +
        `--optimized verifier generation is CLI-only, so native bb is required.`,
    );
  }
  if (version !== BB_VERSION) {
    throw new Error(
      `native bb version mismatch: got ${version} want ${BB_VERSION}`,
    );
  }
}

function generateOne(name, verifier) {
  const bytecode = resolve(circuitsDir, "target", `${name}.json`);
  if (!existsSync(bytecode)) {
    throw new Error(
      `Circuit artifact not found at ${bytecode}. Run "pnpm build" in the prover package first.`,
    );
  }
  const tmp = mkdtempSync(join(tmpdir(), "vk-"));
  try {
    execFileSync(
      BB_PATH,
      ["write_vk", "-b", bytecode, "-o", tmp, "-t", "evm"],
      { stdio: "pipe" },
    );
    const rawPath = join(tmp, verifier);
    execFileSync(
      BB_PATH,
      [
        "write_solidity_verifier",
        "-k",
        join(tmp, "vk"),
        "-o",
        rawPath,
        "-t",
        "evm",
        "--optimized",
      ],
      { stdio: "pipe" },
    );
    const src = requirePairingReturnData(
      readFileSync(rawPath, "utf8"),
      verifier,
    );
    writeFileSync(resolve(verifiersDir, verifier), src);
    const m = src.match(/uint256 constant VK_HASH = (0x[0-9a-fA-F]{64});/);
    if (!m) throw new Error(`VK_HASH not found in generated ${verifier}`);
    console.log(
      `Wrote ${verifier} (--optimized, VK_HASH ${m[1].slice(0, 10)}...)`,
    );
    return m[1];
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function main() {
  console.log(
    `--- Generating Solidity Verifiers (native bb ${BB_VERSION} --optimized) ---`,
  );
  try {
    assertNativeBb();
  } catch (e) {
    // native bb absent (CI / bb.js-only): keep committed verifiers, VkHashParity guards drift.
    console.log(`[skip] ${e.message}; keeping committed verifiers.`);
    return;
  }
  if (!existsSync(verifiersDir)) mkdirSync(verifiersDir, { recursive: true });

  const vkHashes = {};
  for (const { name, verifier } of [
    ...CIRCUITS,
    ...KAGE_CIRCUITS,
    ...KEYSTORE_CIRCUITS,
  ]) {
    if (!verifier) continue;
    vkHashes[name] = generateOne(name, verifier);
  }
  writeFileSync(vkHashManifestPath, JSON.stringify(vkHashes, null, 2) + "\n");
  console.log(`Wrote VK-hash manifest: ${vkHashManifestPath}`);
}

main();
