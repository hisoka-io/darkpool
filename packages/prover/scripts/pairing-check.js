import { readFileSync, writeFileSync } from "fs";
import { resolve } from "path";
import { fileURLToPath } from "url";

// bb's --optimized template reads the pairing result as `and(pairing_success, mload(0x00))` with no return-data
// check. If 0x08 has no code the staticcall succeeds with empty return data, 0x00 still holds an input word, and the
// check passes whenever that word is odd. Require exactly 32 bytes of return data equal to 1 so a missing pairing
// precompile fails closed.
const PAIRING_CHECK_BARE =
  /^( *)let pairing_success := and\(success, staticcall\(gas\(\), 8, 0x00, 0x180, 0x00, 0x20\)\)\n\1if iszero\(and\(pairing_success, mload\(0x00\)\)\) \{$/gm;
const PAIRING_CHECK_FIXED = (indent) =>
  `${indent}let pairing_success := and(success, staticcall(gas(), 8, 0x00, 0x180, 0x00, 0x20))\n` +
  `${indent}if iszero(and(and(pairing_success, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))) {`;

export function requirePairingReturnData(src, verifier) {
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

// CLI: node pairing-check.js <verifier.sol> rewrites the file in place, for scripts that call bb themselves.
if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const file = process.argv[2];
  if (!file) {
    console.error("usage: node pairing-check.js <verifier.sol>");
    process.exit(2);
  }
  writeFileSync(
    file,
    requirePairingReturnData(readFileSync(file, "utf8"), file),
  );
}
