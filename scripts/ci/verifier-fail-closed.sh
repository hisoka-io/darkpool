#!/usr/bin/env bash
# Fails when a bb-generated verifier reads the pairing precompile's result without checking its return data. The bare
# form `and(pairing_success, mload(0x00))` accepts a proof whenever 0x08 has no code and the input word left at 0x00
# is odd; the checked form requires 32 bytes of return data equal to 1. Comments are stripped and whitespace is
# normalised before matching. Every tracked Solidity file that calls 0x08 must follow each such call, as the very next
# statement, with the checked form on the same variable; the committed verifier set must be complete; and the
# generator must still apply the rewrite to the bb output.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

cd "$REPO_ROOT"
git ls-files -z -- '*.sol' | node --input-type=module -e '
import { readFileSync } from "node:fs";

const REWRITE = "packages/prover/scripts/pairing-check.js";
const GENERATOR = "packages/prover/scripts/generate_verifier.js";
const VERIFIERS_DIR = "packages/evm-contracts/contracts/verifiers/";
const CHECKED_TEXT = "if iszero(and(and(pairing_success, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))) {";

const normalise = (src) =>
  src
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, " ")
    .replace(/\s+/g, " ")
    .replace(/ ?([(),:={};]) ?/g, "$1");

const PAIRING_CALL = /staticcall\(gas\(\),(?:8|0x0*8),/g;
const CHECKED =
  /let (\w+):=and\(\w+,staticcall\(gas\(\),(?:8|0x0*8),[^,()]+,[^,()]+,(?:0|0x0+),(?:32|0x0*20)\)\)if iszero\(and\(and\(\1,eq\(returndatasize\(\),(?:32|0x0*20)\)\),eq\(mload\((?:0|0x0+)\),1\)\)\)\{/g;
const count = (s, re) => (s.match(re) || []).length;
const problems = [];

if (!readFileSync(REWRITE, "utf8").includes(CHECKED_TEXT))
  problems.push(`${REWRITE} no longer writes the checked pairing form`);
const gen = normalise(readFileSync(GENERATOR, "utf8"));
if (
  !/import\{requirePairingReturnData\}from ?"\.\/pairing-check\.js"/.test(gen) ||
  !/=requirePairingReturnData\(readFileSync\(/.test(gen)
)
  problems.push(`${GENERATOR} no longer applies requirePairingReturnData to the bb output`);

const callers = [];
for (const f of readFileSync(0, "utf8").split("\0").filter(Boolean)) {
  const src = normalise(readFileSync(f, "utf8"));
  const calls = count(src, PAIRING_CALL);
  if (calls === 0) {
    if (f.startsWith(VERIFIERS_DIR) && f.endsWith("Verifier.sol")) problems.push(`missing pairing check: ${f}`);
    continue;
  }
  callers.push(f);
  const checked = count(src, CHECKED);
  if (checked !== calls)
    problems.push(`fail-open pairing check: ${f} (${calls} pairing calls, ${checked} followed by the checked form)`);
}
if (!callers.some((f) => f.startsWith(VERIFIERS_DIR))) problems.push(`no committed verifiers under ${VERIFIERS_DIR}`);
if (problems.length) {
  for (const p of problems) console.error(p);
  process.exit(1);
}
console.log(`verifier-fail-closed: ${callers.length} verifiers carry the checked pairing form`);
' || ci_fail "regenerate with node packages/prover/scripts/generate_verifier.js (native bb) so every verifier carries the checked pairing form."
