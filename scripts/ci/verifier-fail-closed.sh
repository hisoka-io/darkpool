#!/usr/bin/env bash
# Fails when a Solidity file trusts an EIP-2537 precompile without checking its return data. A call to an address with
# no code succeeds and returns nothing, so on a chain without the precompile the bare form reads whatever the output
# memory held. Comments are stripped and whitespace is normalised before matching. In every tracked Solidity file each
# assembly call of the pairing check (0x0f) must be followed, as the very next statement, by a test for 32 bytes of
# return data equal to 1, and each call of G1ADD (0x0b) or G1MSM (0x0c) by a test for 128 bytes. The BN254 pairing
# (0x08) must not be called at all, every generated verifier must make exactly one pairing call, and the verifier
# generator must still write the checked forms.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

cd "$REPO_ROOT"
git ls-files -z -- '*.sol' | node --input-type=module -e '
import { existsSync, readFileSync, readdirSync } from "node:fs";

const GENERATOR = "packages/circuits-circom/prover/src/solidity.rs";
const VERIFIERS_DIR = "packages/evm-contracts/contracts/verifiers/";

const normalise = (src) =>
  src
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, " ")
    .replace(/\s+/g, " ")
    .replace(/ ?([(),:={};]) ?/g, "$1");

const ARG = "[^,()]+";
const GAS = `(?:gas\\(\\)|${ARG})`;
const precompile = (n) => `(?:${n}|0x0*${n.toString(16)})`;
const call = (n) => new RegExp(`staticcall\\(${GAS},${precompile(n)},`, "gi");
const checked = (n, size, test) =>
  new RegExp(
    `(?<![\\w])(\\w+):=staticcall\\(${GAS},${precompile(n)},${ARG},${ARG},${ARG},(?:${size}|0x0*${size.toString(16)})\\) ?${test}`,
    "gi",
  );
const sizeIs = (size) => `eq\\(returndatasize\\(\\),(?:${size}|0x0*${size.toString(16)})\\)`;
const POINT = `\\1:=and\\(\\1,${sizeIs(128)}\\)`;
const RULES = [
  { name: "G1ADD", call: call(0x0b), checked: checked(0x0b, 128, POINT) },
  { name: "G1MSM", call: call(0x0c), checked: checked(0x0c, 128, POINT) },
  {
    name: "pairing",
    call: call(0x0f),
    checked: checked(0x0f, 32, `\\w+:=and\\(and\\(\\1,${sizeIs(32)}\\),eq\\(mload\\((?:0|0x0+)\\),(?:1|0x0*1)\\)\\)`),
  },
];
const BN254_PAIRING = call(0x08);
const count = (s, re) => (s.match(re) || []).length;
const problems = [];

/** Reports every unchecked precompile call of `src` and returns its number of pairing calls. */
function inspect(where, src) {
  let pairings = 0;
  for (const rule of RULES) {
    const calls = count(src, rule.call);
    const good = count(src, rule.checked);
    if (good !== calls)
      problems.push(`fail-open ${rule.name} call: ${where} (${calls} calls, ${good} followed by the return-data check)`);
    if (rule.name === "pairing") pairings = calls;
  }
  if (count(src, BN254_PAIRING) > 0) problems.push(`BN254 pairing call: ${where}`);
  return pairings;
}

const files = new Set(readFileSync(0, "utf8").split("\0").filter((f) => f !== "" && existsSync(f)));
for (const f of readdirSync(VERIFIERS_DIR)) if (f.endsWith(".sol")) files.add(VERIFIERS_DIR + f);
let callers = 0;
let generated = 0;
for (const f of files) {
  const pairings = inspect(f, normalise(readFileSync(f, "utf8")));
  if (pairings > 0) callers++;
  if (f.startsWith(VERIFIERS_DIR)) {
    generated++;
    if (pairings !== 1) problems.push(`${f} makes ${pairings} pairing calls, a generated verifier makes one`);
  }
}
if (generated === 0) problems.push(`no committed verifiers under ${VERIFIERS_DIR}`);
if (inspect(GENERATOR, normalise(readFileSync(GENERATOR, "utf8").replaceAll("{ind}", " "))) !== 1)
  problems.push(`${GENERATOR} does not write exactly one pairing call`);
if (problems.length) {
  for (const p of problems) console.error(p);
  process.exit(1);
}
console.log(`verifier-fail-closed: ${callers} contracts call the pairing check, every precompile call checks its return data`);
' || ci_fail "regenerate the verifiers with packages/circuits-circom/scripts/setup-dev.mjs; every precompile call must check its return data."
