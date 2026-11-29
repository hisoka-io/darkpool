#!/usr/bin/env bash
# Rehearses a fresh deployment end to end on a local anvil chain (chain id 31337, no fork, nothing read from or sent
# to any public network):
#   canonical Safe v1.4.1 stack installed at its canonical addresses -> Gov (3-of-5), Guardian (2-of-3) and security
#   council (3-of-5) Safes from create-safes.ts -> compliance key ceremony -> deploy.ts with zero governance delays ->
#   scripts/rehearse-local-flows.ts: deposit, private transfer, withdraw, guardian soft pause with a hatch withdraw,
#   unpause through Gov Safe -> Timelock, council hard pause that lapses after 72 h, cooldown refusal, and the guardian
#   refused at the hard pause and at an exit-verifier suspension. Real verifiers, real proofs from the prover.
#
# Every key is derived from the public anvil development mnemonic. The deployment is ephemeral, so deploy.ts asks for
# no private backup.
#
# Usage: scripts/rehearse-local.sh <port> <output dir>
# Env:
#   NODE_BIN_DIR  directory holding a Node 20-22 binary, put first on PATH (package engines: >=20 <23)
#
# Writes <output dir>/rehearsal.json (addresses, roles, gas per step, check count) and keeps the logs, the deployment
# record and the rehearsal-only owner keys in <output dir>/work-<UTC>/. Exits non-zero on the first mismatch.

set -euo pipefail

usage="usage: rehearse-local.sh <port> <output dir>"
PORT="${1:?$usage}"
OUT_ARG="${2:?$usage}"
CHAIN_ID=31337
NETWORK=localhost
ANVIL_VERSION="1.3.2"
# Index 0 deploys and submits, 1-5 own the Gov Safe, 6-8 the Guardian Safe, 10-14 the security council Safe;
# rehearse-local-flows.ts uses 15 and 16 as the two pool users.
MNEMONIC="test test test test test test test test test test test junk"
ACCOUNTS=20

cd "$(dirname "$0")/.."
if [ -n "${NODE_BIN_DIR:-}" ]; then
  export PATH="${NODE_BIN_DIR}:${PATH}"
fi
NODE_MAJOR=$(node -e "console.log(process.versions.node.split('.')[0])")
if [ "$NODE_MAJOR" -lt 20 ] || [ "$NODE_MAJOR" -gt 22 ]; then
  echo "ERROR: Node $(node --version) is outside the package engines (>=20 <23); set NODE_BIN_DIR." >&2
  exit 1
fi
for tool in anvil cast jq npx; do
  command -v "$tool" >/dev/null || { echo "ERROR: $tool not found on PATH" >&2; exit 1; }
done
anvil --version | grep -qF "anvil Version: ${ANVIL_VERSION}" ||
  { echo "ERROR: anvil $(anvil --version | head -1) is not the pinned ${ANVIL_VERSION}" >&2; exit 1; }

RPC="http://127.0.0.1:${PORT}"
if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
  echo "ERROR: something already answers on port ${PORT}; pick a free port" >&2
  exit 1
fi

mkdir -p "$OUT_ARG"
OUT_DIR="$(cd "$OUT_ARG" && pwd)"
WORK="${OUT_DIR}/work-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$WORK/deployments"
chmod 700 "$WORK"
echo "Rehearsal work dir: $WORK"

ANVIL_PID=""
cleanup() {
  if [ -n "$ANVIL_PID" ]; then
    kill "$ANVIL_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
fail() { echo "REHEARSAL FAILED: $*" >&2; exit 1; }

echo "[1/8] Starting anvil on ${RPC} (chain id ${CHAIN_ID}, no fork)..."
anvil --port "$PORT" --chain-id "$CHAIN_ID" --accounts "$ACCOUNTS" --mnemonic "$MNEMONIC" >"$WORK/anvil.log" 2>&1 &
ANVIL_PID=$!
for _ in $(seq 1 60); do
  cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
  kill -0 "$ANVIL_PID" 2>/dev/null || fail "anvil exited; see $WORK/anvil.log"
  sleep 1
done
[ "$(cast chain-id --rpc-url "$RPC")" = "$CHAIN_ID" ] || fail "chain id is not $CHAIN_ID"

key_at() { cast wallet private-key "$MNEMONIC" "$1"; }
address_at() { cast wallet address --private-key "$(key_at "$1")"; }

DEPLOYER=$(address_at 0)
jq -n '{owners: []}' >"$WORK/owner-keys.json"
chmod 600 "$WORK/owner-keys.json"
for i in 1 2 3 4 5 6 7 8 10 11 12 13 14; do
  if [ "$i" -le 5 ]; then label="gov-$i"
  elif [ "$i" -le 8 ]; then label="guardian-$((i - 5))"
  else label="council-$((i - 9))"; fi
  jq --arg l "$label" --arg a "$(address_at "$i")" --arg k "$(key_at "$i")" \
    '.owners += [{label: $l, address: $a, privateKey: $k}]' "$WORK/owner-keys.json" >"$WORK/owner-keys.tmp"
  mv "$WORK/owner-keys.tmp" "$WORK/owner-keys.json"
  chmod 600 "$WORK/owner-keys.json"
done
jq '{gov: {threshold: 3, owners: [.owners[0:5][].address]},
     guardian: {threshold: 2, owners: [.owners[5:8][].address]},
     council: {threshold: 3, owners: [.owners[8:13][].address]}}' \
  "$WORK/owner-keys.json" >"$WORK/safe-owners.json"

# Nothing from the operator's shell or .env may steer the rehearsal.
export SKIP_DOTENV=1
unset GOV_SAFE GUARDIAN_SAFE SECURITY_COUNCIL_SAFE STAKING_TOKEN FEE_ASSETS SWAP_ROUTER COMPLIANCE_SECRET_KEY \
  LOCAL_TEST_COMPLIANCE_SECRET_KEY COMPLIANCE_THRESHOLD COMPLIANCE_COMMITTEE_SIZE \
  COMPLIANCE_CEREMONY_FILE COMPLIANCE_CEREMONY_OUT COMPLIANCE_SHARES_DIR COMPLIANCE_PUBLIC_KEY_X COMPLIANCE_PUBLIC_KEY_Y \
  TIMELOCK_MIN_DELAY_SECS ADMIN_TRANSFER_DELAY_SECS MULTISIG_VERIFIERS KAGE_MODULE FORCE_LAUNCH_RULES \
  ALLOW_REDEPLOY DEPLOYMENT_FILE SAFES_OUT SAFE_SALT_NONCE NODE_OPTIONS MIN_STAKE MIN_STAKE_FLOOR
export LOCALHOST_RPC_URL="$RPC"
export SKIP_EXPLORER_VERIFY=true
export DEPLOYMENTS_DIR="$WORK/deployments"
export DOTENV_CONFIG_QUIET=true

hh() { npx hardhat run --no-compile --network "$NETWORK" "$@"; }
STEPS='[]'
STEP_FROM=0
step_begin() { STEP_FROM=$(($(cast block-number --rpc-url "$RPC") + 1)); }
step_end() {
  local to
  to=$(cast block-number --rpc-url "$RPC")
  STEPS=$(jq -c --arg n "$1" --argjson f "$STEP_FROM" --argjson t "$to" \
    '. + [{name: $n, fromBlock: $f, toBlock: $t}]' <<<"$STEPS")
}

echo "[2/8] Compiling..."
npx hardhat compile >"$WORK/compile.log" 2>&1 || fail "hardhat compile; see $WORK/compile.log"

echo "[3/8] Installing the canonical Safe v1.4.1 stack..."
hh scripts/gov/install-safe-stack.ts | tee "$WORK/safe-stack.log"

echo "[4/8] Creating Gov, Guardian and security council Safes..."
step_begin
SAFE_OWNERS_FILE="$WORK/safe-owners.json" SAFES_OUT="$WORK/safes.json" \
  hh scripts/gov/create-safes.ts | tee "$WORK/safes.log"
step_end "safes"
grep -q "WARNING" "$WORK/safes.log" && fail "create-safes warned; see $WORK/safes.log"
GOV=$(jq -r '.gov.address' "$WORK/safes.json")
GUARD=$(jq -r '.guardian.address' "$WORK/safes.json")
COUNCIL=$(jq -r '.council.address' "$WORK/safes.json")

echo "[5/8] Compliance key ceremony, then the contract set with zero governance delays..."
COMPLIANCE_SHARES_DIR="$WORK/compliance-shares" COMPLIANCE_CEREMONY_OUT="$WORK/compliance-ceremony.json" \
  hh scripts/compliance-ceremony.ts | tee "$WORK/ceremony.log"
grep -q "Compliance key ceremony complete" "$WORK/ceremony.log" || fail "compliance key ceremony"
step_begin
COMPLIANCE_CEREMONY_FILE="$WORK/compliance-ceremony.json" \
GOV_SAFE="$GOV" GUARDIAN_SAFE="$GUARD" SECURITY_COUNCIL_SAFE="$COUNCIL" \
  TIMELOCK_MIN_DELAY_SECS=0 ADMIN_TRANSFER_DELAY_SECS=0 ALLOW_SHORT_GOVERNANCE_DELAY=1 \
  hh scripts/deploy.ts | tee "$WORK/deploy.log"
step_end "deploy"
grep -q "Governance topology verified; proceeding to renounce." "$WORK/deploy.log" || fail "deploy preflight"
grep -q "DEPLOYMENT COMPLETE" "$WORK/deploy.log" || fail "deploy did not complete"
grep -q "Local ephemeral deployment; no private backup is required." "$WORK/deploy.log" ||
  fail "deploy did not classify the chain as local"
if grep -q "\[FAIL\]" "$WORK/deploy.log"; then fail "deploy preflight reported FAIL"; fi
# The zero delays are the one warning a rehearsal opts into; any other warning is a wiring finding.
if grep "WARNING" "$WORK/deploy.log" | grep -v "governance delay below the" | grep -q .; then
  fail "deploy warned beyond the opted-in zero delays; see $WORK/deploy.log"
fi
RECORD="$DEPLOYMENTS_DIR/${NETWORK}-latest.json"
[ -f "$RECORD" ] || fail "no deployment record at $RECORD"

echo "[6/8] Independent checks of the deployed roles..."
check() {
  local label="$1" got="$2" want="$3"
  if [ "${got,,}" != "${want,,}" ]; then fail "$label: got $got, want $want"; fi
  echo "  [ok] $label = $got"
}
DARKPOOL=$(jq -r '.contracts.darkPool' "$RECORD")
REGISTRY=$(jq -r '.contracts.verifierRegistry' "$RECORD")
TIMELOCK_ADDR=$(jq -r '.governance.timelock' "$RECORD")
HARD_PAUSER_ROLE=$(cast keccak "HARD_PAUSER_ROLE")
PAUSER_ROLE=$(cast keccak "PAUSER_ROLE")
has_role() { cast call "$DARKPOOL" "hasRole(bytes32,address)(bool)" "$1" "$2" --rpc-url "$RPC"; }
check "council is the hard pauser" "$(has_role "$HARD_PAUSER_ROLE" "$COUNCIL")" "true"
check "guardian is not the hard pauser" "$(has_role "$HARD_PAUSER_ROLE" "$GUARD")" "false"
check "guardian is the soft pauser" "$(has_role "$PAUSER_ROLE" "$GUARD")" "true"
check "council is not the soft pauser" "$(has_role "$PAUSER_ROLE" "$COUNCIL")" "false"
check "deployer holds no hard pause" "$(has_role "$HARD_PAUSER_ROLE" "$DEPLOYER")" "false"
check "registry security council" "$(cast call "$REGISTRY" "securityCouncil()(address)" --rpc-url "$RPC")" "$COUNCIL"
check "registry guardian" "$(cast call "$REGISTRY" "guardian()(address)" --rpc-url "$RPC")" "$GUARD"
check "Timelock is pool admin" "$(cast call "$DARKPOOL" "defaultAdmin()(address)" --rpc-url "$RPC")" "$TIMELOCK_ADDR"
check "council threshold" "$(cast call "$COUNCIL" "getThreshold()(uint256)" --rpc-url "$RPC")" "3"
check "guardian threshold" "$(cast call "$GUARD" "getThreshold()(uint256)" --rpc-url "$RPC")" "2"
IMPL_SLOT=0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc
POOL_IMPL=$(cast parse-bytes32-address "$(cast storage "$DARKPOOL" "$IMPL_SLOT" --rpc-url "$RPC")")
POOL_CODE=$(cast code "$POOL_IMPL" --rpc-url "$RPC")
POOL_CODE_BYTES=$(( (${#POOL_CODE} - 2) / 2 ))
echo "  DarkPool implementation ${POOL_IMPL}: ${POOL_CODE_BYTES} B deployed (EIP-170 limit 24576)"

echo "[7/8] User and emergency flows with real proofs..."
step_begin
DEPLOYMENT_FILE="$RECORD" OWNER_KEYS_FILE="$WORK/owner-keys.json" FLOWS_OUT="$WORK/flows.json" \
  hh scripts/rehearse-local-flows.ts | tee "$WORK/flows.log"
step_end "flows"
grep -q "FLOWS PASSED" "$WORK/flows.log" || fail "flows; see $WORK/flows.log"

echo "[8/8] Gas per step..."
step_gas() {
  local from="$1" to="$2" sum=0 txs=0 n
  for n in $(seq "$from" "$to"); do
    local block
    block=$(cast block "$n" --json --rpc-url "$RPC")
    sum=$((sum + $(jq -r '.gasUsed' <<<"$block")))
    txs=$((txs + $(jq '.transactions | length' <<<"$block")))
  done
  jq -n --argjson g "$sum" --argjson t "$txs" '{gasUsed: $g, transactions: $t}'
}
STEP_GAS='[]'
for row in $(jq -c '.[]' <<<"$STEPS"); do
  name=$(jq -r '.name' <<<"$row")
  totals=$(step_gas "$(jq -r '.fromBlock' <<<"$row")" "$(jq -r '.toBlock' <<<"$row")")
  STEP_GAS=$(jq -c --arg n "$name" --argjson t "$totals" --argjson r "$row" '. + [$r + $t + {name: $n}]' <<<"$STEP_GAS")
  echo "  ${name}: $(jq -r '.gasUsed' <<<"$totals") gas over $(jq -r '.transactions' <<<"$totals") transaction(s)"
done

jq -n \
  --arg rpc "$RPC" --arg finishedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg work "$WORK" \
  --arg anvil "$(anvil --version | head -1)" --argjson poolBytes "$POOL_CODE_BYTES" \
  --argjson steps "$STEP_GAS" \
  --slurpfile safes "$WORK/safes.json" \
  --slurpfile record "$RECORD" \
  --slurpfile flows "$WORK/flows.json" \
  '{
    rehearsal: {chainId: 31337, rpc: $rpc, anvil: $anvil, finishedAt: $finishedAt, workDir: $work},
    safes: {gov: $safes[0].gov, guardian: $safes[0].guardian, council: $safes[0].council},
    deployment: $record[0].meta,
    governance: $record[0].governance,
    compliance: {publicKeyX: $record[0].compliance.publicKeyX, publicKeyY: $record[0].compliance.publicKeyY},
    contracts: $record[0].contracts,
    darkPoolImplementationBytes: $poolBytes,
    stepGas: $steps,
    flowGas: $flows[0].gas,
    flowChecks: ($flows[0].checks | length)
  }' >"$OUT_DIR/rehearsal.json"

echo
echo "REHEARSAL PASSED"
echo "  Output:   $OUT_DIR/rehearsal.json"
echo "  Work dir: $WORK"
