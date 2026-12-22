#!/usr/bin/env bash
# Rehearses a fresh deployment end to end on a local anvil chain (chain id 31337, no fork, nothing read from or sent
# to any public network):
#   a second local anvil reporting Sepolia's chain id, which a default deploy run (network localhost pointed at it, and
#   network sepolia with no target flag) must refuse before any transaction -> canonical Safe v1.4.1 stack installed at
#   its canonical addresses -> Gov (3-of-5), Guardian (2-of-3) and security council (3-of-5) Safes and a freeze
#   (2-of-3) Safe from create-safes.ts -> two MockERC20 assets -> a Kage pair preflight proven on a scratch in-process
#   chain -> compliance key ceremony -> deploy.ts with the stage-0 governance delays (7 days), the two assets listed
#   with pool caps and the Kage module registration in its governance batch -> scripts/rehearse-local-flows.ts: the
#   batch executed through Gov Safe -> Timelock and the pool's funding readiness, then every user and emergency flow
#   (listed in that file's header) -> scripts/rehearse-local-wallets.ts: a payment request, a Kage swap between two
#   wallets, a group and a compliance key change, each wallet restored from its phrase -> the wallet client
#   (scripts/howl-client.ts) on a fresh seed: its user path, a keystore failover to a freshly seeded standby
#   (scripts/rehearse-local-failover.ts), then the path again, restoring the first run's keystore account from both
#   keystores and spending under the successor. Real verifiers and real proofs from the prover.
#
# Needs two things git does not hold: the proving keys of packages/circuits-circom/keys/manifest.json (written by the
# setup on the machine that ran it; a new setup gives other keys than the committed verifiers check) and the prover
# binary built from packages/circuits-circom/prover. So a clean clone runs this only after those are put in place.
#
# Every key is derived from the public anvil development mnemonic. The deployment is ephemeral, so deploy.ts asks for
# no private backup.
# Every hardhat step runs under `env -i` with an explicit variable list, so nothing from the operator's shell or
# packages/evm-contracts/.env reaches it.
#
# Usage: scripts/rehearse-local.sh <port> <output dir>
# Env:
#   REFUSAL_PORT    the port of the second anvil the public-chain-id refusal step starts; <port> + 1 when unset
#   HOWL_CIRCUITS_DIR, HOWL_CIRCOM_PROVER  passed on to the prover when set
#   NODE_BIN_DIR    directory holding a Node 20-22 binary, put first on PATH (package engines: >=20 <23)
#
# Writes <output dir>/rehearsal.json (addresses, roles, gas per step, check counts) and keeps the logs, the deployment
# record and the rehearsal-only owner keys in <output dir>/work-<UTC>/. Exits non-zero on the first mismatch.

set -euo pipefail

usage="usage: rehearse-local.sh <port> <output dir>"
PORT="${1:?$usage}"
OUT_ARG="${2:?$usage}"
REFUSAL_PORT="${REFUSAL_PORT:-$((PORT + 1))}"
CHAIN_ID=31337
NETWORK=localhost
ANVIL_VERSION="1.3.2"
# deploy.ts's default Timelock and DEFAULT_ADMIN transfer delays: the stage-0 exit window.
STAGE0_DELAY=604800
# Index 0 deploys and submits, 1-5 own the Gov Safe, 6-8 the Guardian Safe, 10-14 the security council Safe, 20-22 the
# freeze Safe; rehearse-local-flows.ts uses 15 to 18 as pool users and the posting payer.
MNEMONIC="test test test test test test test test test test test junk"
ACCOUNTS=23
# Pool-balance caps the entry policy starts the two rehearsal assets at, in raw units (6 decimals): 10,000 each.
INITIAL_CAP=10000000000
# The most one deposit of each rehearsal asset may bring in, raw units: 9,500.
PER_DEPOSIT_CAP=9500000000
# The Merkle root of the rehearsal's one public one-time freeze secret (rehearse-local-flows.ts FREEZE_SHARES): the
# double keccak of the two shares, a one-leaf tree.
FREEZE_KEY_ROOT=0x4f4d193c431dc7b46d1fb6a0bcb5d5effe59f01ef1c9293d10e3548595aa4bf8
# Outflow limits the two assets open with: past any balance the rehearsal holds (2^128 - 1), so every flow pays at
# once until the outflow step sets its own through the Timelock.
OPEN_OUTFLOW=340282366920938463463374607431768211455
# The wallet client's path amount and the give-asset balance minted to its sender (raw units): two runs of the path
# take 1.25 x the amount each.
CLIENT_AMOUNT=1000000
CLIENT_FUNDS=5000000

mkdir -p "$OUT_ARG"
OUT_DIR="$(cd "$OUT_ARG" && pwd)"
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
anvil --version | grep -qF "anvil Version: ${ANVIL_VERSION}-" ||
  { echo "ERROR: anvil $(anvil --version | head -1) is not the pinned ${ANVIL_VERSION}" >&2; exit 1; }

RPC="http://127.0.0.1:${PORT}"
if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
  echo "ERROR: something already answers on port ${PORT}; pick a free port" >&2
  exit 1
fi

WORK="${OUT_DIR}/work-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$WORK/deployments"
chmod 700 "$WORK"
echo "Rehearsal work dir: $WORK"

ANVIL_PID=""
PUBLIC_ANVIL_PID=""
cleanup() {
  local pid
  for pid in "$ANVIL_PID" "$PUBLIC_ANVIL_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT
fail() { echo "REHEARSAL FAILED: $*" >&2; exit 1; }

echo "[1/12] Starting anvil on ${RPC} (chain id ${CHAIN_ID}, no fork)..."
# The BLS12-381 precompiles the verifiers call exist from Prague on.
anvil --port "$PORT" --chain-id "$CHAIN_ID" --hardfork prague --accounts "$ACCOUNTS" --mnemonic "$MNEMONIC" >"$WORK/anvil.log" 2>&1 &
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
for i in 1 2 3 4 5 6 7 8 10 11 12 13 14 20 21 22; do
  if [ "$i" -le 5 ]; then label="gov-$i"
  elif [ "$i" -le 8 ]; then label="guardian-$((i - 5))"
  elif [ "$i" -le 14 ]; then label="council-$((i - 9))"
  else label="freeze-$((i - 19))"; fi
  jq --arg l "$label" --arg a "$(address_at "$i")" --arg k "$(key_at "$i")" \
    '.owners += [{label: $l, address: $a, privateKey: $k}]' "$WORK/owner-keys.json" >"$WORK/owner-keys.tmp"
  mv "$WORK/owner-keys.tmp" "$WORK/owner-keys.json"
  chmod 600 "$WORK/owner-keys.json"
done
jq '{gov: {threshold: 3, owners: [.owners[0:5][].address]},
     guardian: {threshold: 2, owners: [.owners[5:8][].address]},
     council: {threshold: 3, owners: [.owners[8:13][].address]},
     freeze: {threshold: 2, owners: [.owners[13:16][].address]}}' \
  "$WORK/owner-keys.json" >"$WORK/safe-owners.json"

DEPLOYMENTS_DIR="$WORK/deployments"
# The only variables a hardhat step sees; each step adds its own inputs as VAR=value arguments.
RUN_ENV=(
  "PATH=${PATH}" "HOME=${HOME}" "TMPDIR=${TMPDIR:-/tmp}"
  SKIP_DOTENV=1 DOTENV_CONFIG_QUIET=true SKIP_EXPLORER_VERIFY=true
  "LOCALHOST_RPC_URL=${RPC}" "DEPLOYMENTS_DIR=${DEPLOYMENTS_DIR}"
)
for var in HOWL_CIRCUITS_DIR HOWL_CIRCOM_PROVER; do
  if [ -n "${!var:-}" ]; then RUN_ENV+=("${var}=${!var}"); fi
done
# hh <script> [VAR=value ...]
hh() {
  local script="$1"
  shift
  env -i "${RUN_ENV[@]}" "$@" npx hardhat run --no-compile --network "$NETWORK" "$script"
}
STEPS='[]'
STEP_FROM=0
step_begin() { STEP_FROM=$(($(cast block-number --rpc-url "$RPC") + 1)); }
step_end() {
  local to
  to=$(cast block-number --rpc-url "$RPC")
  STEPS=$(jq -c --arg n "$1" --argjson f "$STEP_FROM" --argjson t "$to" \
    '. + [{name: $n, fromBlock: $f, toBlock: $t}]' <<<"$STEPS")
}

echo "[2/12] Compiling..."
env -i "${RUN_ENV[@]}" npx hardhat compile >"$WORK/compile.log" 2>&1 || fail "hardhat compile; see $WORK/compile.log"

echo "[3/12] A default deploy run against a public chain id is refused before any transaction..."
PUBLIC_CHAIN_ID=11155111
PUBLIC_RPC="http://127.0.0.1:${REFUSAL_PORT}"
if cast chain-id --rpc-url "$PUBLIC_RPC" >/dev/null 2>&1; then
  fail "something already answers on port ${REFUSAL_PORT}; set REFUSAL_PORT to a free port"
fi
anvil --port "$REFUSAL_PORT" --chain-id "$PUBLIC_CHAIN_ID" --accounts 1 --mnemonic "$MNEMONIC" \
  >"$WORK/anvil-public-id.log" 2>&1 &
PUBLIC_ANVIL_PID=$!
for _ in $(seq 1 60); do
  cast chain-id --rpc-url "$PUBLIC_RPC" >/dev/null 2>&1 && break
  kill -0 "$PUBLIC_ANVIL_PID" 2>/dev/null || fail "second anvil exited; see $WORK/anvil-public-id.log"
  sleep 1
done
[ "$(cast chain-id --rpc-url "$PUBLIC_RPC")" = "$PUBLIC_CHAIN_ID" ] || fail "second anvil is not chain $PUBLIC_CHAIN_ID"
# The local network pointed at that chain, and the sepolia network entry with no target flag: both are the default
# invocation an operator could type, and both must stop before the first transaction.
for target in localhost sepolia; do
  if env -i "${RUN_ENV[@]}" "LOCALHOST_RPC_URL=${PUBLIC_RPC}" "SEPOLIA_RPC_URL=${PUBLIC_RPC}" \
    npx hardhat run --no-compile --network "$target" scripts/deploy.ts >"$WORK/refusal-${target}.log" 2>&1; then
    fail "a default deploy on network ${target} at chain id ${PUBLIC_CHAIN_ID} did not refuse"
  fi
  grep -q "DeployTargetError" "$WORK/refusal-${target}.log" ||
    fail "network ${target} at chain id ${PUBLIC_CHAIN_ID} stopped without the target guard; see $WORK/refusal-${target}.log"
  echo "  [ok] network ${target} at chain id ${PUBLIC_CHAIN_ID} refused: $(grep -m1 -o 'DeployTargetError: .\{0,90\}' "$WORK/refusal-${target}.log")"
done
[ "$(cast block-number --rpc-url "$PUBLIC_RPC")" = "0" ] || fail "the chain-id ${PUBLIC_CHAIN_ID} anvil mined a block"
[ "$(cast nonce "$(address_at 0)" --rpc-url "$PUBLIC_RPC")" = "0" ] || fail "the deployer sent a transaction to chain id ${PUBLIC_CHAIN_ID}"
echo "  [ok] chain id ${PUBLIC_CHAIN_ID}: block number 0, deployer nonce 0"
kill "$PUBLIC_ANVIL_PID" 2>/dev/null || true
PUBLIC_ANVIL_PID=""

echo "[4/12] Installing the canonical Safe v1.4.1 stack..."
hh scripts/gov/install-safe-stack.ts | tee "$WORK/safe-stack.log" ||
  fail "Safe stack install; see $WORK/safe-stack.log"

echo "[5/12] Creating Gov, Guardian, security council and freeze Safes..."
step_begin
hh scripts/gov/create-safes.ts SAFE_OWNERS_FILE="$WORK/safe-owners.json" SAFES_OUT="$WORK/safes.json" |
  tee "$WORK/safes.log" || fail "create-safes; see $WORK/safes.log"
step_end "safes"
grep -q "WARNING" "$WORK/safes.log" && fail "create-safes warned; see $WORK/safes.log"
GOV=$(jq -r '.gov.address' "$WORK/safes.json")
GUARD=$(jq -r '.guardian.address' "$WORK/safes.json")
COUNCIL=$(jq -r '.council.address' "$WORK/safes.json")
FREEZE=$(jq -r '.freeze.address' "$WORK/safes.json")

echo "[6/12] Rehearsal assets, and a Kage pair preflight proven on a scratch in-process chain..."
step_begin
hh scripts/rehearse-local-tokens.ts TOKENS_OUT="$WORK/tokens.json" | tee "$WORK/tokens.log" ||
  fail "rehearsal tokens; see $WORK/tokens.log"
step_end "tokens"
GIVE_TOKEN=$(jq -r '.give' "$WORK/tokens.json")
WANT_TOKEN=$(jq -r '.want' "$WORK/tokens.json")
ENTRY_CAPS=$(jq -cn --arg g "$GIVE_TOKEN" --arg w "$WANT_TOKEN" --arg c "$INITIAL_CAP" '{($g): $c, ($w): $c}')
DEPOSIT_CAPS=$(jq -cn --arg g "$GIVE_TOKEN" --arg w "$WANT_TOKEN" --arg c "$PER_DEPOSIT_CAP" '{($g): $c, ($w): $c}')
OUTFLOW_LIMITS=$(jq -cn --arg g "$GIVE_TOKEN" --arg w "$WANT_TOKEN" --arg l "${OPEN_OUTFLOW},${OPEN_OUTFLOW}" \
  '{($g): $l, ($w): $l}')
env -i "${RUN_ENV[@]}" KAGE_PREFLIGHT_OUT="$WORK/kage-preflight.json" \
  npx hardhat run --no-compile --network hardhat scripts/kage-preflight.ts | tee "$WORK/kage-preflight.log" ||
  fail "Kage preflight proof; see $WORK/kage-preflight.log"
[ -f "$WORK/kage-preflight.json" ] || fail "no Kage preflight proof at $WORK/kage-preflight.json"

echo "[7/12] Compliance key ceremony, then the contract set with the stage-0 governance delays..."
hh scripts/compliance-ceremony.ts COMPLIANCE_SHARES_DIR="$WORK/compliance-shares" \
  COMPLIANCE_CEREMONY_OUT="$WORK/compliance-ceremony.json" | tee "$WORK/ceremony.log" ||
  fail "compliance key ceremony; see $WORK/ceremony.log"
grep -q "Compliance key ceremony complete" "$WORK/ceremony.log" || fail "compliance key ceremony"
step_begin
hh scripts/deploy.ts COMPLIANCE_CEREMONY_FILE="$WORK/compliance-ceremony.json" \
  GOV_SAFE="$GOV" GUARDIAN_SAFE="$GUARD" SECURITY_COUNCIL_SAFE="$COUNCIL" \
  ENTRY_CAPS="$ENTRY_CAPS" GUARD_OUTFLOW_LIMITS="$OUTFLOW_LIMITS" GUARD_PER_DEPOSIT_CAPS="$DEPOSIT_CAPS" \
  GUARD_FREEZE_SAFE="$FREEZE" GUARD_FREEZE_KEY_ROOT="$FREEZE_KEY_ROOT" KAGE_PREFLIGHT_FILE="$WORK/kage-preflight.json" | tee "$WORK/deploy.log" ||
  fail "deploy.ts; see $WORK/deploy.log"
step_end "deploy"
grep -q "Governance topology verified; proceeding to renounce." "$WORK/deploy.log" || fail "deploy preflight"
grep -q "DEPLOYMENT COMPLETE" "$WORK/deploy.log" || fail "deploy did not complete"
grep -q "Local ephemeral deployment; no private backup is required." "$WORK/deploy.log" ||
  fail "deploy did not classify the chain as local"
if grep -q "\[FAIL\]" "$WORK/deploy.log"; then fail "deploy preflight reported FAIL"; fi
# deploy.ts relaxes the Safe threshold and owner-disjointness rules on a local chain to a WARNING; the rehearsal
# holds them binding by failing on any warning.
if grep -q "WARNING" "$WORK/deploy.log"; then
  fail "deploy warned; see $WORK/deploy.log"
fi
RECORD="$DEPLOYMENTS_DIR/${NETWORK}-latest.json"
[ -f "$RECORD" ] || fail "no deployment record at $RECORD"
[ "$(jq -r '.kage.registrationQueued' "$RECORD")" = "true" ] || fail "the Kage module registration is not in the batch"

echo "[8/12] Independent checks of the deployed roles..."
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
check "freeze Safe threshold" "$(cast call "$FREEZE" "getThreshold()(uint256)" --rpc-url "$RPC")" "2"
check "freeze Safe holds no pause" "$(has_role "$PAUSER_ROLE" "$FREEZE")$(has_role "$HARD_PAUSER_ROLE" "$FREEZE")" "falsefalse"
# cast appends a scientific-notation hint to large integers; the first field is the value.
uint_call() { cast call "$1" "$2" --rpc-url "$RPC" | awk '{print $1}'; }
check "Timelock min delay (stage 0)" "$(uint_call "$TIMELOCK_ADDR" "getMinDelay()(uint256)")" "$STAGE0_DELAY"
check "pool admin transfer delay (stage 0)" "$(uint_call "$DARKPOOL" "defaultAdminDelay()(uint48)")" "$STAGE0_DELAY"
IMPL_SLOT=0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc
POOL_IMPL=$(cast parse-bytes32-address "$(cast storage "$DARKPOOL" "$IMPL_SLOT" --rpc-url "$RPC")")
POOL_CODE=$(cast code "$POOL_IMPL" --rpc-url "$RPC")
POOL_CODE_BYTES=$(( (${#POOL_CODE} - 2) / 2 ))
echo "  DarkPool implementation ${POOL_IMPL}: ${POOL_CODE_BYTES} B deployed (EIP-170 limit 24576)"

echo "[9/12] User and emergency flows with real proofs..."
step_begin
hh scripts/rehearse-local-flows.ts DEPLOYMENT_FILE="$RECORD" OWNER_KEYS_FILE="$WORK/owner-keys.json" \
  TOKENS_FILE="$WORK/tokens.json" FLOWS_OUT="$WORK/flows.json" | tee "$WORK/flows.log" || fail "flows; see $WORK/flows.log"
step_end "flows"
grep -q "FLOWS PASSED" "$WORK/flows.log" || fail "flows; see $WORK/flows.log"

echo "[10/12] Wallets restored from their phrases: a payment request, a Kage swap, a group, a compliance key change..."
step_begin
hh scripts/rehearse-local-wallets.ts DEPLOYMENT_FILE="$RECORD" OWNER_KEYS_FILE="$WORK/owner-keys.json" \
  TOKENS_FILE="$WORK/tokens.json" WALLETS_OUT="$WORK/wallets.json" | tee "$WORK/wallets.log" ||
  fail "wallets; see $WORK/wallets.log"
step_end "wallets"
grep -q "WALLETS PASSED" "$WORK/wallets.log" || fail "wallets; see $WORK/wallets.log"

echo "[11/12] The wallet client's user path, then a keystore failover, then the path again..."
# A fresh seed (never reused), a node-held account (index 19) as the client's sender, holding the give asset.
CLIENT=$(address_at 19)
GIVE=$(jq -r '.give' "$WORK/tokens.json")
node -e 'process.stdout.write(require("ethers").Wallet.createRandom().mnemonic.phrase)' >"$WORK/client-seed"
chmod 600 "$WORK/client-seed"
cast send "$GIVE" "mint(address,uint256)" "$CLIENT" "$CLIENT_FUNDS" --from "$DEPLOYER" --unlocked \
  --rpc-url "$RPC" >"$WORK/client-mint.log" || fail "minting the client's asset; see $WORK/client-mint.log"
client() {
  env -i "${RUN_ENV[@]}" npx tsx scripts/howl-client.ts "$@" --rpc "$RPC" --pool "$RECORD" \
    --seed-file "$WORK/client-seed" --unlocked "$CLIENT"
}
client_path() {
  step_begin
  client path --token "$GIVE" --amount "$CLIENT_AMOUNT" --out "$WORK/client-path-$1.json" 2>&1 |
    tee "$WORK/client-path-$1.log" || fail "client path $1; see $WORK/client-path-$1.log"
  step_end "client-path-$1"
  grep -q "USER PATH PASSED" "$WORK/client-path-$1.log" || fail "client path $1; see $WORK/client-path-$1.log"
}
client_path 1
[ "$(jq -r '.spendKeystore' "$WORK/client-path-1.json")" = "$(jq -r '.contracts.keystore' "$RECORD")" ] ||
  fail "client path 1 did not run under the live keystore"
step_begin
hh scripts/rehearse-local-failover.ts DEPLOYMENT_FILE="$RECORD" OWNER_KEYS_FILE="$WORK/owner-keys.json" \
  FAILOVER_OUT="$WORK/failover.json" | tee "$WORK/failover.log" || fail "keystore failover; see $WORK/failover.log"
step_end "keystore-failover"
grep -q "FAILOVER PASSED" "$WORK/failover.log" || fail "keystore failover; see $WORK/failover.log"
SUCCESSOR=$(jq -r '.successor' "$WORK/failover.json")
client_path 2
[ "$(jq -r '.spendKeystore' "$WORK/client-path-2.json")" = "$SUCCESSOR" ] ||
  fail "client path 2 did not run under the failover keystore $SUCCESSOR"
jq -e '[.steps[].name] | index("withdraw from an earlier account") != null' "$WORK/client-path-2.json" >/dev/null ||
  fail "client path 2 did not spend the first run's account note under the failover keystore"
jq -e --arg live "$(jq -r '.contracts.keystore' "$RECORD")" --arg next "$SUCCESSOR" \
  '[.restored.keystoreAccounts[] | select(.keystore == $live and .heldIn == $next)] | length >= 1' \
  "$WORK/client-path-2.json" >/dev/null ||
  fail "client path 2 did not restore the first run's account from the failover keystore"
client status >"$WORK/client-status.json" 2>"$WORK/client-status.log" || fail "client status; see $WORK/client-status.log"

echo "[12/12] Gas per step..."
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
  --slurpfile wallets "$WORK/wallets.json" \
  --slurpfile client1 "$WORK/client-path-1.json" \
  --slurpfile client2 "$WORK/client-path-2.json" \
  --slurpfile failover "$WORK/failover.json" \
  '{
    rehearsal: {chainId: 31337, rpc: $rpc, anvil: $anvil, finishedAt: $finishedAt, workDir: $work},
    safes: {gov: $safes[0].gov, guardian: $safes[0].guardian, council: $safes[0].council, freeze: $safes[0].freeze},
    deployment: $record[0].meta,
    governance: $record[0].governance,
    compliance: {publicKeyX: $record[0].compliance.publicKeyX, publicKeyY: $record[0].compliance.publicKeyY},
    contracts: $record[0].contracts,
    darkPoolImplementationBytes: $poolBytes,
    stepGas: $steps,
    flowGas: $flows[0].gas,
    flowChecks: ($flows[0].checks | length),
    walletGas: $wallets[0].gas,
    walletChecks: ($wallets[0].checks | length),
    clientPath: {
      beforeFailover: {steps: $client1[0].steps, checks: $client1[0].checks},
      failover: $failover[0],
      afterFailover: {steps: $client2[0].steps, checks: $client2[0].checks, keystoreAccounts: $client2[0].restored.keystoreAccounts}
    }
  }' >"$OUT_DIR/rehearsal.json"

echo
echo "REHEARSAL PASSED"
echo "  Output:   $OUT_DIR/rehearsal.json"
echo "  Work dir: $WORK"
