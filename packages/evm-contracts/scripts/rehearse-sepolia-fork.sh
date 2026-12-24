#!/usr/bin/env bash
# One end-to-end run on a local anvil fork of Sepolia's state under chain id 31337 (deploy.ts takes test keys on that
# id only). Every transaction goes to the local fork; the public endpoint is only read, as the fork's source.
#
#   fork         a pinned block old enough for the stage-0 delay to end before today, Prague, a fresh mnemonic, anvil
#                started in an empty folder
#   safes        Gov, Guardian, security council and freeze Safes on Sepolia's own Safe v1.4.1 contracts
#   tokens       the two rehearsal assets, a fee asset for Nox and the Kage pair preflight
#   deploy       compliance key ceremony, then scripts/deploy.ts as it is
#   launch       the guardian's launch pause and the deploy's governance batch (scripts/fork-run/launch.ts)
#   clock        the chain's time set to the wall clock, one block a second
#   verifiers    every verifier slot of the pool and its keystore carries the generated verifier's code
#   raven        Raven's Howl node, reading from the pool's deploy block
#   relayer      packages/relayer on chain id 31337
#   mesh         Nox's paid route over the pool, three Nox nodes with an exit registered on it, one read through them
#   browser      Chromium with the page wallet and the browser prover: two visitors, a shield, a private send and a
#                withdraw through the relayer, every sync once from plain logs and once through Raven, each wallet
#                restored from its phrase in a clean context; then a false amount, root and nullifier and an exact
#                repeat, through the relayer and mined on the pool
#   paid-send    a private send through the mesh with its fee paid from a note: the paid mesh suite's own case
#                (test/nox/NoxMixnetE2E.test.ts) on this pool. NOT RUN, by name, in a checkout without that suite
#   wallets      scripts/rehearse-local-wallets.ts: a Kage swap, a 2-of-3 group, a compliance key change
#   restore      the scripted payee's, traders' and solver's phrases, each opened in a clean browser context
#   accounting   the pool's token balances against the notes its compliance keys open, the escrows and the exit queue
#   report       <out dir>/fork-run.json
#
# Each step prints PASS or FAIL with its name; the run stops at the first FAIL. Last line: FORK RUN PASSED,
# FORK RUN PASSED WITHOUT: <steps this checkout cannot run>, or FORK RUN FAILED: <step>.
#
# Usage: scripts/rehearse-sepolia-fork.sh <out dir>
# Env, required:
#   HOWL_CIRCUITS_DIR   the circuits package that holds the proving keys the committed verifiers check
#   HOWL_CIRCOM_PROVER  the native prover binary (the Safes' and the scripted wallets' proofs; never the page's)
#   PROVER_SITE         the folder packages/prover/scripts/browser-site.mjs wrote from those keys
#   HOWL_NODE_BIN       a release build of Raven's howl-node
#   RAVEN_HOWL_DIR      Raven's adapters/howl-node folder, with sdk/dist and client-wasm/pkg-web built
#   CHROMIUM            a Chromium binary
#   NOX_BIN_DIR         a folder with release builds of nox and nox_paid_mesh_server
#   NOX_SDK_DIR         a nox-sdk checkout with packages/nox-client built
# Env, optional:
#   FORK_URLS       public Sepolia endpoints that serve old state, tried in order
#   PORT_BASE       first of 20 ports (19280): anvil, page, relayer, Raven, then spares
#   MESH_PORT_BASE  first port of the Nox mesh (18800); its price oracle listens 90 above
#   NODE_BIN_DIR    a Node 20-22 bin directory, put first on PATH
#   PLANT           raven | verifier | prover | native | mesh | balance: plants one silent fallback, a mesh with its
#                   middle node down or a wrong total, which the run must answer with FAIL at the step that guards it
#   KEEP            1 leaves the chain and the services running after the run
# The steps and their logs, the deployment record and the run's throwaway keys stay in <out dir>/work-<UTC>/.

set -euo pipefail

usage="usage: rehearse-sepolia-fork.sh <out dir>"
OUT_ARG="${1:?$usage}"
: "${HOWL_CIRCUITS_DIR:?}" "${HOWL_CIRCOM_PROVER:?}" "${PROVER_SITE:?}" "${HOWL_NODE_BIN:?}" "${RAVEN_HOWL_DIR:?}" "${CHROMIUM:?}"
: "${NOX_BIN_DIR:?}" "${NOX_SDK_DIR:?}"
FORK_URLS="${FORK_URLS:-https://rpc.sepolia.ethpandaops.io https://gateway.tenderly.co/public/sepolia}"
PORT_BASE="${PORT_BASE:-19280}"
MESH_PORT_BASE="${MESH_PORT_BASE:-18800}"
PLANT="${PLANT:-}"
CHAIN_ID=31337
NETWORK=localhost
# Sepolia's slot time, which turns the stage-0 delay into a count of blocks behind the head.
SEPOLIA_SLOT_SECS=12
# Time the fork block lies behind the end of the stage-0 delay, so the launch ends before today.
FORK_MARGIN_SECS=86400
# The fee asset's caps in the entry policy, raw units (18 decimals): 1,000,000.
FEE_CAP=1000000000000000000000000
# What the mesh's price oracle answers: ETH at 2,000 and the fee asset at 1, in units of 1e-8.
NATIVE_PRICE_E8=200000000000
FEE_ASSET_PRICE_E8=100000000
# The exit's gas money, 10 ETH.
EXIT_BALANCE=0x8ac7230489e80000
# Returned by a step this checkout cannot run; the step leaves its reason in $WORK/not-run/<step>.
NOT_RUN_RC=77

mkdir -p "$OUT_ARG"
OUT_DIR="$(cd "$OUT_ARG" && pwd)"
cd "$(dirname "$0")/.."
PKG_DIR="$(pwd)"
if [ -n "${NODE_BIN_DIR:-}" ]; then
  export PATH="${NODE_BIN_DIR}:${PATH}"
fi

ANVIL_PORT=$PORT_BASE
PAGE_PORT=$((PORT_BASE + 1))
RELAYER_PORT=$((PORT_BASE + 2))
RAVEN_PORT=$((PORT_BASE + 3))
DEAD_PORT=$((PORT_BASE + 4))
ORACLE_PORT=$((MESH_PORT_BASE + 90))
RPC="http://127.0.0.1:${ANVIL_PORT}"
RELAYER_URL="http://127.0.0.1:${RELAYER_PORT}"
RAVEN_URL="http://127.0.0.1:${RAVEN_PORT}"

WORK="${OUT_DIR}/work-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$WORK/deployments" "$WORK/logs" "$WORK/pids" "$WORK/not-run"
chmod 700 "$WORK"
STATE="$WORK/state.env"
STEPS="$WORK/steps.jsonl"
: >"$STATE"
: >"$STEPS"
printf 'PLANT=%q\n' "$PLANT" >>"$STATE"
# anvil and cast load a .env from the folder they start in and from every folder above it, so both start in a
# folder of the system's temporary space that has none above it.
CLEAN="$(mktemp -d "${TMPDIR:-/tmp}/howl-fork-run.XXXXXX")"

# Ends a process group and waits for it, by force after 5 s.
stop_group() {
  kill -TERM -- "-$1" 2>/dev/null || return 0
  for _ in $(seq 1 50); do
    kill -0 -- "-$1" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL -- "-$1" 2>/dev/null || true
}

cleanup() {
  local file pid
  if [ "${KEEP:-}" != "1" ]; then
    for file in "$WORK"/pids/*; do
      [ -f "$file" ] || continue
      pid="$(cat "$file")"
      case "$file" in
        *.group) stop_group "$pid" ;;
        *) kill "$pid" 2>/dev/null || true ;;
      esac
    done
  fi
  rm -rf "$CLEAN"
}
trap cleanup EXIT

put() { printf '%s=%q\n' "$1" "$2" >>"$STATE"; }
fail() {
  echo "ERROR: $*" >&2
  exit 1
}
cast() { (cd "$CLEAN" && command cast "$@"); }
rpc() { cast rpc --rpc-url "$RPC" "$@"; }
# cast appends a scientific-notation hint to large integers; the first field is the value.
uint_call() { cast call "$@" --rpc-url "$RPC" | awk '{print $1}'; }
load() { cut -d' ' -f1-3 /proc/loadavg; }
# The fork's newest block, or null while no fork answers.
head_block() { cast block-number --rpc-url "$RPC" 2>/dev/null || echo null; }
wait_for() {
  local what="$1" tries="$2"
  shift 2
  for _ in $(seq 1 "$tries"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "${what} is not ready after ${tries} s"
}
port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# The only variables a hardhat or node step sees; each step adds its own inputs as VAR=value arguments.
RUN_ENV=(
  "PATH=${PATH}" "HOME=${HOME}" "TMPDIR=${TMPDIR:-/tmp}"
  SKIP_DOTENV=1 DOTENV_CONFIG_QUIET=true SKIP_EXPLORER_VERIFY=true
  "LOCALHOST_RPC_URL=${RPC}" "DEPLOYMENTS_DIR=${WORK}/deployments"
)
NATIVE_ENV=("HOWL_CIRCUITS_DIR=${HOWL_CIRCUITS_DIR}" "HOWL_CIRCOM_PROVER=${HOWL_CIRCOM_PROVER}")
# hh <script> [VAR=value ...]: a hardhat script on the fork, with the native prover.
hh() {
  local script="$1"
  shift
  env -i "${RUN_ENV[@]}" "${NATIVE_ENV[@]}" "$@" npx hardhat run --no-compile --network "$NETWORK" "$script"
}

FAILED=""
NOT_RUN=()
# run_step <name> <function> [always]: the function runs in a shell of its own that stops at its first failing
# command. After a FAIL only a step marked `always` still runs.
run_step() {
  local name="$1" fn="$2" from rc began first
  if [ -n "$FAILED" ] && [ "${3:-}" != "always" ]; then return 0; fi
  echo
  echo "== ${name}"
  began="$(date +%s.%N)"
  from="$(load)"
  first="$(head_block)"
  set +e
  (
    set -e
    # shellcheck disable=SC1090
    source "$STATE"
    "$fn"
  ) 2>&1 | tee "$WORK/logs/${name}.log"
  rc=${PIPESTATUS[0]}
  set -e
  jq -cn --arg n "$name" --argjson rc "$rc" --arg began "$began" --arg ended "$(date +%s.%N)" \
    --arg from "$from" --arg to "$(load)" --argjson first "$first" --argjson last "$(head_block)" \
    --argjson notRun "$NOT_RUN_RC" --arg why "$(cat "$WORK/not-run/${name}" 2>/dev/null || true)" \
    '{step: $n, result: (if $rc == 0 then "PASS" elif $rc == $notRun then "NOT RUN" else "FAIL" end),
      seconds: (($ended | tonumber) - ($began | tonumber) | . * 10 | round / 10), loadAtStart: $from, loadAtEnd: $to}
     + (if $first != null and $last != null then {blocks: {after: $first, through: $last}} else {} end)
     + (if $rc == $notRun then {reason: $why} else {} end)' \
    >>"$STEPS"
  if [ "$rc" -eq 0 ]; then
    echo "PASS ${name}"
  elif [ "$rc" -eq "$NOT_RUN_RC" ]; then
    echo "NOT RUN ${name}: $(cat "$WORK/not-run/${name}")"
    NOT_RUN+=("$name")
  else
    echo "FAIL ${name} (log: $WORK/logs/${name}.log)"
    FAILED="${FAILED:-$name}"
  fi
}

step_tools() {
  local major tool var
  major=$(node -e "console.log(process.versions.node.split('.')[0])")
  if [ "$major" -lt 20 ] || [ "$major" -gt 22 ]; then
    fail "Node $(node --version) is outside the package engines (>=20 <23); set NODE_BIN_DIR"
  fi
  for tool in anvil cast jq npx curl sha256sum; do
    command -v "$tool" >/dev/null || fail "$tool not found on PATH"
  done
  # The values the local rehearsal starts its chain and its deploy with, read from that script.
  local line
  for var in ANVIL_VERSION STAGE0_DELAY ACCOUNTS INITIAL_CAP PER_DEPOSIT_CAP FREEZE_KEY_ROOT OPEN_OUTFLOW; do
    line="$(grep -E "^${var}=[\"0-9a-zx.]+$" scripts/rehearse-local.sh)" ||
      fail "scripts/rehearse-local.sh sets no ${var}"
    put "$var" "$(sed -E 's/^[A-Z0-9_]+="?([^"]*)"?$/\1/' <<<"$line")"
  done
  # shellcheck disable=SC1090
  source "$STATE"
  (cd "$CLEAN" && anvil --version) | grep -qF "anvil Version: ${ANVIL_VERSION}-" ||
    fail "anvil is not the pinned ${ANVIL_VERSION}"
  local dir="$CLEAN"
  while :; do
    if [ -e "$dir/.env" ] || [ -L "$dir/.env" ]; then fail "$dir holds a .env that anvil and cast would load"; fi
    [ "$dir" = / ] && break
    dir="$(dirname "$dir")"
  done
  for var in HOWL_CIRCOM_PROVER HOWL_NODE_BIN CHROMIUM; do
    [ -x "${!var}" ] || fail "${var}=${!var} is no program"
  done
  for tool in nox nox_paid_mesh_server; do
    [ -x "$NOX_BIN_DIR/$tool" ] || fail "NOX_BIN_DIR holds no ${tool}"
  done
  [ -f "$NOX_SDK_DIR/packages/nox-client/dist/index.js" ] || fail "NOX_SDK_DIR holds no built nox-client"
  [ -f "$HOWL_CIRCUITS_DIR/keys/manifest.json" ] || fail "HOWL_CIRCUITS_DIR holds no keys/manifest.json"
  [ -f "$PROVER_SITE/manifest.json" ] || fail "PROVER_SITE holds no manifest.json"
  [ -f "$RAVEN_HOWL_DIR/sdk/dist/index.js" ] || fail "RAVEN_HOWL_DIR holds no built sdk"
  [ -f "$RAVEN_HOWL_DIR/client-wasm/pkg-web/howl_client_wasm_bg.wasm" ] || fail "RAVEN_HOWL_DIR holds no web wasm"
  for tool in prover wallets wallet-runtime nox-transport relayer; do
    [ -d "../${tool}/dist" ] || fail "packages/${tool} is not built"
  done
  local port
  for port in "$ANVIL_PORT" "$PAGE_PORT" "$RELAYER_PORT" "$RAVEN_PORT" "$DEAD_PORT"; do
    port_free "$port" || fail "port ${port} is taken; set PORT_BASE"
  done
  # Three nodes, each with a port for its peers and two above it for its clients, and the price oracle.
  for port in 0 1 2 10 11 20 21 90; do
    port_free $((MESH_PORT_BASE + port)) || fail "port $((MESH_PORT_BASE + port)) is taken; set MESH_PORT_BASE"
  done
  env -i "${RUN_ENV[@]}" npx hardhat compile >"$WORK/logs/compile.log" 2>&1 ||
    fail "hardhat compile; see $WORK/logs/compile.log"
  sha() { sha256sum "$1" | cut -d' ' -f1; }
  jq -n \
    --arg anvil "$( (cd "$CLEAN" && anvil --version) | head -2 | tr '\n' ' ')" \
    --arg cast "$(cast --version | head -1)" \
    --arg node "$(node --version)" \
    --arg chromium "$("$CHROMIUM" --version 2>/dev/null || echo unknown)" \
    --arg howlNode "$(sha "$HOWL_NODE_BIN")" \
    --arg ravenRev "$(git -C "$RAVEN_HOWL_DIR" rev-parse HEAD 2>/dev/null || echo unknown)" \
    --arg nativeProver "$(sha "$(realpath "$HOWL_CIRCOM_PROVER")")" \
    --arg nox "$(sha "$NOX_BIN_DIR/nox")" --arg noxMesh "$(sha "$NOX_BIN_DIR/nox_paid_mesh_server")" \
    --arg noxVersion "$("$NOX_BIN_DIR/nox" --version 2>/dev/null | head -1 || echo unknown)" \
    --arg noxSdk "$(jq -r '.version' "$NOX_SDK_DIR/packages/nox-client/package.json")" \
    --arg keys "$(sha "$HOWL_CIRCUITS_DIR/keys/manifest.json")" \
    --arg site "$(sha "$PROVER_SITE/manifest.json")" \
    --arg checkout "$(git rev-parse HEAD)" \
    --arg dirty "$(git status --porcelain | wc -l)" \
    '{anvil: $anvil, cast: $cast, node: $node, chromium: $chromium,
      howlNode: {sha256: $howlNode, ravenCommit: $ravenRev},
      nativeProver: {sha256: $nativeProver}, provingKeysManifestSha256: $keys, proverSiteManifestSha256: $site,
      nox: {version: $noxVersion, sha256: $nox, paidMeshServerSha256: $noxMesh, clientPackage: $noxSdk},
      checkout: {commit: $checkout, changedFiles: ($dirty | tonumber)}}' >"$WORK/versions.json"
  cat "$WORK/versions.json"
}

step_fork() {
  local url head back block endpoint="" hash time now code i
  back=$(((STAGE0_DELAY + FORK_MARGIN_SECS) / SEPOLIA_SLOT_SECS))
  for url in $FORK_URLS; do
    head="$(timeout 20 bash -c "cd '$CLEAN' && cast block-number --rpc-url '$url'" 2>/dev/null)" || continue
    block=$((head - back))
    # An endpoint that has pruned the fork block's state fails a run late, with an empty revert.
    if timeout 20 bash -c "cd '$CLEAN' && cast balance 0x0000000000000000000000000000000000000001 --block $block --rpc-url '$url'" >/dev/null 2>&1; then
      endpoint="$url"
      break
    fi
    echo "  ${url} has no state at block ${block}"
  done
  [ -n "$endpoint" ] || fail "no endpoint of FORK_URLS serves state ${back} blocks behind its head"
  put FORK_URL "$endpoint"
  put FORK_BLOCK "$block"
  node -e 'process.stdout.write(require("ethers").Wallet.createRandom().mnemonic.phrase)' >"$WORK/mnemonic"
  chmod 600 "$WORK/mnemonic"
  # --no-storage-caching: nothing of an earlier run is read from the home folder's cache. --steps-tracing: the paid
  # mesh suite reads opcode traces.
  (
    cd "$CLEAN"
    exec anvil --fork-url "$endpoint" --fork-block-number "$block" --port "$ANVIL_PORT" --chain-id "$CHAIN_ID" \
      --hardfork prague --steps-tracing --accounts "$ACCOUNTS" --mnemonic "$(cat "$WORK/mnemonic")" \
      --retries 10 --fork-retry-backoff 1000 --timeout 60000 --no-storage-caching >"$WORK/logs/anvil.log" 2>&1
  ) &
  echo $! >"$WORK/pids/anvil"
  wait_for "anvil" 90 cast chain-id --rpc-url "$RPC"
  [ "$(cast chain-id --rpc-url "$RPC")" = "$CHAIN_ID" ] || fail "the fork's chain id is not ${CHAIN_ID}"
  [ "$(cast block-number --rpc-url "$RPC")" = "$block" ] || fail "the fork does not stand at block ${block}"
  hash="$(cast block "$block" --field hash --rpc-url "$RPC")"
  [ "$hash" = "$(cast block "$block" --field hash --rpc-url "$endpoint")" ] ||
    fail "block ${block} of the fork is not the endpoint's"
  time="$(cast block "$block" --field timestamp --rpc-url "$RPC")"
  now="$(date +%s)"
  [ $((time + STAGE0_DELAY)) -lt "$now" ] || fail "the fork block is too young for the stage-0 delay to end before today"
  put FORK_HASH "$hash"
  put FORK_TIME "$time"
  for i in $(seq 0 $((ACCOUNTS - 1))); do
    code="$(cast code "$(address_at "$i")" --rpc-url "$RPC")"
    [ "$code" = "0x" ] || fail "account ${i} of the fresh mnemonic carries code on Sepolia"
  done
  # EIP-2537: the pairing of the two points at infinity, which the verifiers' precompile answers with 1.
  [ "$(cast call 0x000000000000000000000000000000000000000f "0x$(printf '0%.0s' $(seq 1 768))" --rpc-url "$RPC")" = \
    "0x0000000000000000000000000000000000000000000000000000000000000001" ] ||
    fail "the fork has no BLS12-381 pairing precompile"
  echo "  fork of ${endpoint} at block ${block} (${hash}), $(((now - time) / 3600)) h old, chain id ${CHAIN_ID}, prague"
  echo "  ${ACCOUNTS} accounts of a fresh mnemonic, none with code; pairing precompile answers"
}

key_at() { cast wallet private-key "$(cat "$WORK/mnemonic")" "$1"; }
address_at() { cast wallet address --private-key "$(key_at "$1")"; }

step_safes() {
  local i label name
  jq -n '{owners: []}' >"$WORK/owner-keys.json"
  chmod 600 "$WORK/owner-keys.json"
  # The local rehearsal's roles: 1-5 own the Gov Safe, 6-8 the Guardian Safe, 10-14 the council, 20-22 the freeze Safe.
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
  # No install step: the Safe v1.4.1 contracts are Sepolia's own, and create-safes.ts checks their code.
  hh scripts/gov/create-safes.ts SAFE_OWNERS_FILE="$WORK/safe-owners.json" SAFES_OUT="$WORK/safes.json" |
    tee "$WORK/safes.out"
  if grep -q "WARNING" "$WORK/safes.out"; then fail "create-safes warned"; fi
  for name in gov guardian council freeze; do
    [ "$(cast code "$(jq -r ".${name}.address" "$WORK/safes.json")" --rpc-url "$RPC")" != "0x" ] ||
      fail "the ${name} Safe has no code"
  done
}

step_tokens() {
  hh scripts/rehearse-local-tokens.ts TOKENS_OUT="$WORK/tokens.json"
  hh scripts/fork-run/fee-token.ts FEE_TOKEN_OUT="$WORK/fee-token.json"
  env -i "${RUN_ENV[@]}" "${NATIVE_ENV[@]}" KAGE_PREFLIGHT_OUT="$WORK/kage-preflight.json" \
    npx hardhat run --no-compile --network hardhat scripts/kage-preflight.ts
  [ -f "$WORK/kage-preflight.json" ] || fail "no Kage preflight proof"
}

step_deploy() {
  local give want fee gov guard council freeze caps deposit_caps outflow record
  give=$(jq -r '.give' "$WORK/tokens.json")
  want=$(jq -r '.want' "$WORK/tokens.json")
  fee=$(jq -r '.fee' "$WORK/fee-token.json")
  gov=$(jq -r '.gov.address' "$WORK/safes.json")
  guard=$(jq -r '.guardian.address' "$WORK/safes.json")
  council=$(jq -r '.council.address' "$WORK/safes.json")
  freeze=$(jq -r '.freeze.address' "$WORK/safes.json")
  caps=$(jq -cn --arg g "$give" --arg w "$want" --arg f "$fee" --arg c "$INITIAL_CAP" --arg fc "$FEE_CAP" \
    '{($g): $c, ($w): $c, ($f): $fc}')
  deposit_caps=$(jq -cn --arg g "$give" --arg w "$want" --arg f "$fee" --arg c "$PER_DEPOSIT_CAP" --arg fc "$FEE_CAP" \
    '{($g): $c, ($w): $c, ($f): $fc}')
  outflow=$(jq -cn --arg g "$give" --arg w "$want" --arg f "$fee" --arg l "${OPEN_OUTFLOW},${OPEN_OUTFLOW}" \
    '{($g): $l, ($w): $l, ($f): $l}')
  hh scripts/compliance-ceremony.ts COMPLIANCE_SHARES_DIR="$WORK/compliance-shares" \
    COMPLIANCE_CEREMONY_OUT="$WORK/compliance-ceremony.json" | tee "$WORK/ceremony.out"
  grep -q "Compliance key ceremony complete" "$WORK/ceremony.out" || fail "compliance key ceremony"
  hh scripts/deploy.ts COMPLIANCE_CEREMONY_FILE="$WORK/compliance-ceremony.json" \
    GOV_SAFE="$gov" GUARDIAN_SAFE="$guard" SECURITY_COUNCIL_SAFE="$council" \
    ENTRY_CAPS="$caps" GUARD_OUTFLOW_LIMITS="$outflow" GUARD_PER_DEPOSIT_CAPS="$deposit_caps" \
    GUARD_FREEZE_SAFE="$freeze" GUARD_FREEZE_KEY_ROOT="$FREEZE_KEY_ROOT" \
    KAGE_PREFLIGHT_FILE="$WORK/kage-preflight.json" | tee "$WORK/deploy.out"
  grep -q "DEPLOYMENT COMPLETE" "$WORK/deploy.out" || fail "deploy did not complete"
  grep -q "Local ephemeral deployment; no private backup is required." "$WORK/deploy.out" ||
    fail "deploy did not classify the chain as local"
  if grep -q "\[FAIL\]" "$WORK/deploy.out"; then fail "deploy preflight reported FAIL"; fi
  if grep -q "WARNING" "$WORK/deploy.out"; then fail "deploy warned"; fi
  record="$WORK/deployments/${NETWORK}-latest.json"
  [ -f "$record" ] || fail "no deployment record at $record"
  put RECORD "$record"
  put POOL "$(jq -r '.contracts.darkPool' "$record")"
  put KEYSTORE "$(jq -r '.contracts.keystore' "$record")"
  put DEPLOY_BLOCK "$(jq -r '.meta.startBlock' "$record")"
  [ "$(uint_call "$(jq -r '.governance.timelock' "$record")" "getMinDelay()(uint256)")" = "$STAGE0_DELAY" ] ||
    fail "the Timelock's delay is not the stage-0 delay"
}

step_launch() {
  hh scripts/fork-run/launch.ts DEPLOYMENT_FILE="$RECORD" OWNER_KEYS_FILE="$WORK/owner-keys.json" \
    LAUNCH_OUT="$WORK/launch.json" | tee "$WORK/launch.out"
  grep -q "LAUNCH PASSED" "$WORK/launch.out" || fail "the launch batch"
}

chain_time() { cast block latest --field timestamp --rpc-url "$RPC"; }

step_clock() {
  local now behind drift
  now="$(date +%s)"
  behind=$((now - $(chain_time)))
  [ "$behind" -gt 0 ] || fail "the chain's clock is ${behind#-} s ahead of the wall clock after the launch"
  rpc evm_setNextBlockTimestamp "$now" >/dev/null
  rpc evm_mine >/dev/null
  rpc evm_setIntervalMining 1 >/dev/null
  sleep 5
  drift=$(($(date +%s) - $(chain_time)))
  if [ "$drift" -lt -3 ] || [ "$drift" -gt 3 ]; then fail "the chain's clock is ${drift} s from the wall clock"; fi
  echo "  the chain was ${behind} s behind; now ${drift} s from the wall clock, one block a second"
}

step_verifiers() {
  if [ "$PLANT" = "verifier" ]; then
    # A contract that answers every call with 1, in the withdraw slot.
    local slot
    slot="$(cast call "$POOL" "verifier(uint256)(address)" \
      "$(sed -nE 's/.*CIRCUIT_WITHDRAW = ([0-9]+);.*/\1/p' contracts/libraries/CircuitIds.sol)" --rpc-url "$RPC")"
    rpc anvil_setCode "$slot" 0x600160005260206000f3 >/dev/null
    echo "  PLANT=verifier: ${slot} now answers every proof with true"
  fi
  hh scripts/fork-run/verifiers.ts DEPLOYMENT_FILE="$RECORD" VERIFIERS_OUT="$WORK/verifiers.json"
}

step_raven() {
  local head ready
  mkdir "$WORK/raven-data"
  (
    cd "$CLEAN"
    exec env -i "PATH=${PATH}" "HOME=${HOME}" "HOWL_NODE_RPC_URL=${RPC}" RUST_LOG=warn "$HOWL_NODE_BIN" \
      --data-dir "$WORK/raven-data" --chain-id "$CHAIN_ID" --pool "$POOL" --keystore "$KEYSTORE" \
      --deployment-block "$DEPLOY_BLOCK" --listen "127.0.0.1:${RAVEN_PORT}" --poll-ms 100 \
      >"$WORK/logs/raven-node.log" 2>&1
  ) &
  echo $! >"$WORK/pids/raven"
  raven_at_head 120 || fail "Raven's node is not ready at the head; see $WORK/logs/raven-node.log"
  echo "  Raven's node read the pool from block ${DEPLOY_BLOCK}: $(curl -s "${RAVEN_URL}/howl/v1/ready")"
}

# Whether Raven's node says it is ready within two blocks of the chain's head, tried for $1 seconds.
raven_at_head() {
  local ready block head
  for _ in $(seq 1 "$1"); do
    ready="$(curl -s --max-time 2 "${RAVEN_URL}/howl/v1/ready" || true)"
    block="$(sed -nE 's/^ready block=([0-9]+) head=[0-9]+$/\1/p' <<<"$ready")"
    head="$(cast block-number --rpc-url "$RPC")"
    if [ -n "$block" ] && [ $((head - block)) -le 2 ]; then return 0; fi
    sleep 1
  done
  return 1
}

relayer_info() { curl -s --fail --max-time 5 "${RELAYER_URL}/v1/info"; }

step_relayer() {
  local address
  mkdir "$WORK/relayer-state"
  (
    cd ../relayer
    exec env -i "PATH=${PATH}" "HOME=${HOME}" "RELAYER_RPC_URLS=${RPC}" "RELAYER_POOL=${POOL}" \
      "RELAYER_CHAIN_ID=${CHAIN_ID}" "RELAYER_PORT=${RELAYER_PORT}" "RELAYER_STATE_DIR=${WORK}/relayer-state" \
      RELAYER_MAX_GAS_PRICE_GWEI=100 RELAYER_MAX_ETH_PER_DAY=1 node dist/main.js >"$WORK/logs/relayer-service.log" 2>&1
  ) &
  echo $! >"$WORK/pids/relayer"
  wait_for "the relayer" 60 relayer_info
  address="$(relayer_info | jq -r '.relayer')"
  rpc anvil_setBalance "$address" 0xde0b6b3a7640000 >/dev/null
  [ "$(relayer_info | jq -r '.chainId')" = "$CHAIN_ID" ] || fail "the relayer does not serve chain ${CHAIN_ID}"
  [ "$(relayer_info | jq -r '.pool' | tr 'A-F' 'a-f')" = "$(tr 'A-F' 'a-f' <<<"$POOL")" ] ||
    fail "the relayer does not serve the fork's pool"
  relayer_open() { [ "$(relayer_info | jq -r '.paused')" = "null" ]; }
  wait_for "the relayer's start with money" 60 relayer_open
  put RELAYER_ADDRESS "$address"
  echo "  relayer ${address} on chain ${CHAIN_ID}, funded, not paused"
}

step_mesh() {
  local data="$WORK/mesh" record="$WORK/nox.json" exit_key exit_address pid group=""
  hh scripts/fork-run/nox-stack.ts DEPLOYMENT_FILE="$RECORD" FEE_TOKEN_FILE="$WORK/fee-token.json" \
    NOX_RECORD_OUT="$record"
  read -r exit_key exit_address < <(node -e '
    const wallet = require("ethers").Wallet.createRandom();
    process.stdout.write(`${wallet.privateKey.slice(2)} ${wallet.address}\n`);')
  rpc anvil_setBalance "$exit_address" "$EXIT_BALANCE" >/dev/null
  # The exit's key reaches the mesh through its environment alone and is kept nowhere else.
  (
    cd "$CLEAN"
    export RUST_LOG=info NOX_PAID_MESH_EXIT_PRIVATE_KEY="$exit_key"
    exec setsid "$NOX_BIN_DIR/nox_paid_mesh_server" --nox-binary "$NOX_BIN_DIR/nox" --data-dir "$data" \
      --base-port "$MESH_PORT_BASE" --oracle-port "$ORACLE_PORT" --rpc-url "$RPC" --chain-id "$CHAIN_ID" \
      --registry-address "$(jq -r '.contracts.noxRegistry' "$record")" \
      --entry-point-address "$(jq -r '.contracts.noxEntryPoint' "$record")" \
      --payment-adapter-address "$(jq -r '.contracts.howlPaymentAdapter' "$record")" \
      --reward-pool-address "$(jq -r '.contracts.noxRewardPool' "$record")" \
      --fee-asset-address "$(jq -r '.contracts.stakingToken' "$record")" \
      --fee-asset-price-id mesh-fee --native-asset-price-id ethereum \
      --native-price-e8 "$NATIVE_PRICE_E8" --fee-asset-price-e8 "$FEE_ASSET_PRICE_E8" >"$WORK/logs/mesh-server.log" 2>&1
  ) &
  pid=$!
  for _ in $(seq 1 50); do
    if [ "$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')" = "$pid" ]; then
      group="$pid"
      break
    fi
    sleep 0.1
  done
  if [ -z "$group" ]; then
    kill "$pid" 2>/dev/null || true
    fail "the mesh did not start as the leader of a process group of its own"
  fi
  echo "$group" >"$WORK/pids/mesh.group"
  mesh_wrote() { [ -f "$1" ] || ! kill -0 "$pid" 2>/dev/null; }
  wait_for "the mesh's registration request" 90 mesh_wrote "$data/registration_manifest.json"
  [ -f "$data/registration_manifest.json" ] || fail "the mesh stopped; see $WORK/logs/mesh-server.log"
  hh test/nox/register_paid_mesh.ts REGISTRATION_MANIFEST_PATH="$data/registration_manifest.json" \
    DEPLOYMENT_RECORD_PATH="$record"
  wait_for "the mesh" 90 mesh_wrote "$data/mesh_info.json"
  [ -f "$data/mesh_info.json" ] || fail "the mesh stopped; see $WORK/logs/mesh-server.log"
  if grep -rFq "$exit_key" "$WORK/logs" "$data/registration_manifest.json" "$data/mesh_info.json"; then
    fail "the exit's private key appears in a log or a public file of the mesh"
  fi
  [ "$(uint_call "$(jq -r '.contracts.noxRegistry' "$record")" "relayerCount()(uint256)")" = "3" ] ||
    fail "the registry does not hold three nodes"
  if [ "$PLANT" = "mesh" ]; then
    # The second node, by the port it answers its metrics on; a read that still arrives went around the mesh.
    pid="$(ss -ltnpH "sport = :$((MESH_PORT_BASE + 11))" | sed -nE 's/.*pid=([0-9]+).*/\1/p')"
    [ "$(ps -o pgid= -p "$pid" | tr -d ' ')" = "$group" ] || fail "PLANT=mesh: the middle node was not found"
    kill "$pid"
    echo "  PLANT=mesh: the middle node is stopped"
  fi
  env -i "${RUN_ENV[@]}" "NOX_SDK_DIR=${NOX_SDK_DIR}" "FORK_RUN_RPC=${RPC}" \
    node scripts/fork-run/mesh-check.mjs "$data/mesh_info.json" "$record" "$WORK/mesh.json"
}

# The paid mesh suite's case of a private send, by the start of its title.
PAID_SEND_CASE="a private send the wallet only proved lands"

step_paid_send() {
  if [ ! -f test/nox/NoxMixnetE2E.test.ts ]; then
    echo "this checkout has no test/nox/NoxMixnetE2E.test.ts: its wallet cannot prove a fee withdraw" \
      >"$WORK/not-run/paid-send"
    exit "$NOT_RUN_RC"
  fi
  env -i "${RUN_ENV[@]}" "${NATIVE_ENV[@]}" "NODE_OPTIONS=--import tsx" REQUIRE_NOX_MESH=1 \
    "MESH_INFO_PATH=${WORK}/mesh/mesh_info.json" "DEPLOYMENT_RECORD_PATH=${WORK}/nox.json" \
    "NOX_SDK_DIR=${NOX_SDK_DIR}" NOX_E2E_TIMEOUT_MS=120000 \
    npx hardhat test test/nox/NoxMixnetE2E.test.ts --network "$NETWORK" --no-compile --grep "$PAID_SEND_CASE" |
    tee "$WORK/paid-send.out"
  # A title that matches no case would pass with nothing run.
  grep -Eq "^ +1 passing" "$WORK/paid-send.out" || fail "the suite did not run exactly its private send"
  env -i "${RUN_ENV[@]}" "FORK_RUN_RPC=${RPC}" \
    node scripts/fork-run/paid-send.mjs "$WORK/nox.json" "$WORK/mesh.json" "$WORK/paid-send.json"
}

token_entry() {
  local symbol decimals
  symbol="$(cast call "$1" "symbol()(string)" --rpc-url "$RPC" | tr -d '"')"
  decimals="$(cast call "$1" "decimals()(uint8)" --rpc-url "$RPC")"
  echo "${symbol}:${1}:${decimals}"
}

# drive [VAR=value ...]: the browser's driver on the fork's pool.
drive() {
  local tokens
  tokens="$(token_entry "$(jq -r '.give' "$WORK/tokens.json")"),$(token_entry "$(jq -r '.want' "$WORK/tokens.json")")"
  env -i "${RUN_ENV[@]}" "HOWL_DEPLOYMENT=${RECORD}" "HOWL_LOCAL_RPC=${RPC}" \
    "HOWL_LOCAL_TOKENS=${tokens}" "PROVER_SITE=${PROVER_SITE}" "RAVEN_HOWL_DIR=${RAVEN_HOWL_DIR}" \
    "CHROMIUM=${CHROMIUM}" "FORK_RUN_RPC=${RPC}" "FORK_RUN_RELAYER=${RELAYER_URL}" "FORK_RUN_RAVEN=${RAVEN_URL}" \
    "FORK_RUN_DEAD_URL=http://127.0.0.1:${DEAD_PORT}" "FORK_RUN_PAGE_PORT=${PAGE_PORT}" \
    "FORK_RUN_STEPS=${STEPS}" "PLANT=${PLANT}" "$@" node scripts/fork-run/drive.mjs
}

step_browser() {
  local native=()
  # The native prover is in the driver's reach only when it is planted in the page's place.
  if [ "$PLANT" = "native" ]; then native=("${NATIVE_ENV[@]}"); fi
  drive "FORK_RUN_OUT=${WORK}/browser.json" "${native[@]}"
}

step_restore() {
  drive "FORK_RUN_OUT=${WORK}/restores.json" "FORK_RUN_WALLETS=${WORK}/phrases.json"
}

step_accounting() {
  if [ "$PLANT" = "balance" ]; then
    cast send "$(jq -r '.give' "$WORK/tokens.json")" "mint(address,uint256)" "$POOL" 1 \
      --from "$(address_at 0)" --unlocked --rpc-url "$RPC" >/dev/null
    echo "  PLANT=balance: one unit of the give asset minted to the pool"
  fi
  hh scripts/fork-run/accounting.ts DEPLOYMENT_FILE="$RECORD" TOKENS_FILE="$WORK/tokens.json" \
    FEE_TOKEN_FILE="$WORK/fee-token.json" \
    COMPLIANCE_CEREMONY_FILE="$WORK/compliance-ceremony.json" COMPLIANCE_SHARES_DIR="$WORK/compliance-shares" \
    ACCOUNTING_OUT="$WORK/accounting.json"
}

step_wallets() {
  local give before after
  # The scripted wallets warp the chain and mine their own blocks; the relayer saves roots on a timer and the mesh's
  # exit watches the clock, so both end here.
  kill "$(cat "$WORK/pids/relayer")" 2>/dev/null || true
  stop_group "$(cat "$WORK/pids/mesh.group")"
  rm -f "$WORK/pids/relayer" "$WORK/pids/mesh.group"
  rpc evm_setIntervalMining 0 >/dev/null
  rpc evm_setAutomine true >/dev/null
  # The swap's order passes between the two wallets as the script's own wallets pass it.
  if grep -q "encodeSwapOrder" scripts/rehearse-local-wallets.ts; then
    put KAGE_ORDER "encoded"
  else
    put KAGE_ORDER "passed in the process, as this checkout's rehearsal passes it"
  fi
  give="$(jq -r '.give' "$WORK/tokens.json")"
  before="$(uint_call "$give" "balanceOf(address)(uint256)" "$POOL")"
  hh scripts/rehearse-local-wallets.ts DEPLOYMENT_FILE="$RECORD" OWNER_KEYS_FILE="$WORK/owner-keys.json" \
    TOKENS_FILE="$WORK/tokens.json" WALLETS_OUT="$WORK/wallets.json" PHRASES_OUT="$WORK/phrases.json" | tee "$WORK/wallets.out"
  grep -q "WALLETS PASSED" "$WORK/wallets.out" || fail "the scripted wallets"
  after="$(uint_call "$give" "balanceOf(address)(uint256)" "$POOL")"
  jq -n --arg b "$before" --arg a "$after" '{giveBefore: $b, giveAfter: $a}' >"$WORK/wallets-balance.json"
  raven_at_head 120 || fail "Raven's node did not follow the scripted wallets to the head"
  echo "  Raven's node followed to the head: $(curl -s "${RAVEN_URL}/howl/v1/ready")"
}

step_report() {
  env -i "${RUN_ENV[@]}" "FORK_RUN_RPC=${RPC}" node scripts/fork-run/report.mjs "$WORK" "$OUT_DIR/fork-run.json"
}

run_step tools step_tools
run_step fork step_fork
run_step safes step_safes
run_step tokens step_tokens
run_step deploy step_deploy
run_step launch step_launch
run_step clock step_clock
run_step verifiers step_verifiers
run_step raven step_raven
run_step relayer step_relayer
run_step mesh step_mesh
run_step browser step_browser
run_step paid-send step_paid_send
run_step wallets step_wallets
run_step restore step_restore
run_step accounting step_accounting

run_step report step_report always

echo
echo "  Steps:    $(jq -rs 'map("\(.step) \(.result)") | join(", ")' "$STEPS")"
echo "  Output:   $OUT_DIR/fork-run.json"
echo "  Work dir: $WORK"
if [ -n "$FAILED" ]; then
  echo "FORK RUN FAILED: ${FAILED}"
  exit 1
fi
if [ "${#NOT_RUN[@]}" -gt 0 ]; then
  echo "FORK RUN PASSED WITHOUT: ${NOT_RUN[*]}"
  exit 0
fi
echo "FORK RUN PASSED"
