#!/usr/bin/env bash
# The browser prover end to end on a fresh local anvil chain: deploys the pool on its generated verifiers
# (scripts/browser-check/deploy.ts), then runs scripts/browser-check/check.mjs, which proves in headless Chromium with
# 8 threads and with 1 and sends every proof to the chain.
#
# Usage: scripts/browser-check/run.sh <site dir> <results.json>
#   <site dir>  the folder packages/prover/scripts/browser-site.mjs wrote
# Env:
#   CHROMIUM          a Chromium binary, for example ~/.cache/ms-playwright/chromium-<revision>/chrome-linux64/chrome
#   PLAYWRIGHT_CORE   the folder of the playwright-core package
#   BROWSER_CHECK_RPC an anvil started with --hardfork prague that this run may use; one is started on
#                     BROWSER_CHECK_PORT (default 19220) when unset
#   BROWSER_CHECK_PAGE_PORT  the port the page is served on (default 19230); both ports lie in 19220 to 19259
#   NODE_BIN_DIR      a Node 20-22 bin directory, put first on PATH
#   HOWL_CIRCUITS_DIR, HOWL_CIRCOM_PROVER  passed on to the native prover, which proves the pool's compliance key
# Needs the proving keys and the native prover like scripts/slice-local.sh. Last line: BROWSER CHECK PASS, or the
# first check that failed.
set -euo pipefail

usage="usage: browser-check/run.sh <site dir> <results.json>"
SITE=$(realpath "${1:?$usage}")
OUT=$(realpath -m "${2:?$usage}")
: "${CHROMIUM:?}" "${PLAYWRIGHT_CORE:?}"
cd "$(dirname "$0")/../.."
[ -z "${NODE_BIN_DIR:-}" ] || export PATH="${NODE_BIN_DIR}:${PATH}"
ANVIL_VERSION="1.3.2"
CHAIN_ID=31337
WORK=$(mktemp -d)
ANVIL_PID=""
cleanup() {
  if [ -n "$ANVIL_PID" ]; then
    kill "$ANVIL_PID" 2>/dev/null || true
    wait "$ANVIL_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

RPC="${BROWSER_CHECK_RPC:-}"
if [ -z "$RPC" ]; then
  PORT="${BROWSER_CHECK_PORT:-19220}"
  RPC="http://127.0.0.1:${PORT}"
  anvil --version | grep -qF "anvil Version: ${ANVIL_VERSION}-" ||
    { echo "anvil is not the pinned ${ANVIL_VERSION}" >&2; exit 2; }
  if (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null; then
    echo "port ${PORT} is taken; set BROWSER_CHECK_PORT" >&2
    exit 2
  fi
  # Started in an empty folder; the BLS12-381 precompiles the verifiers call exist from Prague on.
  (cd "$WORK" && exec anvil --port "$PORT" --chain-id "$CHAIN_ID" --hardfork prague >"$WORK/anvil.log" 2>&1) &
  ANVIL_PID=$!
fi
for _ in $(seq 1 60); do
  cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
  sleep 1
done
[ "$(cast chain-id --rpc-url "$RPC")" = "$CHAIN_ID" ] ||
  { echo "the chain on ${RPC} is not ${CHAIN_ID}" >&2; exit 2; }

RUN_ENV=("PATH=${PATH}" "HOME=${HOME}" "TMPDIR=${TMPDIR:-/tmp}" SKIP_DOTENV=1 "LOCALHOST_RPC_URL=${RPC}"
  "BROWSER_CHECK_POOL=${WORK}/pool.json")
for var in HOWL_CIRCUITS_DIR HOWL_CIRCOM_PROVER; do
  if [ -n "${!var:-}" ]; then RUN_ENV+=("${var}=${!var}"); fi
done
env -i "${RUN_ENV[@]}" npx hardhat compile >"$WORK/compile.log" 2>&1 ||
  { cat "$WORK/compile.log" >&2; exit 3; }
env -i "${RUN_ENV[@]}" npx hardhat run --no-compile --network localhost scripts/browser-check/deploy.ts
node scripts/browser-check/check.mjs --site "$SITE" --rpc "$RPC" --pool "$WORK/pool.json" \
  --port "${BROWSER_CHECK_PAGE_PORT:-19230}" --out "$OUT"
