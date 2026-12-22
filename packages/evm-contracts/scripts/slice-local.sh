#!/usr/bin/env bash
# One payment end to end on a fresh local anvil chain, with real proofs and the generated verifiers: deploy, shield,
# send, scan, withdraw, compliance opening, totals (scripts/slice-local.ts).
#
# Usage: scripts/slice-local.sh [--break amount|root|nullifier|replay]
#   --break  change that word of an honest withdraw, or send the withdraw twice; the pool must revert
# Env: SLICE_PORT (default 19200), NODE_BIN_DIR (a Node 20-22 bin directory, put first on PATH)
# Last line and exit code: SLICE PASS 0 (never with --break); SLICE FAIL 1 (the pool reverted the withdraw broken as
# asked, with the expected error); otherwise SLICE ERROR: 2 usage or toolchain, 3 a failed step, an unexpected revert or
# a verdict on something not asked for, 4 the pool took a changed statement.
set -euo pipefail

die() { echo "SLICE ERROR: $*" >&2; exit 2; }

BREAK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --break) BREAK="${2:-}"; shift; [ $# -eq 0 ] || shift
      case "$BREAK" in amount|root|nullifier|replay) ;; *) die "--break takes amount, root, nullifier or replay" ;; esac ;;
    *) die "unknown argument '$1'; usage: slice-local.sh [--break amount|root|nullifier|replay]" ;;
  esac
done

cd "$(dirname "$0")/.."
PORT="${SLICE_PORT:-19200}"
CHAIN_ID=31337
ANVIL_VERSION="1.3.2"
RPC="http://127.0.0.1:${PORT}"
[ -z "${NODE_BIN_DIR:-}" ] || export PATH="${NODE_BIN_DIR}:${PATH}"
for tool in anvil cast node npx; do
  command -v "$tool" >/dev/null || die "$tool not found on PATH"
done
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
{ [ "$NODE_MAJOR" -ge 20 ] && [ "$NODE_MAJOR" -le 22 ]; } ||
  die "Node $(node --version) is outside the package engines (>=20 <23); set NODE_BIN_DIR"
anvil --version | grep -qF "anvil Version: ${ANVIL_VERSION}-" || die "anvil is not the pinned ${ANVIL_VERSION}"
if (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null; then die "port ${PORT} is taken; set SLICE_PORT"; fi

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

# The BLS12-381 precompiles the verifiers call exist from Prague on.
anvil --port "$PORT" --chain-id "$CHAIN_ID" --hardfork prague >"$WORK/anvil.log" 2>&1 &
ANVIL_PID=$!
for _ in $(seq 1 60); do
  cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
  kill -0 "$ANVIL_PID" 2>/dev/null || { cat "$WORK/anvil.log" >&2; die "anvil exited"; }
  sleep 1
done
[ "$(cast chain-id --rpc-url "$RPC")" = "$CHAIN_ID" ] || die "the chain on ${RPC} is not ${CHAIN_ID}"

RUN_ENV=(
  "PATH=${PATH}" "HOME=${HOME}" "TMPDIR=${TMPDIR:-/tmp}"
  SKIP_DOTENV=1 "LOCALHOST_RPC_URL=${RPC}" "SLICE_BREAK=${BREAK}"
)
env -i "${RUN_ENV[@]}" npx hardhat compile >"$WORK/compile.log" 2>&1 ||
  { cat "$WORK/compile.log" >&2; die "hardhat compile"; }

rc=0
env -i "${RUN_ENV[@]}" npx hardhat run --no-compile --network localhost scripts/slice-local.ts 2>&1 |
  tee "$WORK/slice.log" || rc=$?
last=$(tail -n 1 "$WORK/slice.log")
# Hardhat exits 1 on its own failures too, so 0 and 1 count only with the final line of the mode asked for.
case "${BREAK:-honest}:$rc:$last" in
  honest:0:"SLICE PASS") exit 0 ;;
  "$BREAK":1:"SLICE FAIL (${BREAK}: "*) exit 1 ;;
  *:3:"SLICE ERROR"*|*:4:"SLICE ERROR"*) exit "$rc" ;;
  *) echo "SLICE ERROR: the run ended with code ${rc} and '${last}', not the verdict of ${BREAK:-an honest run}" >&2; exit 3 ;;
esac
