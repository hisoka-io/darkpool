#!/usr/bin/env bash
# Fresh-deploy rehearsal on a local anvil chain: the Safes, the compliance ceremony, deploy.ts and every user and
# emergency flow with real proofs, then wallets restored from their phrases (packages/evm-contracts/scripts/rehearse-local.sh).
# The check counts are pinned, so a dropped or bypassed check fails the step.
# Runs where the proving keys of packages/circuits-circom/keys/manifest.json and the prover binary are present; they
# are not in git, so a hosted runner needs them provisioned first.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

command -v jq >/dev/null || ci_fail "jq not found on PATH; the rehearsal writes and reads JSON with it"
cd "$REPO_ROOT"
# Ephemeral ports, so parallel local runs never collide: the rehearsal chain, and the second anvil whose public chain
# id a default deploy run must refuse.
free_port() { node -e 'const s = require("net").createServer(); s.listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close(); });'; }
port="$(free_port)"
refusal_port="$(free_port)"
[[ "$port" =~ ^[0-9]+$ ]] || ci_fail "could not reserve a local port for anvil (got '$port')"
[[ "$refusal_port" =~ ^[0-9]+$ && "$refusal_port" != "$port" ]] \
  || ci_fail "could not reserve a second local port for the refusal anvil (got '$refusal_port')"
out="$CI_TMP/rehearsal"
ci_run env REFUSAL_PORT="$refusal_port" \
  bash packages/evm-contracts/scripts/rehearse-local.sh "$port" "$out"
if [ "$CI_RC" -ne 0 ]; then
  # The compile and anvil output go only to files under $CI_TMP, which is removed on exit; the other stages stream.
  # anvil.log opens with the development keys, so only its error lines are shown.
  for log in "$out"/work-*/compile.log; do
    [ -f "$log" ] && { echo "--- last 60 lines of $log"; tail -n 60 "$log"; }
  done
  for log in "$out"/work-*/anvil.log; do
    [ -f "$log" ] && { echo "--- error lines of $log"; grep -iE 'error|panic|fatal' "$log" | tail -n 30 || true; }
  done
fi
ci_require_success "local deploy rehearsal"
passed="$(ci_count '^REHEARSAL PASSED$')"
[ "$passed" -eq 1 ] || ci_fail "the rehearsal exited 0 and printed 'REHEARSAL PASSED' $passed times, want exactly 1"
[ -f "$out/rehearsal.json" ] || ci_fail "the rehearsal wrote no $out/rehearsal.json"
report() { jq -er --arg key "$1" '.[$key]' "$out/rehearsal.json"; }
flows="$(report flowChecks)" || ci_fail "$out/rehearsal.json holds no flowChecks; the rehearsal did not finish writing its report"
wallets="$(report walletChecks)" || ci_fail "$out/rehearsal.json holds no walletChecks; the rehearsal did not finish writing its report"
[ "$flows" = "$REHEARSAL_FLOW_CHECKS" ] \
  || ci_fail "the rehearsal ran ${flows} flow checks, pinned ${REHEARSAL_FLOW_CHECKS}; update REHEARSAL_FLOW_CHECKS in scripts/ci/lib/test-counts.sh in the same reviewed change."
[ "$wallets" = "$REHEARSAL_WALLET_CHECKS" ] \
  || ci_fail "the rehearsal ran ${wallets} wallet checks, pinned ${REHEARSAL_WALLET_CHECKS}; update REHEARSAL_WALLET_CHECKS in scripts/ci/lib/test-counts.sh in the same reviewed change."
echo "evm-rehearsal: $flows flow checks and $wallets wallet checks, matching their pins"
