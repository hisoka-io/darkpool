#!/usr/bin/env bash
# Fresh-deploy rehearsal on a local anvil chain: the Safes, the compliance ceremony, deploy.ts and every user and
# emergency flow with real proofs (packages/evm-contracts/scripts/rehearse-local.sh). The flow check count is pinned,
# so a dropped or bypassed check fails the step.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

command -v jq >/dev/null || ci_fail "jq not found on PATH; the rehearsal writes and reads JSON with it"
cd "$REPO_ROOT"
# An ephemeral port, so a parallel local mirror never collides with another anvil.
port="$(node -e 'const s = require("net").createServer(); s.listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close(); });')"
[[ "$port" =~ ^[0-9]+$ ]] || ci_fail "could not reserve a local port for anvil (got '$port')"
out="$CI_TMP/rehearsal"
ci_run bash packages/evm-contracts/scripts/rehearse-local.sh "$port" "$out"
ci_require_success "local deploy rehearsal"
passed="$(ci_count '^REHEARSAL PASSED$')"
[ "$passed" -eq 1 ] || ci_fail "the rehearsal exited 0 and printed 'REHEARSAL PASSED' $passed times, want exactly 1"
[ -f "$out/rehearsal.json" ] || ci_fail "the rehearsal wrote no $out/rehearsal.json"
checks="$(jq -r '.flowChecks' "$out/rehearsal.json")" || ci_fail "$out/rehearsal.json is not valid JSON; the rehearsal did not finish writing its report"
[ "$checks" = "$REHEARSAL_FLOW_CHECKS" ] \
  || ci_fail "the rehearsal ran ${checks} flow checks, pinned ${REHEARSAL_FLOW_CHECKS}; update REHEARSAL_FLOW_CHECKS in scripts/ci/lib/test-counts.sh in the same reviewed change."
echo "evm-rehearsal: $checks flow checks, matches its pin"
