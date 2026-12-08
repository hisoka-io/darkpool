#!/usr/bin/env bash
# Fails when a bb-generated verifier reads the pairing precompile's result without checking its return data. The bare
# form `and(pairing_success, mload(0x00))` accepts a proof whenever 0x08 has no code and the input word left at 0x00
# is odd; the checked form requires 32 bytes of return data equal to 1. Every tracked Solidity file that runs the
# pairing check must carry exactly one checked form and no bare form, the committed verifier set must be complete,
# and the rewrite the generator applies must still write the checked form.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

cd "$REPO_ROOT"
REWRITE=packages/prover/scripts/pairing-check.js
VERIFIERS_DIR=packages/evm-contracts/contracts/verifiers
CHECKED='if iszero(and(and(pairing_success, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))) {'
BARE='and(pairing_success, mload(0x00))'
PAIRING_CALL='staticcall(gas(), 8, 0x00, 0x180, 0x00, 0x20)'

grep -qF "$CHECKED" "$REWRITE" \
  || ci_fail "$REWRITE no longer writes the checked pairing form '$CHECKED'; restore the rewrite before regenerating verifiers."

mapfile -t files < <(git ls-files -- '*.sol' | xargs -r grep -lF -e 'pairing_success' -e "$PAIRING_CALL" || true)
mapfile -t expected < <(git ls-files -- "$VERIFIERS_DIR/*Verifier.sol")
[ "${#expected[@]}" -gt 0 ] || ci_fail "no committed verifiers under $VERIFIERS_DIR"

bad=0
for f in "${expected[@]}"; do
  printf '%s\n' "${files[@]}" | grep -qxF "$f" || { echo "missing pairing check: $f" >&2; bad=1; }
done
for f in "${files[@]}"; do
  bare=$(grep -cF "$BARE" "$f" || true)
  checked=$(grep -cF "$CHECKED" "$f" || true)
  if [ "$bare" -ne 0 ] || [ "$checked" -ne 1 ]; then
    echo "fail-open pairing check: $f (bare $bare, checked $checked, want bare 0 and checked 1)" >&2
    bad=1
  fi
done
[ "$bad" -eq 0 ] || ci_fail "regenerate with node packages/prover/scripts/generate_verifier.js (native bb) so every verifier carries the checked pairing form."
echo "verifier-fail-closed: ${#files[@]} verifiers carry the checked pairing form"
