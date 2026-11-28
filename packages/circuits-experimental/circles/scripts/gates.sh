#!/usr/bin/env bash
# Compile every crate in this workspace plus the production transfer, then print bb gates and log2 size for each.
# Needs nargo and bb on PATH (bb also via BB_NATIVE_PATH).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
prod="$here/../../circuits"
bb="${BB_NATIVE_PATH:-bb}"
(cd "$here" && nargo compile --workspace)
(cd "$prod" && nargo compile --package transfer)
report() {
  local name="$1" json="$2" gates
  gates="$("$bb" gates -b "$json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["functions"][0]["circuit_size"])')"
  python3 -c "import math,sys; g=int(sys.argv[2]); print(f'{sys.argv[1]:<16} gates={g:>9,}  log_n={math.ceil(math.log2(g))}')" "$name" "$gates"
}
report transfer "$prod/target/transfer.json"
for c in policy_members policy_payroll policy_heavy recursion_only circle_transfer policy_transfer reserves; do
  report "$c" "$here/target/$c.json"
done
