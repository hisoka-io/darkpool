#!/usr/bin/env bash
# Anti-drift guard: the probe's compiled ACIR must equal expected-acir.txt, which is one two-term MULTI_SCALAR_MUL
# over the raw limb and base parameters and nothing else. Any added opcode could refuse the forgeries itself, so the
# probe would stop testing barretenberg's constraints; a deliberate change re-reviews and re-blesses the file.
set -euo pipefail
cd "$(dirname "$0")"

acir="$(nargo compile --print-acir 2>&1)" || { echo "FAIL: nargo compile failed"; echo "$acir"; exit 1; }
main_fn="$(awk '/^func 0$/ {on = 1} on && /^$/ {exit} on {print}' <<< "$acir")"
[ -n "$main_fn" ] || { echo "FAIL: no 'func 0' in the printed ACIR"; echo "$acir"; exit 1; }
if ! diff <(cat expected-acir.txt) <(printf '%s\n' "$main_fn"); then
  echo "FAIL: the probe's ACIR drifted from expected-acir.txt (< expected, > compiled)"
  exit 1
fi
echo "OK: the probe is one MULTI_SCALAR_MUL over its raw limbs, constrained by nothing else"
