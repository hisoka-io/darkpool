#!/usr/bin/env bash
# Anti-drift guard shared by the source-mirroring harnesses:
#   check-ablation.sh <production .nr> <production fn> <harness .nr> <harness fn> <expected diff>
# The harness's ablated function must equal the production function except for exactly the lines in the expected
# diff (the one guard the harness removes). A production edit the harness does not mirror fails here, so the harness
# never tests code that no longer ships.
set -euo pipefail

# Prints the function with its signature joined onto one line (no `pub`, no trailing comma), so formatting and
# visibility never count as drift; the body is compared line by line.
extract() {
  awk -v fn="$2" '
    $0 ~ ("fn " fn "[<(]") { sig = 1; buf = "" }
    sig {
      line = $0; sub(/^[ \t]+/, "", line); buf = buf (buf == "" ? "" : " ") line
      if (line ~ /\{$/) {
        sub(/^pub /, "", buf); gsub(/\( /, "(", buf); gsub(/, \)/, ")", buf); gsub(/,\)/, ")", buf)
        print buf; sig = 0; on = 1
      }
      next
    }
    on { print } on && /^}$/ { exit }
  ' "$1"
}

prod="$(extract "$1" "$2")"
abl="$(extract "$3" "$4" | sed "s/fn $4\([<(]\)/fn $2\1/")"
[ -n "$prod" ] || { echo "FAIL: no fn $2 in $1"; exit 1; }
[ -n "$abl" ] || { echo "FAIL: no fn $4 in $3"; exit 1; }
got="$(diff <(printf '%s\n' "$prod") <(printf '%s\n' "$abl") || true)"
if ! diff <(printf '%s\n' "$got") "$5"; then
  echo "FAIL: $4 differs from $2 by more or less than the recorded ablation ($5)"
  exit 1
fi
echo "OK: $4 is $2 with exactly the recorded ablation"
