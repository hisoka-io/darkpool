#!/usr/bin/env bash
# Rebuild the transfer ACIR, extract it to Lean, check the solved witness, build every proof, audit the axioms
# and require every Neg/ control to fail. Expects nargo 1.0.0, noir-inspector 1.0.0 and lean 4.33.1 on PATH.
#   check.sh [--src <transfer src dir>]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
circuits=$(cd "$here/../.." && pwd)
src=$circuits/standard/transfer/src
while [ $# -gt 0 ]; do
  case $1 in
    --src) src=$(cd "$2" && pwd); shift 2 ;;
    *) echo "check.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done

nargo --version | grep -q '^nargo version = 1.0.0$' || { echo "check.sh: nargo 1.0.0 required" >&2; exit 1; }
lean --version | grep -q 'version 4.33.1' || { echo "check.sh: lean 4.33.1 required" >&2; exit 1; }

# Outside the circuits tree: nargo resolves the enclosing workspace and would run its own transfer member.
pkg=$(mktemp -d -t howl-lean-transfer-XXXXXX)
trap 'rm -rf "$pkg"' EXIT
mkdir -p "$pkg/src" "$here/build"
cp "$src"/*.nr "$pkg/src/"
cp "$here/fixtures/transfer.Prover.toml" "$pkg/Prover.toml"
cat > "$pkg/Nargo.toml" <<EOF
[package]
name = "transfer"
type = "bin"

[dependencies]
shared = { path = "$circuits/shared" }
ecdh = { path = "$circuits/vendor/ecdh" }
EOF
(cd "$pkg" && nargo compile --silence-warnings && nargo execute --silence-warnings witness)
cp "$pkg/target/transfer.json" "$here/build/transfer.json"
noir-inspector print-acir "$pkg/target/transfer.json" > "$here/build/transfer.acir"

python3 "$here/scripts/acir2lean.py" "$here/build/transfer.acir" "$pkg/target/transfer.json" \
  "$here/HowlLean/Acir/Transfer" Transfer --witness "$pkg/target/witness.gz" | tee "$here/build/extract.json"

if grep -rnE '\b(sorry|admit|native_decide|axiom|extern|implemented_by|unsafe|opaque|skipKernelTC)\b' \
    "$here/HowlLean" "$here/Neg" --include="*.lean" | grep -v '/Data/' ; then
  echo "check.sh: forbidden keyword in a hand-written Lean file" >&2; exit 1
fi

(cd "$here" && LEAN_NUM_THREADS=${LEAN_NUM_THREADS:-4} lake build)

if ! census=$(cd "$here" && lake env lean "$here/scripts/Census.lean" 2>&1); then
  echo "$census" >&2; echo "check.sh: census did not compile" >&2; exit 1
fi
echo "$census"
if echo "$census" | grep -E "depends on axioms" | grep -vE "\[(propext|Quot\.sound|Classical\.choice)(, (propext|Quot\.sound|Classical\.choice))*\]$"; then
  echo "check.sh: a theorem depends on an axiom outside propext, Quot.sound, Classical.choice" >&2; exit 1
fi
if echo "$census" | grep -qE "sorryAx|error"; then echo "check.sh: census failed" >&2; exit 1; fi

for neg in "$here"/Neg/*.lean; do
  expect=$(sed -n 's/^-- expect: //p' "$neg")
  [ -n "$expect" ] || { echo "check.sh: $neg has no '-- expect:' line" >&2; exit 1; }
  if out=$(cd "$here" && lake env lean "$neg" 2>&1); then
    echo "check.sh: negative control compiled: $neg" >&2; exit 1
  fi
  echo "$out" | grep -qF "$expect" || { echo "check.sh: $neg failed for another reason:" >&2; echo "$out" >&2; exit 1; }
  echo "NEG OK $(basename "$neg"): $expect"
done
echo "LEAN CHECK PASS"
