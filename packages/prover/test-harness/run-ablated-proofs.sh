#!/usr/bin/env bash
# Native-bb accept path shared by the source-mirroring harnesses, run from a harness directory:
#   ../run-ablated-proofs.sh <package name> <witness name>...
# Each Prover-<name>.toml is executed against the ablated main, proved and verified with native bb, so the forgery
# the tests describe is a real verifying proof and not an interpreter artefact. Public inputs land in
# target/<name>/public_inputs for the caller's own assertions.
set -euo pipefail

BB="${BB_NATIVE_PATH:-$HOME/.bb/bb}"
[ -x "$BB" ] || { echo "native bb not found at $BB"; exit 1; }
pkg=$1
shift

# Wiped rather than overwritten: a stale proof left by an earlier run could otherwise satisfy `bb verify`.
rm -rf target
nargo compile
circuit="target/$pkg.json"
[ -s "$circuit" ] || { echo "FAIL: nargo compile did not emit $circuit"; exit 1; }
"$BB" write_vk -b "$circuit" -o target
[ -s target/vk ] || { echo "FAIL: bb write_vk did not emit a verification key"; exit 1; }

for name in "$@"; do
  nargo execute --prover-name "Prover-$name" "$name"
  out="target/$name"
  mkdir -p "$out"
  "$BB" prove -b "$circuit" -w "target/$name.gz" -o "$out"
  [ -s "$out/proof" ] && [ -s "$out/public_inputs" ] || { echo "FAIL: bb prove emitted no proof for $name"; exit 1; }
  "$BB" verify -k target/vk -p "$out/proof" -i "$out/public_inputs"
  echo "$name: VERIFYING proof"
done
