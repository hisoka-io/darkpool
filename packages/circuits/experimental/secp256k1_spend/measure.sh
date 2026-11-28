#!/usr/bin/env bash
# Prices a secp256k1 ECDSA spend path with `bb gates` and the LOG_N of the generated verifier.
# Usage: measure.sh <out_dir>   (nargo and bb on PATH, or BB=/path/to/bb)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
circuits=$(cd "$here/../.." && pwd)
out=$(mkdir -p "${1:?usage: measure.sh <out_dir>}" && cd "$1" && pwd)
bb=${BB:-bb}
nargo --version | head -1
"$bb" --version
"$here/../run-isolated.sh" secp256k1_spend nargo compile --workspace --force
(cd "$circuits" && nargo compile --force --package transfer)
measure() {
  local name=$1 artifact=$2
  local gates vkdir logn
  gates=$("$bb" gates -b "$artifact" -t evm | tr -d ' \n' | grep -oE '"circuit_size":[0-9]+' | head -1 | cut -d: -f2)
  vkdir=$(mktemp -d)
  "$bb" write_vk -b "$artifact" -o "$vkdir" -t evm >/dev/null 2>&1
  "$bb" write_solidity_verifier -k "$vkdir/vk" -o "$vkdir/Verifier.sol" -t evm >/dev/null 2>&1
  logn=$(grep -oE 'LOG_N = [0-9]+' "$vkdir/Verifier.sol" | head -1 | grep -oE '[0-9]+$')
  rm -rf "$vkdir"
  printf '%s\t%s\t%s\n' "$name" "$gates" "$logn" | tee -a "$out/gates.tsv"
}
: > "$out/gates.tsv"
for c in ecdsa_k1_x1 ecdsa_k1_x2 transfer_ecdsa; do
  measure "$c" "$here/target/$c.json"
done
measure transfer "$circuits/target/transfer.json"
