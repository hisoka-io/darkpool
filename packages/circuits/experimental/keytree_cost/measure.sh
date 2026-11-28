#!/usr/bin/env bash
# Prices the key tree's in-circuit pieces with `bb gates`: one per-payment tag (marginal of two over one) and the
# leaf-keyed keystream against the plain one. Usage: measure.sh <out_dir>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "${1:?usage: measure.sh <out_dir>}" && cd "$1" && pwd)
bb=${BB:-bb}
stage=$(mktemp -d "${TMPDIR:-/tmp}/nargo-isolated.XXXXXX")
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/experimental"
cp -r "$here/../keytree_parity" "$here" "$stage/experimental/"
(cd "$stage/experimental/keytree_cost" && nargo compile --workspace --force)
: > "$out/gates.tsv"
for c in tag_x1 tag_x2 stream_plain stream_leaf_keyed; do
  gates=$("$bb" gates -b "$stage/experimental/keytree_cost/target/$c.json" -t evm | tr -d ' \n' \
    | grep -oE '"circuit_size":[0-9]+' | head -1 | cut -d: -f2)
  printf '%s\t%s\n' "$c" "$gates" | tee -a "$out/gates.tsv"
done
