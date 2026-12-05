#!/usr/bin/env bash
# The ablated fold proves leaf 1 twice with native bb: at its index and at 2^32 + 1. Both proofs verify with one root
# and two different nullifiers, which is the double spend the production fold's index binding refuses.
set -euo pipefail
cd "$(dirname "$0")"
../run-ablated-proofs.sh leaf_index_forgery honest forged
root() { head -c 32 "target/$1/public_inputs" | od -An -tx1 | tr -d ' \n'; }
nf() { tail -c +33 "target/$1/public_inputs" | head -c 32 | od -An -tx1 | tr -d ' \n'; }
[ "$(root honest)" = "$(root forged)" ] || { echo "FAIL: the forged index proved a different root"; exit 1; }
[ "$(nf honest)" != "$(nf forged)" ] || { echo "FAIL: the forged index gave the same nullifier"; exit 1; }
echo "leaf-index: two VERIFYING proofs of one leaf under one root with two nullifiers (ablated fold)"
