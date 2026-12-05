#!/usr/bin/env bash
# The ablated mint proves with native bb both the honest note and the note whose psi is keyed to a second ephemeral,
# under the same published eph_x: the forged note is a real verifying mint the compliance key cannot trace.
set -euo pipefail
cd "$(dirname "$0")"
../run-ablated-proofs.sh psi_cek_forgery honest forged
word() { tail -c +$((32 * $2 + 1)) "target/$1/public_inputs" | head -c 32 | od -An -tx1 | tr -d ' \n'; }
[ "$(word honest 1)" = "$(word forged 1)" ] || { echo "FAIL: the forged mint published another eph_x"; exit 1; }
[ "$(word honest 0)" != "$(word forged 0)" ] || { echo "FAIL: the forged psi left the leaf unchanged"; exit 1; }
echo "psi-cek: honest and forged mints both VERIFYING proof under one eph_x (ablated mint)"
