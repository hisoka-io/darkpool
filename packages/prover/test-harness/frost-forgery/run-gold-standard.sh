#!/usr/bin/env bash
# The ablated check proves with native bb a group spend authorisation made with no share: the forger's own z and e,
# and R = z*G - e*AK. The production check recomputes e from R and refuses the same pair (nargo tests).
set -euo pipefail
cd "$(dirname "$0")"
../run-ablated-proofs.sh frost_forgery forged
echo "frost: a share-free forged signature gives a VERIFYING proof (ablated check)"
