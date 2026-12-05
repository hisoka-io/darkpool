#!/usr/bin/env bash
# Anti-drift: main.nr's fold is the production fold minus the index binding, and nothing else.
set -euo pipefail
cd "$(dirname "$0")"
../check-ablation.sh ../../../circuits/shared/src/lib.nr lean_imt_inclusion_proof \
  src/main.nr inclusion_without_index_binding expected-ablation.diff
