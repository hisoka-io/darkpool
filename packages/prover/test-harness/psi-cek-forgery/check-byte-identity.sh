#!/usr/bin/env bash
# Anti-drift: main.nr's mint checks are the production mint checks minus the psi binding, and nothing else.
set -euo pipefail
cd "$(dirname "$0")"
../check-ablation.sh ../../../circuits/shared/src/mint.nr mint_checks \
  src/main.nr mint_checks_without_psi_binding expected-ablation.diff
