#!/usr/bin/env bash
# Anti-drift: main.nr's check is the production signature check with the challenge supplied, and nothing else.
set -euo pipefail
cd "$(dirname "$0")"
../check-ablation.sh ../../../circuits/shared/src/grumpkin.nr assert_schnorr \
  src/main.nr assert_schnorr_with_free_challenge expected-ablation.diff
