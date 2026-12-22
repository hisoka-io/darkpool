#!/usr/bin/env bash
# The circom circuits of packages/circuits-circom: every circuit of circuits.json compiled with the pinned circom
# under its constraint ceiling, the package's typecheck and lint, then its witness suites at the count pinned in
# lib/test-counts.sh. Needs three programs: circom 2.2.3 (CIRCOM), the prover built from packages/circuits-circom/prover
# (HOWL_CIRCOM_PROVER) and foundry's cast (CAST, default on PATH); the first two default to
# packages/circuits-circom/.tools. The suites make throwaway keys for a toy circuit with the last two. No key of the
# manifest is read; the manifest and the verifiers are checked by scripts/check-vk-identity.sh.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

pkg="$REPO_ROOT/packages/circuits-circom"
circom="${CIRCOM:-$pkg/.tools/circom}"
[ -x "$circom" ] || ci_fail "circom not found at $circom; set CIRCOM to a circom 2.2.3 binary"
prover="${HOWL_CIRCOM_PROVER:-$pkg/.tools/howl-circom-prover}"
[ -x "$prover" ] || ci_fail "no prover binary at $prover; build packages/circuits-circom/prover or set HOWL_CIRCOM_PROVER"
command -v "${CAST:-cast}" >/dev/null || ci_fail "foundry's cast not found; install foundry or set CAST"
export CIRCOM="$circom" HOWL_CIRCOM_PROVER="$prover"

cd "$pkg"
ci_run node scripts/build.mjs
ci_require_success "circuit build (packages/circuits-circom)"
listed="$(jq -er '.circuits | length' circuits.json)" || ci_fail "packages/circuits-circom/circuits.json lists no circuits"
built="$(ci_count ' ok$')"
[ "$built" -eq "$listed" ] || ci_fail "the build reported $built circuits ok, circuits.json lists $listed"

ci_run pnpm run typecheck
ci_require_success "circuits-circom typecheck"
ci_run pnpm run lint
ci_require_success "circuits-circom lint"

cd "$REPO_ROOT"
bash scripts/ci/test-package.sh circuits-circom
echo "circom-suite: $listed circuits built under their ceilings, witness suites at their pin"
