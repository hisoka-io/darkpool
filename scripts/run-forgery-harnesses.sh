#!/usr/bin/env bash
# The OUTCOME of each step is asserted, not just its exit code. Step 3's real proof must VERIFY, which is what
# makes step 2's rejects load-bearing rather than vacuous. This runner is the only place all three accept paths
# are exercised. --reject-only runs steps 1 and 2 (anti-drift and the reject battery) without native bb.
set -uo pipefail

REJECT_ONLY=0
case "${1:-}" in
  "") ;;
  --reject-only) REJECT_ONLY=1 ;;
  *) echo "usage: run-forgery-harnesses.sh [--reject-only]"; exit 2 ;;
esac

# Assertions read their haystack from a here-string, never `echo ... | grep -q`. Under pipefail, `grep -q`
# exits on the first match, `echo` dies of SIGPIPE, and pipefail promotes 141 to the pipeline status -- so a
# PRESENT pattern reported FAILURE roughly one run in three. A mandatory gate that cries wolf gets ignored.

HARNESSES=(frost-forgery psi-cek-forgery leaf-index-forgery msm-forgery point-add-forgery)
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/ci/lib/test-counts.sh
source "$REPO_ROOT/scripts/ci/lib/test-counts.sh"
HARNESS_ROOT="$REPO_ROOT/packages/prover/test-harness"
BB="${BB_NATIVE_PATH:-$HOME/.bb/bb}"
BB_WANT="5.3.0"

# The reject / differential tests whose presence IS the harness's evidence. Each must actually execute.
required_tests_for() {
  case "$1" in
    frost-forgery)
      echo "forgery_rejected_by_binding_63 forgery_rejected_by_binding_64 forged_witness_passes_every_guard_except_the_binding ablated_rig_still_rejects_a_mutated_z" ;;
    psi-cek-forgery)
      echo "forgery_rejected_by_binding_63 forgery_rejected_by_binding_64 forged_witness_passes_every_guard_except_the_binding ablated_rig_still_rejects_a_mutated_psi" ;;
    leaf-index-forgery)
      echo "unbound_index_yields_two_nullifiers_for_one_leaf modelled_body_still_rejects_a_wrong_sibling modelled_body_still_rejects_a_right_child_at_an_empty_level real_inclusion_proof_rejects_out_of_range_index the_parents_binding_rejects_an_over_wide_index" ;;
    msm-forgery)
      echo "probe_matches_generator_addition acvm_rejects_lo_limb_at_2_128 acvm_rejects_hi_limb_at_2_128 acvm_rejects_scalar_at_or_above_q" ;;
    point-add-forgery)
      echo "forgery_rejected_by_the_lambda_binding forged_hint_passes_every_assert_except_the_lambda_binding ablated_rig_still_rejects_a_forged_x_under_the_honest_lambda the_straus_table_read_rejects_an_out_of_table_slice" ;;
    *) echo "" ;;
  esac
}

# Step 1 per harness: the four source-mirroring harnesses diff their mirror against the real code; the MSM probe
# mirrors no source and instead pins its compiled ACIR shape.
anti_drift_for() {
  case "$1" in
    msm-forgery) echo "check-acir-shape.sh" ;;
    *) echo "check-byte-identity.sh" ;;
  esac
}

if [ "$REJECT_ONLY" -eq 0 ]; then
  [ -x "$BB" ] || {
    echo "FAIL: native bb not executable at $BB (set BB_NATIVE_PATH; install bb $BB_WANT with .github/actions/setup-bb)."
    echo "      Step 3 (accept-path control) cannot run without it; refusing to report a vacuous pass."
    exit 1
  }
  # Exact match, not a substring: a bare `grep 5.0.0` would also accept e.g. 15.0.0 or 5.0.0-rc1.
  bb_version="$("$BB" --version 2>&1 | tr -d '[:space:]')"
  [ "$bb_version" = "$BB_WANT" ] || {
    echo "FAIL: native bb version is '$bb_version', want exactly '$BB_WANT'."
    exit 1
  }
fi

failed=0
for h in "${HARNESSES[@]}"; do
  dir="$HARNESS_ROOT/$h"
  echo "==================== $h ===================="
  [ -d "$dir" ] || { echo "FAIL: harness $h missing at $dir"; failed=1; continue; }

  drift_check="$(anti_drift_for "$h")"
  ( cd "$dir" && "./$drift_check" ) \
    || { echo "FAIL: harness $h step 1 ($drift_check) failed"; failed=1; continue; }

  test_out="$(cd "$dir" && nargo test 2>&1)"; test_rc=$?
  echo "$test_out"
  [ "$test_rc" -eq 0 ] \
    || { echo "FAIL: harness $h step 2 (nargo test) failed"; failed=1; continue; }

  passed="$(grep -oE '[0-9]+ tests? passed' <<< "$test_out" | awk '{s+=$1} END {print s+0}')"
  want="${HARNESS_TESTS[$h]:-}"
  [ -n "$want" ] || { echo "FAIL: no HARNESS_TESTS pin for $h in scripts/ci/lib/test-counts.sh"; failed=1; continue; }
  [ "$passed" -eq "$want" ] \
    || { echo "FAIL: harness $h step 2 passed $passed tests, pinned $want in scripts/ci/lib/test-counts.sh -- a test was added, removed or renamed"; failed=1; continue; }
  missing=0
  for tname in $(required_tests_for "$h"); do
    grep -q "Testing $tname" <<< "$test_out" \
      || { echo "FAIL: harness $h step 2 never ran the required test '$tname'"; missing=1; }
  done
  [ "$missing" -eq 0 ] || { failed=1; continue; }

  if [ "$REJECT_ONLY" -eq 1 ]; then
    echo "PASS: $h ($passed tests incl. all required rejects; anti-drift)"
    continue
  fi

  gold_out="$(cd "$dir" && ./run-gold-standard.sh 2>&1)"; gold_rc=$?
  echo "$gold_out"
  [ "$gold_rc" -eq 0 ] \
    || { echo "FAIL: harness $h step 3 (run-gold-standard) exited $gold_rc"; failed=1; continue; }
  grep -q 'Proof verified successfully' <<< "$gold_out" \
    || { echo "FAIL: harness $h step 3 -- native bb never reported a verified proof (vacuous accept)"; failed=1; continue; }
  grep -q 'VERIFYING proof' <<< "$gold_out" \
    || { echo "FAIL: harness $h step 3 -- did not reach its accept-path success assertion"; failed=1; continue; }

  echo "PASS: $h ($passed tests incl. all required rejects; anti-drift + native-bb accept-path)"
done

if [ "$failed" -ne 0 ]; then
  echo "run-forgery-harnesses: one or more harnesses FAILED"
  exit 1
fi
if [ "$REJECT_ONLY" -eq 1 ]; then
  echo "run-forgery-harnesses: all ${#HARNESSES[@]} harnesses PASS (anti-drift + asserted reject battery; accept paths not run)"
else
  echo "run-forgery-harnesses: all ${#HARNESSES[@]} harnesses PASS (anti-drift + asserted reject battery + accept-path)"
fi
