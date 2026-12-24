#!/usr/bin/env bash
# The forgery harnesses of the Noir circuits of packages/circuits, an earlier design kept as a second reading. They say
# nothing about the pool's circuits, whose forged witnesses are in packages/circuits-circom/test.
#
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

HARNESSES=(frost-forgery psi-cek-forgery leaf-index-forgery msm-forgery)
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
      echo "tests::a_ts_2_of_3_group_signature_verifies tests::a_forged_z_and_e_pair_is_refused tests::the_forged_pair_passes_when_the_challenge_is_free" ;;
    psi-cek-forgery)
      echo "tests::production_mint_refuses_psi_keyed_to_a_second_ephemeral tests::compliance_recovers_the_honest_psi_and_nullifier tests::the_forged_note_mints_without_the_binding_and_escapes_compliance" ;;
    leaf-index-forgery)
      echo "tests::real_inclusion_rejects_an_index_at_2_pow_32_plus_k tests::spend_open_input_rejects_the_over_wide_index tests::ablated_fold_gives_one_root_and_two_nullifiers" ;;
    msm-forgery)
      echo "probe_matches_generator_addition acvm_rejects_lo_limb_at_2_128 acvm_rejects_hi_limb_at_2_128 acvm_rejects_scalar_at_or_above_q" ;;
    *) echo "" ;;
  esac
}

# Step 1 per harness: a source-mirroring harness diffs its mirror against the real code; the MSM probe mirrors no
# source and instead pins its compiled ACIR shape.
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
