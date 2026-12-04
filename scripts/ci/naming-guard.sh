#!/usr/bin/env bash
# Fails when the text or the path of a tracked file carries a name of the removed note design (its curve and key
# code, the multisig circuit family, versioned note and label names). The text of lockfiles (third-party package
# names) and of the bb-generated verifier contracts is not scanned; every path is. Every allowed hit is listed below
# with its count and its reason, so a new hit in an allowed file fails, and so does an entry whose hits are gone.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

# One letter of each name sits in brackets so this file does not match its own pattern and needs no exclusion.
# Matching ignores case: the same name in another casing is still that name.
PHRASES='ol[d][ _-]?format|legac[y][ _-]?format|v[1][ _-]?circuit'
NAMES='note[v]2|Note[V]2|_v[2]\b|\bv[2]_|V[2]Lib|Hash[V]2|Id[V]2|hisoka\.v[2]|hisoka\.[a-z.]+\.v[1]\b|hiso[v]2|bab[y].?jub|\bbj[j]\b|noir-edward[s]|zk-kit/bab[y]|multisi[g](Note|Scan)|_multisi[g]\b|\bts[s]/'
PATTERN="$PHRASES|$NAMES"

TEXT_SCOPE=(
  -- .
  ':(exclude,glob)**/pnpm-lock.yaml'
  ':(exclude,glob)**/package-lock.json'
  ':(exclude,glob)**/yarn.lock'
  ':(exclude,glob)**/Cargo.lock'
  ':(exclude,glob)**/Nargo.lock'
  ':(exclude,glob)packages/evm-contracts/contracts/verifiers/*Verifier.sol'
)

# <path> <matched text as a full ERE, lower case> <exact count> <reason>
ALLOWLIST=$(cat <<'EOF'
packages/prover/src/config.ts _v[2] 1 barretenberg's published Grumpkin CRS file name (third party)
packages/prover/src/srs.ts _v[2] 2 barretenberg's published Grumpkin CRS file name (third party)
packages/evm-contracts/contracts/DarkPool.sol _multisi[g] 4 circuit ids 6 to 9 stay as unused verifier slots until the verifier router replaces the fixed id table
packages/evm-contracts/contracts/libraries/DarkPoolAdmin.sol _multisi[g] 9 sets and reads the unused verifier slots 6 to 9 until the verifier router replaces the fixed id table
packages/evm-contracts/contracts/governance/VerifierRegistry.sol _multisi[g] 2 documents the fixed circuit id table the verifier router replaces
packages/evm-contracts/contracts/test/PriorVerifierRegistry.sol _multisi[g] 2 frozen copy of the deployed registry for the upgrade test, documents the same id table
packages/evm-contracts/scripts/deploy.ts _multisi[g] 6 deploy script for the fixed id table, rewritten with the verifier router
packages/evm-contracts/scripts/archive-deployment.sh _multisi[g] 4 archives the fixed id table's verifiers, rewritten with the verifier router
packages/evm-contracts/scripts/rehearse-local-flows.ts _multisi[g] 1 local rehearsal of the fixed id table, rewritten with the verifier router
packages/adaptors/src/executor/howl-payment.ts _multisi[g] 1 documents the payment adapter's removed second instance, rewritten with the adapter port
packages/howl-protocol/src/internal/circuits.ts _multisi[g] 8 circuit id table of the deployment reference, rewritten with the verifier router
packages/howl-protocol/src/__tests__/witnesses.test.ts _multisi[g] 12 tests the same circuit id table, rewritten with it
packages/evm-contracts/test/adversarial/NegativeProofs.test.ts _multisi[g] 9 contract suite that waits for the pool on the new note format, rewritten with it
packages/evm-contracts/test/behaviors/ExitLocks.test.ts _multisi[g] 2 contract suite that waits for the pool on the new note format, rewritten with it
packages/evm-contracts/test/behaviors/SharedExitBudget.test.ts _multisi[g] 11 contract suite that waits for the pool on the new note format, rewritten with it
packages/evm-contracts/test/upgrade/VerifierRegistry.test.ts _multisi[g] 8 contract suite that waits for the pool on the new note format, rewritten with it
packages/evm-contracts/test/nox/HowlPaymentAdapter.test.ts multisi[g]note 6 contract suite that waits for the pool on the new note format, rewritten with it
EOF
)

cd "$REPO_ROOT"
allow="$CI_TMP/allowlist"
hits="$CI_TMP/hits"
printf '%s\n' "$ALLOWLIST" > "$allow"

set +e
git grep -I -i -n -o -E "$PATTERN" "${TEXT_SCOPE[@]}" > "$CI_TMP/text-hits"
rc=$?
set -e
[ "$rc" -le 1 ] || ci_fail "git grep exited $rc while scanning tracked files"

# Path hits are reported as line 0. The pattern cannot match a colon, so the last two fields are the line and the hit.
{
  sed -E 's/^(.*):([0-9]+):([^:]*)$/\1\t\2\t\3/' "$CI_TMP/text-hits"
  while IFS= read -r path; do
    while IFS= read -r name; do
      printf '%s\t0\t%s\n' "$path" "$name"
    done < <(grep -o -i -E "$PATTERN" <<< "$path")
  done < <(git -c core.quotePath=false ls-files | grep -i -E "$PATTERN" || true)
} > "$hits"

problems=$(awk -F'\t' -v allow="$allow" '
  BEGIN {
    while ((getline line < allow) > 0) {
      n++
      if (split(line, f, " ") < 4 || f[3] !~ /^[1-9][0-9]*$/) {
        printf "allowlist entry %d needs <path> <match> <count> <reason>: %s\n", n, line
        continue
      }
      path[n] = f[1]; re[n] = f[2]; want[n] = f[3]
      if ((f[1] SUBSEP f[2]) in seen) printf "allowlist entry %d repeats %s %s\n", n, f[1], f[2]
      seen[f[1] SUBSEP f[2]] = 1
    }
  }
  {
    hit = tolower($3)
    for (i = 1; i <= n; i++) {
      if ($1 == path[i] && hit ~ ("^(" re[i] ")$")) { got[i]++; next }
    }
    where = ($2 == 0) ? $1 " (file name)" : $1 ":" $2
    printf "%s carries \"%s\"\n", where, $3
  }
  END {
    for (i = 1; i <= n; i++) {
      if ((i in want) && got[i] + 0 != want[i])
        printf "allowlist entry %s %s expects %d hits, found %d; update its count with the change that moved them, or drop the entry\n", path[i], re[i], want[i], got[i] + 0
    }
  }
' "$hits")

if [ -n "$problems" ]; then
  printf '%s\n' "$problems"
  ci_fail "naming guard: $(grep -c . <<< "$problems") problem(s) above. Rename a hit to the plain name of the current design; allowlist it in scripts/ci/naming-guard.sh only for a third-party, generated or still-waiting name, with its count and its reason"
fi
echo "naming guard: $(git ls-files | wc -l) tracked paths and $(git ls-files "${TEXT_SCOPE[@]}" | wc -l) file texts scanned, $(grep -c . "$hits" || true) allowed hits in $(grep -c . "$allow") allowlist entries, nothing else matches"
