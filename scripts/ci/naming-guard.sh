#!/usr/bin/env bash
# Fails when the text or the path of a tracked file carries a refused name: a versioned note or domain-label name,
# a twisted Edwards curve or library name, the curve of the Noir circuits outside them, a multi-signer circuit or
# helper name, or the threshold module path (the NAMES list below). Lockfile text is scanned only for the curve library
# names; the text of the generated verifier contracts is not scanned; every path is. Every allowed hit is listed below
# with its count and its reason, so a new hit in an allowed file fails, and so does an entry whose hits are gone.
set -euo pipefail
# shellcheck source=scripts/ci/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

# One letter of each name sits in brackets so this file does not match its own pattern and needs no exclusion.
# Matching ignores case: the same name in another casing is still that name.
PHRASES='ol[d][ _-]?format|legac[y][ _-]?format|v[1][ _-]?circuit'
NAMES='note[v]2|Note[V]2|_v[2]\b|\bv[2]_|V[2]Lib|Hash[V]2|Id[V]2|hisoka\.v[2]|hisoka\.[a-z.]+\.v[1]\b|hiso[v]2|bab[y].?jub|\bbj[j]\b|noir-edward[s]|zk-kit/bab[y]|multisi[g](Note|Scan)|_multisi[g]\b|\bts[s]/'
# The list above misses spellings of the same names: a version word after a hyphen, a slash or before an underscore
# (note-format-v[2], circuits/v[2]/, NOTE_V[2]_CIRCUITS), a camelCase V2 (leafV[2], nullifierV[2]From), a version word next to
# "note" or "format", any label hisoka.<anything>.v<n> (hyphens, digits and braces included), the curve name inside a
# longer identifier (toBj[j]Scalar, BJ[J]_ORDER), the library name with an underscore, and the multi-signer name in any
# form (withdrawMultisi[g], Multisi[g]Verifier).
WIDER='bj[j]|noir[-_ ]?edward[s]|hisoka\.[a-z0-9._{},-]*[._-]v[0-9]+\b|[-_/]v[2]\b|[-_/]v[2]_|[a-z0-9]v[2]\b|[a-z0-9]v[2][a-z]|(note|format)[ _-]?v[2]\b|\bv[2][ _-]?(note|format)|multisi[g]'
# Lockfile text holds third-party package names; only the curve library names are refused there.
LOCK_NAMES='bab[y].?jub|noir-edward[s]|zk-kit/bab[y]'
PATTERN="$PHRASES|$NAMES|$WIDER"
# The pool's keys are Jubjub points. Only the Noir circuits, their forgery harnesses and their guard use the other curve.
NOIR_CURVE='grumpki[n]'
NOIR_SCOPE=(
  ':(exclude)packages/circuits/'
  ':(exclude)packages/prover/test-harness/'
  ':(exclude)scripts/circuit-guards.sh'
)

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
.github/workflows/nox-paid-e2e.yml -v[2] 1 the x86-64 level-2 CPU target in the Nox build flags (third party)
packages/evm-contracts/hardhat.config.ts /v[2] 1 the block explorer's API path (third party)
docs/design/keystore.md -v[2] 1 the Privacy Pools v2 repository name (third party)
packages/circuits/shared/src/keystore.nr -v[2] 1 the Privacy Pools v2 repository name the keystore cites as its source (third party)
packages/evm-contracts/test/upgrade/TimelockUpgrade.test.ts -v[2] 1 timelock salt naming the second pool implementation in an upgrade test (a contract upgrade, not the note format)
packages/evm-contracts/contracts/mocks/DarkPoolV2Mock.sol [a-z0-9]v[2]m 2 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/contracts/mocks/NoxRegistryV2Mock.sol [a-z0-9]v[2]m 2 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/contracts/mocks/NoxRewardPoolV2Mock.sol [a-z0-9]v[2]m 2 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/contracts/test/KageTestContracts.sol [a-z0-9]v[2]m 1 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/test/kage/KageRegistry.test.ts [a-z0-9]v[2]m 5 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/test/upgrade/Continuity.test.ts [a-z0-9]v[2]m 3 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/test/upgrade/NoxUpgrade.slots.test.ts [a-z0-9]v[2]m 2 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/test/upgrade/TimelockUpgrade.test.ts [a-z0-9]v[2]m 5 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
packages/evm-contracts/test/upgrade/UpgradeSafety.test.ts [a-z0-9]v[2]m 3 contract upgrade mock or the upgrade test that deploys it: the second implementation of an upgradeable contract, not the note format
scripts/ci/naming-guard.sh [a-z0-9]v[2]m 3 this file's own allowlist entries for the three upgrade mock file names above
packages/pss-client/src/wire/payload.ts _?multisi[g](note)? 2 sync scope line per group member, rewritten with the group secret copy
docs/avoid-list.md grumpki[n] 2 the curve of the Noir circuits
docs/design/key-tree.md grumpki[n] 1 the curve of the Noir circuits
docs/design/keystore.md grumpki[n] 1 the curve of the Noir circuits
docs/design/note-format.md grumpki[n] 6 the label of the Schnorr challenge domain and the curve of the Noir circuits
docs/freeze-triggers.md grumpki[n] 1 the curve of the Noir circuits
docs/naming.md grumpki[n] 2 the curve of the Noir circuits
docs/principles.md grumpki[n] 1 the curve of the Noir circuits
README.md grumpki[n] 5 the curve of the Noir circuits
packages/circuits-circom/circuits/lib/tags.circom grumpki[n] 1 the label of the Schnorr challenge domain, a fixed input of the signature
packages/circuits-circom/scripts/gen_hash_vectors.py grumpki[n] 2 the label of the Schnorr challenge domain, a fixed input of the signature
packages/circuits-circom/test/vectors/hash.json grumpki[n] 1 the label of the Schnorr challenge domain, a fixed input of the signature (generated)
packages/wallets/src/note/tags.ts grumpki[n] 1 the label of the Schnorr challenge domain, a fixed input of the signature
packages/wallets/src/__tests__/note.test.ts grumpki[n] 1 the label of the Schnorr challenge domain, a fixed input of the signature
packages/wallets/src/__tests__/address.test.ts hv[2]w 1 four characters inside the golden bech32m address string, which the address model computes (generated)
packages/wallets/src/__tests__/vectors/addresses-per-pool.json hv[2]w 1 four characters inside the golden bech32m address string, which the address model computes (generated)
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

set +e
git grep -I -i -n -o -E "$NOIR_CURVE" "${TEXT_SCOPE[@]}" "${NOIR_SCOPE[@]}" >> "$CI_TMP/text-hits"
rc=$?
set -e
[ "$rc" -le 1 ] || ci_fail "git grep exited $rc while scanning for the curve of the Noir circuits"

set +e
git grep -I -i -n -o -E "$LOCK_NAMES" -- ':(glob)**/pnpm-lock.yaml' ':(glob)**/package-lock.json' ':(glob)**/yarn.lock' \
  ':(glob)**/Cargo.lock' ':(glob)**/Nargo.lock' > "$CI_TMP/lock-hits"
rc=$?
set -e
[ "$rc" -le 1 ] || ci_fail "git grep exited $rc while scanning lockfiles"

# Path hits are reported as line 0. The pattern cannot match a colon, so the last two fields are the line and the hit.
{
  sed -E 's/^(.*):([0-9]+):([^:]*)$/\1\t\2\t\3/' "$CI_TMP/text-hits"
  while IFS= read -r path; do
    while IFS= read -r name; do
      printf '%s\t0\t%s\n' "$path" "$name"
    done < <(grep -o -i -E "$PATTERN" <<< "$path")
  done < <(git -c core.quotePath=false ls-files | grep -i -E "$PATTERN" || true)
  git -c core.quotePath=false ls-files -- . "${NOIR_SCOPE[@]}" | grep -i -E "$NOIR_CURVE" | sed -E "s/\$/\t0\t${NOIR_CURVE//[][]/}/" || true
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

lock_problems=$(sed -E 's/^(.*):([0-9]+):([^:]*)$/\1:\2 carries "\3" (lockfile)/' "$CI_TMP/lock-hits")
problems=$(printf '%s\n%s' "$problems" "$lock_problems" | grep . || true)

if [ -n "$problems" ]; then
  printf '%s\n' "$problems"
  ci_fail "naming guard: $(grep -c . <<< "$problems") problem(s) above. Rename a hit to the plain name of the current design; allowlist it in scripts/ci/naming-guard.sh only for a third-party, generated or still-waiting name, with its count and its reason"
fi
echo "naming guard: $(git ls-files | wc -l) tracked paths and $(git ls-files "${TEXT_SCOPE[@]}" | wc -l) file texts scanned (lockfiles for the curve library names only), $(grep -c . "$hits" || true) allowed hits in $(grep -c . "$allow") allowlist entries, nothing else matches"
