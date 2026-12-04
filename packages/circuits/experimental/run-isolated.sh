#!/usr/bin/env bash
# Runs a nargo command on an experimental crate outside the repository. nargo resolves the shallowest Nargo.toml
# below the git root, so inside packages/circuits every crate resolves to the production workspace. This stages the
# crate with the shared library and the vendored dependencies in a temporary tree with the same relative layout.
# Usage: run-isolated.sh <crate dir under experimental/> <command...>   (prints the staged path on stderr)
# SYNC_SOURCES=1 copies the staged sources back afterwards (for `nargo fmt`).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
circuits=$(cd "$here/.." && pwd)
crate=${1:?usage: run-isolated.sh <crate dir> <command...>}; shift
[ -f "$here/$crate/Nargo.toml" ] || { echo "run-isolated: no Nargo.toml in $here/$crate" >&2; exit 2; }
stage=$(mktemp -d "${TMPDIR:-/tmp}/nargo-isolated.XXXXXX")
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/circuits/experimental"
cp -r "$circuits/shared" "$circuits/vendor" "$stage/circuits/"
cp -r "$here/$crate" "$stage/circuits/experimental/"
rm -rf "$stage/circuits/experimental/$crate/target"
echo "run-isolated: staged at $stage/circuits/experimental/$crate" >&2
cd "$stage/circuits/experimental/$crate"
"$@"
if [ -d target ]; then rm -rf "$here/$crate/target"; cp -r target "$here/$crate/target"; fi
if [ "${SYNC_SOURCES:-0}" = 1 ]; then
  find . -name '*.nr' -not -path './target/*' | while IFS= read -r f; do cp "$f" "$here/$crate/$f"; done
fi
