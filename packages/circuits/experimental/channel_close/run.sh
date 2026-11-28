#!/usr/bin/env bash
# Test, compile and size the channel close sketch outside the circuits workspace (nargo would otherwise resolve the
# enclosing workspace). Expects nargo 1.0.0 and bb on PATH.   run.sh [fmt|test|gates]...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
circuits=$(cd "$here/../.." && pwd)
pkg=$(mktemp -d -t howl-channel-close-XXXXXX)
trap 'rm -rf "$pkg"' EXIT
cp -r "$here/src" "$pkg/src"
sed -e "s#\.\./\.\./#$circuits/#g" "$here/Nargo.toml" > "$pkg/Nargo.toml"
for step in "${@:-fmt test gates}"; do
  for s in $step; do
    case $s in
      fmt) (cd "$pkg" && nargo fmt --check) ;;
      test) (cd "$pkg" && nargo test --silence-warnings) ;;
      gates)
        (cd "$pkg" && nargo compile --silence-warnings)
        bb gates -b "$pkg/target/channel_close.json" ;;
      *) echo "run.sh: unknown step $s" >&2; exit 2 ;;
    esac
  done
done
