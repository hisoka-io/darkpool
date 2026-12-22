#!/usr/bin/env bash
# Withdraw proved in headless Chromium by the arkworks prover compiled to wasm, then natively; appends to
# bench/results.jsonl.
# Usage: bench/run.sh [condition] [sessions] [warm] [worker counts] [native thread counts]
# ENCODINGS, the key bundles to measure (default "compressed uncompressed"); every session is a fresh browser.
# WRAP, if set, is a command prefix that receives a job name first (a job queue). Paths, all overridable:
#   KEYS     folder with withdraw/{pk.bin,vk.bin}, see ../keys/README.md        (default ../keys)
#   BUILD    folder with withdraw/withdraw.r1cs and withdraw_js from scripts/build.mjs (default ../build)
#   VECTOR   a withdraw vector file             (default ../test/vectors/second_opinion/withdraw/key-20261221.json)
#   PROVER   the howl-circom-prover binary (default: built here)
#   CHROMIUM, PLAYWRIGHT_CORE, ESBUILD, WASM_BINDGEN   required, see README.md
#   TOOLCHAIN, CARGO_TARGET_DIR, SITE, OUT, JOBS       optional
set -euo pipefail
: "${CHROMIUM:?}" "${PLAYWRIGHT_CORE:?}" "${ESBUILD:?}" "${WASM_BINDGEN:?}"
cd "$(dirname "$0")/.."
condition=${1:-under load}; sessions=${2:-3}; warm=${3:-3}; counts=${4:-1 8}; native=${5:-1 8 16}
here=$PWD; out=${OUT:-$here/bench/results.jsonl}
target=${CARGO_TARGET_DIR:-$here/target}; site=${SITE:-$target/bench-site}; work=$target/bench-circuit
read -ra wrap <<< "${WRAP:-}"
job() { "${wrap[@]}" ${wrap[0]:+"$1"} "${@:2}"; }

job wasm-build bash scripts/build.sh "$site/pkg"
job wasm-tool cargo "+${TOOLCHAIN:-nightly-2026-03-04}" build --locked --release --features tools --bin howl-prover-bundle -j "${JOBS:-4}" --target-dir "$target"
if [ -z "${PROVER:-}" ]; then
  job wasm-verifier cargo "+${TOOLCHAIN:-nightly-2026-03-04}" build --locked --release --manifest-path ../prover/Cargo.toml -j "${JOBS:-4}" --target-dir "$target"
  export PROVER=$target/release/howl-circom-prover
fi
export VECTOR=${VECTOR:-$here/../test/vectors/second_opinion/withdraw/key-20261221.json}
mkdir -p "$work"
ln -sf "$(realpath "${BUILD:-../build}/withdraw/withdraw.r1cs")" "$work/withdraw.r1cs"
ln -sfn "$(realpath "${BUILD:-../build}/withdraw/withdraw_js")" "$work/withdraw_js"
for f in pk.bin vk.bin; do ln -sf "$(realpath "${KEYS:-../keys}/withdraw/$f")" "$work/$f"; done
export CIRCUIT=$work BUNDLE_TOOL=$target/release/howl-prover-bundle
job wasm-prepare node bench/prepare.mjs "$site"
for s in $(seq 1 "$sessions"); do
  for w in $counts; do
    for e in ${ENCODINGS:-compressed uncompressed}; do
      job "wasm-browser-w$w-$e-s$s" node bench/bench.mjs --site "$site" --workers "$w" --session "$s" --warm "$warm" \
        --encoding "$e" --condition "$condition" --out "$out"
    done
  done
done
for t in $native; do
  job "wasm-native-t$t" node bench/native.mjs --site "$site" --threads "$t" --proofs "$((warm + 1))" --condition "$condition" --out "$out"
done
node bench/summary.mjs "$out" "$condition"
