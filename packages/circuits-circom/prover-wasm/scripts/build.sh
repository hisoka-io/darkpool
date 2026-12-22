#!/usr/bin/env bash
# Builds the browser prover twice, into <out>/threads (shared memory, needs cross-origin isolation) and <out>/single
# (one thread, runs on any page).
# Usage: scripts/build.sh <out dir>. LICENSE and NOTICE go with the builds: ship them together.
# TOOLCHAIN: a nightly with rust-src and the wasm32-unknown-unknown target (threads need a rebuilt std).
# WASM_BINDGEN: the wasm-bindgen 0.2.113 command. CARGO_TARGET_DIR and JOBS are honoured.
set -euo pipefail
out=$(realpath -m "${1:?usage: scripts/build.sh <out dir>}")
cd "$(dirname "$0")/.."
toolchain=${TOOLCHAIN:-nightly-2026-03-04}
bindgen=${WASM_BINDGEN:-wasm-bindgen}
target=${CARGO_TARGET_DIR:-target}
[ "$("$bindgen" --version)" = "wasm-bindgen 0.2.113" ] || { echo "build: $bindgen is not wasm-bindgen 0.2.113" >&2; exit 1; }

build() { # <name> <cargo arguments...>
  local name=$1; shift
  cargo "+$toolchain" build --locked --release --lib -j "${JOBS:-4}" --target wasm32-unknown-unknown --target-dir "$target/$name" "$@"
  rm -rf "${out:?}/$name"
  "$bindgen" --target web --no-typescript --out-name prover --out-dir "$out/$name" \
    "$target/$name/wasm32-unknown-unknown/release/howl_circom_prover_wasm.wasm"
}

link=(--shared-memory --import-memory --max-memory=4294967296
  --export=__wasm_init_tls --export=__tls_size --export=__tls_align --export=__tls_base)
flags="-C target-feature=+atomics,+bulk-memory,+mutable-globals"
for l in "${link[@]}"; do flags+=" -C link-arg=$l"; done
RUSTFLAGS=$flags build threads --features threads -Z build-std=std,panic_abort
RUSTFLAGS="" build single
cp ../../../LICENSE NOTICE "$out/"
ls -l "$out"/*/prover_bg.wasm
