#!/usr/bin/env bash
# Native-bb probe of the MULTI_SCALAR_MUL black box. Two consistent witnesses must VERIFY; four forged ones (a lo
# limb at 2^128, a hi limb at 2^128, a scalar at or above q, an output that is not the product) must be refused by
# `bb prove` or `bb verify`. The ACVM solver refuses all four, so they are written by forge-witnesses.mjs and only
# barretenberg's constraints are under test. Run on every bb upgrade. Needs native bb (5.3.0) and node.
set -euo pipefail
cd "$(dirname "$0")"

BB="${BB_NATIVE_PATH:-$HOME/.bb/bb}"
[ -x "$BB" ] || { echo "native bb not found at $BB (obtain via bbup -v 5.3.0)"; exit 1; }

# Wiped rather than overwritten: a stale proof left by an earlier run could otherwise satisfy `bb verify`.
rm -rf target
nargo compile

CIRCUIT=target/msm_forgery.json
[ -s "$CIRCUIT" ] || { echo "FAIL: nargo compile did not emit $CIRCUIT"; exit 1; }
node forge-witnesses.mjs "$CIRCUIT" target/witness

"$BB" write_vk -b "$CIRCUIT" -o target
[ -s target/vk ] || { echo "FAIL: bb write_vk did not emit a verification key"; exit 1; }

# 0 when the witness yields a proof that verifies; 1 when bb refuses it at prove or at verify.
attempt() {
  local name=$1 out="target/$1"
  local witness="target/witness/$name.gz"
  [ -s "$witness" ] || { echo "FAIL: missing forged witness $witness"; exit 1; }
  mkdir -p "$out"
  if ! "$BB" prove -b "$CIRCUIT" -w "$witness" -o "$out"; then
    echo "$name: refused by bb prove"
    return 1
  fi
  [ -s "$out/proof" ] && [ -s "$out/public_inputs" ] || { echo "FAIL: bb prove emitted no proof for $name"; exit 1; }
  if ! "$BB" verify -k target/vk -p "$out/proof" -i "$out/public_inputs"; then
    echo "$name: refused by bb verify"
    return 1
  fi
  return 0
}

for name in honest control-repatched; do
  attempt "$name" || { echo "FAIL: consistent witness '$name' did not verify, so the rejections below prove nothing"; exit 1; }
done
for name in forged-lo-limb forged-hi-limb forged-scalar-ge-q forged-output; do
  if attempt "$name"; then
    echo "FAIL: $name VERIFIED: bb's MULTI_SCALAR_MUL no longer constrains it"
    exit 1
  fi
done
echo "MSM probe: both consistent witnesses produced a VERIFYING proof; all 4 forged witnesses were refused"
