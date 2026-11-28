#!/usr/bin/env bash
# Measures each shape prototype end to end: bb gates, LOG_N, native prove wall time and peak RSS, native verify, and
# the gas of its --optimized Solidity verifier on a local anvil chain. Every on-chain run also sends two copies, one
# with the compliance key changed and one with the first statement word changed; both must be rejected, so a
# reported gas figure always belongs to a verifier that checks. Tx and calldata gas are single samples: each ZK proof
# has its own zero-byte count, so they move by up to about 200 gas between runs; verify gas is stable.
# `transfer` is today's production circuit, measured the same way as the anchor for every delta.
#
#   BB=<native bb 5.3.0> SOLC=<solc 0.8.28> ./measure.sh [circuit ...]
#
# Needs nargo 1.0.0, anvil, cast and jq on PATH. Writes target/measure/<circuit>/ and target/measure/results.tsv.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
circuits=$(cd "$here/../../circuits" && pwd)
out=$here/target/measure
BB=${BB:?set BB to a native bb 5.3.0 binary}
SOLC=${SOLC:?set SOLC to a solc 0.8.28 binary}
SOLC_RUNS=${SOLC_RUNS:-1000000}
ANVIL_PORT=${ANVIL_PORT:-18645}
rpc=http://127.0.0.1:$ANVIL_PORT

[ "$("$BB" --version)" = "5.3.0" ] || { echo "measure: bb 5.3.0 required, got $("$BB" --version)" >&2; exit 1; }
"$SOLC" --version | grep -q 'Version: 0\.8\.28+' || { echo "measure: solc 0.8.28 required at $SOLC" >&2; exit 1; }
for tool in nargo anvil cast jq /usr/bin/time; do
  command -v "$tool" >/dev/null || { echo "measure: $tool not found on PATH" >&2; exit 1; }
done

if [ $# -gt 0 ]; then targets=("$@"); else
  targets=(transfer transfer_2in transfer_2in_perkey join_16in envelope_2x2 aggregate_2)
fi
mkdir -p "$out"

# Two independent ZK proofs of the production transfer golden, on the recursive target, as the aggregator's inputs.
build_aggregate_inputs() {
  local inner=$out/inner
  (cd "$circuits" && nargo compile --package transfer \
    && nargo execute --package transfer -p ../../../circuits-experimental/shapes/aggregate_2/inner/transfer_golden \
      transfer_golden) >"$out/inner.log" 2>&1
  for k in a b; do
    "$BB" prove -b "$circuits/target/transfer.json" -w "$circuits/target/transfer_golden.gz" -o "$inner/$k" \
      -t noir-recursive --write_vk --output_format json --verify >>"$out/inner.log" 2>&1
  done
  jq -n --slurpfile vk "$inner/a/vk.json" --slurpfile pa "$inner/a/proof.json" --slurpfile pb "$inner/b/proof.json" \
    --slurpfile ia "$inner/a/public_inputs.json" --slurpfile ib "$inner/b/public_inputs.json" -r '
    def arr: "[" + (map("\"" + . + "\"") | join(", ")) + "]";
    "compliance_pubkey_x = \"\($ia[0].public_inputs[0])\"",
    "compliance_pubkey_y = \"\($ia[0].public_inputs[1])\"",
    "verification_key = \($vk[0].vk | arr)",
    "proof_a = \($pa[0].proof | arr)",
    "statement_a = \($ia[0].public_inputs[2:] | arr)",
    "proof_b = \($pb[0].proof | arr)",
    "statement_b = \($ib[0].public_inputs[2:] | arr)"' >"$out/aggregate_inputs.toml"
  local pinned
  pinned=$(grep -oE '0x[0-9a-f]{64}' "$here/aggregate_2/src/main.nr" | head -1)
  [ "$(jq -r .hash "$inner/a/vk.json")" = "$pinned" ] \
    || { echo "measure: transfer recursive VK hash moved; re-pin TRANSFER_VK_HASH in aggregate_2" >&2; exit 1; }
}

# compile + witness for one target; prints "<bytecode> <witness>"
witness_for() {
  local c=$1
  if [ "$c" = transfer ]; then
    (cd "$circuits" && nargo compile --package transfer \
      && nargo execute --package transfer -p ../../../circuits-experimental/shapes/aggregate_2/inner/transfer_golden \
        transfer_golden) >"$out/$c/execute.log" 2>&1
    echo "$circuits/target/transfer.json $circuits/target/transfer_golden.gz"
    return
  fi
  local prover=Prover
  [ "$c" = aggregate_2 ] && prover=../target/measure/aggregate_inputs
  (cd "$here" && nargo compile --package "$c" && nargo execute --package "$c" -p "$prover" "$c") \
    >"$out/$c/execute.log" 2>&1
  echo "$here/target/$c.json $here/target/$c.gz"
}

anvil --port "$ANVIL_PORT" --silent --code-size-limit 1000000 >"$out/anvil.log" 2>&1 &
anvil_pid=$!
trap 'kill $anvil_pid 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do cast chain-id --rpc-url "$rpc" >/dev/null 2>&1 && break; sleep 0.2; done
from=$(cast rpc eth_accounts --rpc-url "$rpc" | jq -r '.[0]')

calldata_gas() { python3 -c 'import sys; b=bytes.fromhex(sys.argv[1][2:]); print(sum(4 if x==0 else 16 for x in b))' "$1"; }

printf 'circuit\tgates\tlog_n\tpublic_inputs\tprove_s\tpeak_rss_mb\tproof_bytes\tverifier_bytes\ttx_gas\tcalldata_gas\tverify_gas\ttampered\n' \
  >"$out/results.tsv"
for c in "${targets[@]}"; do
  d=$out/$c
  rm -rf "$d" && mkdir -p "$d"
  [ "$c" = aggregate_2 ] && build_aggregate_inputs
  read -r bytecode witness < <(witness_for "$c")
  "$BB" gates -b "$bytecode" -t evm >"$d/gates.json"
  gates=$(jq -r '.functions[0].circuit_size' "$d/gates.json")
  "$BB" write_vk -b "$bytecode" -o "$d" -t evm >"$d/write_vk.log" 2>&1
  /usr/bin/time -v "$BB" prove -b "$bytecode" -w "$witness" -k "$d/vk" -o "$d" -t evm >"$d/prove.log" 2>"$d/prove.time"
  "$BB" verify -k "$d/vk" -p "$d/proof" -i "$d/public_inputs" -t evm >"$d/verify.log" 2>&1
  "$BB" write_solidity_verifier -k "$d/vk" -o "$d/Verifier.sol" -t evm --optimized >"$d/solgen.log" 2>&1
  log_n=$(grep -oE 'uint256 constant LOG_N = [0-9]+' "$d/Verifier.sol" | grep -oE '[0-9]+$')
  n_pi=$(grep -oE 'uint256 constant REAL_NUMBER_PUBLIC_INPUTS = [0-9]+' "$d/Verifier.sol" | grep -oE '[0-9]+$')
  prove_s=$(awk -F': ' '/Elapsed \(wall clock\)/ {split($2, t, ":"); print (length(t) == 3 ? t[1]*3600 + t[2]*60 + t[3] : t[1]*60 + t[2])}' "$d/prove.time")
  rss_mb=$(awk -F': ' '/Maximum resident set size/ {printf "%d", $2 / 1024}' "$d/prove.time")
  proof_bytes=$(stat -c %s "$d/proof")

  "$SOLC" --optimize --optimize-runs "$SOLC_RUNS" --evm-version cancun --bin --overwrite -o "$d/sol" "$d/Verifier.sol" \
    >"$d/solc.log" 2>&1
  deployed=$(cast send --rpc-url "$rpc" --unlocked --from "$from" --json --create "0x$(cat "$d/sol/HonkVerifier.bin")" \
    | jq -r .contractAddress)
  verifier_bytes=$(cast codesize "$deployed" --rpc-url "$rpc")

  proof_hex=0x$(xxd -p "$d/proof" | tr -d '\n')
  pis=$(xxd -p -c 32 "$d/public_inputs" | sed 's/^/0x/' | paste -sd, -)
  data=$(cast calldata 'verify(bytes,bytes32[])' "$proof_hex" "[$pis]")
  [ "$(cast call "$deployed" "$data" --rpc-url "$rpc")" = "0x0000000000000000000000000000000000000000000000000000000000000001" ] \
    || { echo "measure: $c verifier did not return true for the honest proof" >&2; exit 1; }
  tx_gas=$(cast to-dec "$(cast send "$deployed" "$data" --rpc-url "$rpc" --unlocked --from "$from" --json | jq -r .gasUsed)")
  cd_gas=$(calldata_gas "$data")
  verify_gas=$((tx_gas - 21000 - cd_gas))

  # Word 1 is the compliance key x; word 3 is the first statement word (a nullifier, or the inner statement).
  for line in 1 3; do
    word=$(xxd -p -c 32 "$d/public_inputs" | sed -n "${line}p")
    flipped=$(printf '%s' "$word" | sed -E 's/.$/'"$( [ "${word: -1}" = 0 ] && echo 1 || echo 0 )"'/')
    bad_pis=$(xxd -p -c 32 "$d/public_inputs" | sed "${line}s/.*/$flipped/" | sed 's/^/0x/' | paste -sd, -)
    bad=$(cast calldata 'verify(bytes,bytes32[])' "$proof_hex" "[$bad_pis]")
    if res=$(cast call "$deployed" "$bad" --rpc-url "$rpc" 2>&1) \
      && [ "$res" = "0x0000000000000000000000000000000000000000000000000000000000000001" ]; then
      echo "measure: $c verifier ACCEPTED a change to public input word $line" >&2; exit 1
    fi
  done
  tampered=rejected

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$gates" "$log_n" "$n_pi" "$prove_s" "$rss_mb" \
    "$proof_bytes" "$verifier_bytes" "$tx_gas" "$cd_gas" "$verify_gas" "$tampered" | tee -a "$out/results.tsv"
done
column -t -s $'\t' "$out/results.tsv"
