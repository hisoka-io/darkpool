#!/usr/bin/env bash
# Regenerates the order_fill golden end to end: the witness from the TypeScript builder, a native bb proof on the
# evm target, the optimized Solidity verifier, and the hardhat golden. Needs nargo 1.0.0 on PATH, bb 5.3.0 at $BB,
# and an installed workspace.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
evm=$root/packages/evm-contracts
bb=${BB:?set BB to the bb 5.3.0 binary}
[ "$("$bb" --version)" = "5.3.0" ] || { echo "golden.sh: bb at $bb is not 5.3.0" >&2; exit 1; }
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

"$evm/node_modules/.bin/tsx" "$root/packages/wallets/scripts/experimental/order-fill-golden.ts" \
  "$here/Prover.toml" "$out/expected.json"
cd "$here"
nargo execute witness
"$bb" prove -b target/order_fill.json -w target/witness.gz -o "$out/proof-dir" -t evm --write_vk
"$bb" verify -k "$out/proof-dir/vk" -p "$out/proof-dir/proof" -i "$out/proof-dir/public_inputs" -t evm
"$bb" write_vk -b target/order_fill.json -o "$out/vk-dir" -t evm
cmp "$out/vk-dir/vk" "$out/proof-dir/vk" || { echo "golden.sh: write_vk and prove disagree on the VK" >&2; exit 1; }
mkdir -p "$evm/contracts/experimental" "$evm/test/experimental"
"$bb" write_solidity_verifier -k "$out/vk-dir/vk" -o "$evm/contracts/experimental/OrderFillVerifier.sol" -t evm --optimized
node "$here/export-golden.mjs" "$out/proof-dir" "$out/expected.json" "$evm/test/experimental/orderFillGolden.ts"
