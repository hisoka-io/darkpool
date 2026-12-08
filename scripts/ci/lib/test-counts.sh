# shellcheck shell=bash disable=SC2034
# Exact test counts the CI step scripts enforce. A suite that gains, loses or skips a test fails CI until its number
# here changes in the same reviewed commit, so a dropped or skipped test cannot pass silently.

# vitest suites, by directory under packages/ (scripts/ci/test-package.sh).
declare -A VITEST_PASSED=(
  [howl-protocol]=276
  [wallets]=172
  [adaptors]=77
  [prover]=32
  [howl-e2e]=13
  [wallet-runtime]=179
  [pss-client]=213
  [pss-server]=103
)
# The prover skips are the opt-in native-bb Kage gate (two tests), which kage-native.sh runs.
declare -A VITEST_SKIPPED=(
  [prover]=2
)
PSS_INTEGRATION_TESTS=20
# The test plus the pss-client, pss-server, wallets, howl-protocol, wallet-runtime and adaptors builds.
PSS_INTEGRATION_TASKS=7
# Eight typecheck tasks plus the builds their ^build dependency pulls in.
TYPECHECK_TASKS=15
KAGE_NATIVE_TESTS=2

# nargo test in packages/circuits, by workspace crate (scripts/ci/circuits-test.sh).
declare -A NARGO_CRATE_TESTS=(
  [shared]=87
  [fixtures]=15
  [withdraw]=30
  [transfer]=32
  [join]=25
  [deposit]=16
  [split]=21
  [posting]=17
  [keystore_register]=9
  [keystore_rotate]=51
  [kage_lib]=48
  [swap_intent]=3
  [swap_settle]=3
  [rule_deposit]=5
  [rule_withdraw]=7
)
# Witness-injection harnesses under packages/prover/test-harness (scripts/run-forgery-harnesses.sh).
declare -A HARNESS_TESTS=(
  [frost-forgery]=9
  [psi-cek-forgery]=7
  [leaf-index-forgery]=6
  [msm-forgery]=4
)
# Native-bb verified proofs: the MSM probe's honest and control witnesses (2), the ablated leaf-index fold at the
# honest and the over-wide index (2), the ablated mint of the honest and the forged psi (2), the share-free forged
# signature under the ablated check (1).
FORGERY_VERIFIED_PROOFS=7

# evm-contracts mocha suites (scripts/ci/evm-suite.sh).
declare -A EVM_PASSING=(
  [test:fast]=808
  [test:slow]=2
)
# Gas benches in run order, each with its passing count (scripts/ci/evm-gas.sh).
GAS_BENCHES=(
  test/benchmark/Gas.bench.ts
  test/kage/KageSettlementGas.bench.ts
  test/benchmark/FrontierParity.bench.ts
)
declare -A GAS_BENCH_PASSING=(
  [test/benchmark/Gas.bench.ts]=6
  [test/kage/KageSettlementGas.bench.ts]=1
  [test/benchmark/FrontierParity.bench.ts]=1
)
FORGE_INVARIANT_TESTS=49
# Checks rehearse-local-flows.ts records on the fresh local deployment (scripts/ci/evm-rehearsal.sh).
REHEARSAL_FLOW_CHECKS=92
