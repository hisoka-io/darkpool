# shellcheck shell=bash disable=SC2034
# Exact test counts the CI step scripts enforce. A suite that gains, loses or skips a test fails CI until its number
# here changes in the same reviewed commit, so a dropped or skipped test cannot pass silently.

# vitest suites, by directory under packages/ (scripts/ci/test-package.sh).
declare -A VITEST_PASSED=(
  [howl-protocol]=276
  [wallets]=575
  [adaptors]=77
  [prover]=119
  [howl-e2e]=15
  [wallet-runtime]=255
  [pss-client]=213
  [pss-server]=103
)
# The prover skips are opt-in suites: the native-bb Kage gate (two tests, run by kage-native.sh) and the Kage golden
# generator (one, GEN_KAGE_GOLDEN=1).
declare -A VITEST_SKIPPED=(
  [prover]=3
)
PSS_INTEGRATION_TESTS=20
# The test plus the pss-client, pss-server, wallets, howl-protocol, wallet-runtime and adaptors builds.
PSS_INTEGRATION_TASKS=7
# Eight typecheck tasks plus the builds their ^build dependency pulls in.
TYPECHECK_TASKS=15
KAGE_NATIVE_TESTS=2

# nargo test in packages/circuits, by workspace crate (scripts/ci/circuits-test.sh).
declare -A NARGO_CRATE_TESTS=(
  [shared]=73
  [deposit]=21
  [withdraw]=31
  [transfer]=51
  [split]=41
  [join]=45
  [public_claim]=36
  [withdraw_multisig]=39
  [transfer_multisig]=56
  [split_multisig]=49
  [join_multisig]=50
  [kage_lib]=92
  [swap_intent]=1
  [swap_settle]=1
  [keystore_lib]=58
  [keystore_register]=3
  [keystore_rotate]=5
  [shared_v2]=32
  [withdraw_v2]=22
  [transfer_v2]=22
  [join_v2]=13
  [deposit_v2]=12
  [split_v2]=13
  [public_claim_v2]=22
)
EDWARDS_TESTS=20
# Witness-injection harnesses under packages/prover/test-harness (scripts/run-forgery-harnesses.sh).
declare -A HARNESS_TESTS=(
  [frost-forgery]=8
  [psi-cek-forgery]=11
  [leaf-index-forgery]=7
  [msm-forgery]=4
  [point-add-forgery]=11
)
# One native-bb verified proof per mirroring harness accept path, plus the MSM probe's two consistent witnesses.
FORGERY_VERIFIED_PROOFS=6

# evm-contracts mocha suites (scripts/ci/evm-suite.sh).
declare -A EVM_PASSING=(
  [test:fast]=1108
  [test:slow]=2
)
# Gas benches in run order, each with its passing count (scripts/ci/evm-gas.sh).
GAS_BENCHES=(
  test/benchmark/Gas.bench.ts
  test/kage/KageSettlementGas.bench.ts
  test/benchmark/FrontierParity.bench.ts
)
declare -A GAS_BENCH_PASSING=(
  [test/benchmark/Gas.bench.ts]=14
  [test/kage/KageSettlementGas.bench.ts]=1
  [test/benchmark/FrontierParity.bench.ts]=1
)
FORGE_INVARIANT_TESTS=46
# Checks rehearse-local-flows.ts records on the fresh local deployment (scripts/ci/evm-rehearsal.sh).
REHEARSAL_FLOW_CHECKS=92
