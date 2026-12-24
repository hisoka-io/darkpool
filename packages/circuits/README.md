# Noir circuits

An earlier design of Howl's circuits, in Noir over BN254 with keys on Grumpkin. The pool's circuits are the circom
circuits in `packages/circuits-circom`; the contracts, the prover and the wallet use those alone. These crates stay as
a second reading of the same rules, with their own tests, and their hashes and keys differ from the pool's, since the
field and the curve differ.

```bash
nargo test                              # in this folder, Nargo 1.0.0
bash scripts/ci/circuits-test.sh        # at the repository root: every crate at its pinned test count
bash scripts/circuit-guards.sh          # at the repository root: vendored hashes, statement layouts, counted call sites
```

The witness-injection harnesses under `packages/prover/test-harness` test these crates and the barretenberg version CI
runs (`scripts/run-forgery-harnesses.sh`). `experimental` holds crates that only measure, built one at a time with
`experimental/run-isolated.sh`.
