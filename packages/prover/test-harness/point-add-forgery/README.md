# Point-addition and scalar-slice forgery harness

Test-only. Not a production circuit and not a member of `packages/circuits`, so it stays out of the circuit
`nargo test` run and the circuit-guard call-site baselines.

## What it closes

Every scalar multiplication in the circuits runs the vendored twisted-Edwards addition `add_internal`
(`packages/circuits/vendor/noir-edwards/src/lib.nr`). Its output `(x, y)` and `lambda = x1*x2*y1*y2` come from an
unconstrained hint, bound by three asserts:

- `x * (1 + d*lambda) == x1*y2 + y1*x2`
- `y * (1 - d*lambda) == y1*y2 - a*x1*x2`
- `lambda == x1*x2*y1*y2`

The circuits' own tests build that hint honestly, so they cannot tell whether a binding is missing. This harness
feeds a forged hint. With the `lambda` assert removed, a prover solves the two output equations for any target
`x`, so every addition, and with it every scalar multiplication result, becomes prover-chosen: an output not
bound to its inputs, the under-constrained variable-base scalar multiplication class.

The second pair covers `ScalarField<N>::from` for `N < 64` (`vendor/noir-edwards/src/scalar_field.nr`). That
path range-checks no slice to 4 bits. Moving 16 out of one digit into the next as 256 keeps the integer and
satisfies the binding `acc - skew == x`, with a slice of 128 or more. The 16-entry Straus table read in `mul` is
what rejects it, so the slices stay sound only while they are used as indices into a 16-entry table.

## Run

```bash
cd packages/prover/test-harness/point-add-forgery
./check-byte-identity.sh     # the mirrors still match the vendored constraint code
nargo test                   # the differential (11 tests)
./run-gold-standard.sh       # bb prove + verify of the ACCEPTED forgery under the ablated binding
```

## What the tests establish

| test                                                                                     | establishes                                                           |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `mirror_matches_the_vendored_addition_on_an_honest_hint`                                 | the mirrored body accepts an honest hint and returns the vendored sum |
| `the_forged_hint_reaches_an_attacker_chosen_x`                                           | the forgery is real: its `x` is the target `5P`, not `P + 2P`         |
| `forgery_rejected_by_the_lambda_binding`                                                 | **production guard**: the forged hint is rejected                     |
| `forged_hint_passes_every_assert_except_the_lambda_binding`                              | **the differential**: the same hint passes both output asserts        |
| `forged_x_under_the_honest_lambda_rejected`, `forged_y_under_the_honest_lambda_rejected` | each output assert binds its coordinate                               |
| `ablated_rig_still_accepts_an_honest_addition`                                           | the ablated rig is not "reject everything"                            |
| `ablated_rig_still_rejects_a_forged_x_under_the_honest_lambda`                           | the ablated rig is not "accept everything"                            |
| `an_out_of_table_decomposition_satisfies_the_width_63_binding`                           | the width-63 binding alone accepts an out-of-table slice              |
| `the_straus_table_read_rejects_an_out_of_table_slice`                                    | the 16-entry table read is the bound that rejects it                  |
| `the_straus_table_read_accepts_every_in_table_slice`                                     | control: the honest decomposition reads in range                      |

`check-byte-identity.sh` compares `add_binding` with the vendored `add_internal` body, `width_binding` with the
vendored width-below-64 binding, and checks that `add_binding_ablated` differs from `add_binding` only in the
neutralised `lambda` assert.
