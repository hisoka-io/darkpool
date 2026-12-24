# MULTI_SCALAR_MUL forged-witness probe

Test-only. Not a production circuit, not a workspace member of `packages/circuits`.

## What it pins

Noir's `multi_scalar_mul`, the native Grumpkin scalar multiplication, compiles to one `MULTI_SCALAR_MUL` black box,
and every Grumpkin key operation of the Noir circuits in `packages/circuits` calls it. The probe has the spend
signature check's shape, `z*G + e*P` over the generator and a variable base; the forgeries target the generator term
and the output. Its soundness lives in barretenberg, not in Noir source: the scalar arrives as two raw field limbs
`(lo, hi)`, and the circuit trusts the backend to constrain them and the output. This probe pins three properties on
the bb version CI runs, so a bb upgrade that drops any of them fails here first:

1. each limb is below 2^128 (otherwise `(lo + 2^128, hi - 1)` aliases the scalar `(lo, hi)`);
2. the scalar `lo + hi * 2^128` is below the Grumpkin group order q (otherwise `s + q` aliases `s`);
3. the output is the true product (otherwise the prover picks the point).

## How

The ACVM solver refuses all three witnesses, so `nargo test` can only pin the solver
(`acvm_rejects_lo_limb_at_2_128`, `acvm_rejects_hi_limb_at_2_128`, `acvm_rejects_scalar_at_or_above_q`).
`run-gold-standard.sh` goes past it: `forge-witnesses.mjs` executes the probe honestly, decompresses the witness,
patches the limb or output words, and recompresses it. Native bb then proves and verifies each witness:

| witness              | change                                             | must       |
| -------------------- | -------------------------------------------------- | ---------- |
| `honest`             | none                                               | verify     |
| `control-repatched`  | limbs and output moved together to `s + 1`         | verify     |
| `forged-lo-limb`     | `lo + 2^128`, `hi - 1`, output unchanged           | be refused |
| `forged-hi-limb`     | `hi + 2^128`, output `(s + 2^256 mod q) * G + e*P` | be refused |
| `forged-scalar-ge-q` | canonical limbs of `s + q`, output unchanged       | be refused |
| `forged-output`      | limbs unchanged, output `(s + 1) * G + e*P`        | be refused |

The control is what makes the rejections load-bearing: the same patching yields a verifying proof when the
witness is consistent. `check-acir-shape.sh` pins the compiled ACIR to `expected-acir.txt`: one
`MULTI_SCALAR_MUL` over the raw parameters (two terms) and nothing else, so the refusals come from barretenberg. Noir 1.0
drops an explicit `assert_max_bit_size::<128>()` on a limb that feeds the black box, which is the compiler itself
relying on property 1.

## Run

```bash
./check-acir-shape.sh       # anti-drift
nargo test                  # ACVM refusals
./run-gold-standard.sh      # native bb (BB_NATIVE_PATH or ~/.bb/bb) and node with the prover's node_modules
```

All three run from `scripts/run-forgery-harnesses.sh`; CI runs the first two in the job "Circuits (Noir)" and all three
in "Noir forgery controls".
