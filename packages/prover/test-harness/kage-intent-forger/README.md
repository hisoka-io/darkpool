# Kage intent forger

Test-only, for the Noir circuits. Not a workspace member of `packages/circuits`.

## What it closes

The Noir circuit `swap_settle` takes the taker's intent proof and its verification key as witnesses the settle prover
supplies and checks them with `std::verify_proof_with_type(..., INTENT_VK_HASH, PROOF_TYPE)`. The only thing that ties
that key to `swap_intent` is the compile-time `INTENT_VK_HASH` in `kage_lib`, which barretenberg compares with the
hash of the supplied key.

A tampered key, proof or public input also breaks the inner proof against its own key, so a gate built only from
those cases stays green even if the hash comparison disappeared. This crate is the case that needs the pin: a
different, valid circuit with the same public shape (`[Field; INTENT_PI_LEN]` out, nothing else public), whose honest
`noir-recursive` proof and key have `swap_intent`'s widths. Its proof can carry any intent vector, for example one
whose received-value word says the maker pays 1 unit while the relayed received leaf still commits to 50, so the
maker keeps 79 of 80 as change.

## How it is used

The crate belongs to the Noir swap circuits in `packages/circuits/kage`. The pool settles a swap from two proofs of one
circuit, with no proof inside a proof (`docs/design/kage.md`), so this case has no counterpart there. The crate compiles
on its own:

```bash
cd packages/prover/test-harness/kage-intent-forger
nargo fmt --check
nargo compile
```

Proved with bb's `noir-recursive` flavour, its proof goes to `swap_settle` as the intent proof. `swap_settle` then has
to fail verification with `Recursive Ultra Verifier: VK Hash Mismatch` in bb's log, and to verify once
`INTENT_VK_HASH` is set to this crate's key hash.
