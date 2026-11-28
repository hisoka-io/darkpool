# htlc_spend (experimental)

A conditional-note spend prototype. A note of type CONDITIONAL commits an HTLC rule through `conditions_hash`;
its owner spends it with the hashlock preimage, or the rule's refund owner spends it once the timeout has passed.
The branch is a private witness and both branches post the same nullifier.

It sits outside the `packages/circuits` workspace on purpose: it has no verifier, no prover artifact and no
contract entrypoint. nargo 1.0 resolves a crate under `packages/circuits` against that workspace and refuses
non-members, so the crate lives here, like the forgery harnesses under `packages/prover/test-harness`.

Design, costs and the recommendation: `docs/design/programmable-notes.md`.

```sh
nargo test
nargo compile && bb gates -b target/htlc_spend.json -t evm
```
