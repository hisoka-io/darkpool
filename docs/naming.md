# Naming

The terms below are fixed. Code comments, user-facing strings and documentation use them as written.

## Compliance terms

| Term                 | Meaning                                                                                                                                                                                                          | In this repository                                                                                             |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| compliance key       | The public key `C` on Jubjub that every note's content key is ECDH-derived to, so a holder of its secret can decrypt every note. It reads notes and never grants spend authority. It is rotatable and versioned. | `DarkPool.rotateComplianceKey`, `ComplianceKeyRotated`; in-circuit `ScalarMul` in `MintChecks`                 |
| compliance committee | The threshold body that holds the compliance key as secret shares and decrypts only by quorum.                                                                                                                   | `ComplianceRegistry.threshold` and `committeeSize`                                                             |
| disclosure log       | The on-chain record of each disclosure step the compliance committee takes.                                                                                                                                      | `ComplianceRegistry` and its `ComplianceAction` event; `DisclosureLog` for sealed disclosures and their proofs |
| guardian chamber     | The second, independent body in the compliance design, alongside the compliance committee.                                                                                                                       | Named in the compliance design                                                                                 |

Say "compliance key", never "escrow key". The word "escrow" in this codebase refers only to funds the pool holds
for a public payer between `payPosting` and the completion or refund of that payment.

The guardian chamber is a compliance body. It is a different body from the guardian Safe in
`packages/evm-contracts/scripts/deploy.ts`, the 2-of-3 Safe that holds the emergency pause role.

## `conditions_hash`

The note field `conditions_hash` is the rule slot: 0 for a note without a rule, otherwise `H_RULE` of a typed rule
struct (`docs/design/note-format.md` section 11). The plain circuits accept 0 only (`circuits/lib/mint.circom` and
`circuits/lib/spend.circom` in `packages/circuits-circom`), and the example rule circuits accept one timelock rule.

The name describes the encoding. The typed rule struct and note version 2 both kept it, so the field reads the same in
the circuits, the prover's inputs, the wallet and the contract tests. A name that describes the role would read better
once rules other than the example ship. Candidates:

| Name                     | For                                                   | Against                                                  |
| ------------------------ | ----------------------------------------------------- | -------------------------------------------------------- |
| `spend_policy`           | Says what the slot governs: how the note may be spent | Can be misread as the policy itself rather than its hash |
| `rules_hash`             | Matches the typed rule struct it commits to           | Generic                                                  |
| `conditions_hash` (keep) | No churn                                              | Describes the encoding, not the role                     |

Recommendation: `spend_policy`, renamed together with the first rule circuit that ships. The hash takes field values and
no names, so a rename moves no leaf; it touches circuit signal names, witness types and tests in four packages.
