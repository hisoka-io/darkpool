# Naming

The terms below are fixed. Code comments, user-facing strings and documentation use them as written.

## Compliance terms

| Term                 | Meaning                                                                                                                                                                                                           | In this repository                                                                                 |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| compliance key       | The BabyJubJub public key `C` that every note's content key is ECDH-derived to, so a holder of its secret can decrypt every note. It reads notes and never grants spend authority. It is rotatable and versioned. | `DarkPool.rotateComplianceKey`, `ComplianceKeyRotated`; in-circuit `kem::derive_cek`               |
| compliance committee | The threshold body that holds the compliance key as secret shares and decrypts only by quorum.                                                                                                                    | `packages/wallets/src/threshold/compliance.ts`; `ComplianceRegistry.threshold` and `committeeSize` |
| disclosure log       | The on-chain record of each disclosure step the compliance committee takes.                                                                                                                                       | `ComplianceRegistry` and its `ComplianceAction` event                                              |
| guardian chamber     | The second, independent body in the compliance design, alongside the compliance committee.                                                                                                                        | Named in the compliance design                                                                     |

Say "compliance key", never "escrow key". The word "escrow" in this codebase refers only to the funds a
`publicTransfer` holds for its `publicClaim`.

The guardian chamber is a compliance body. It is a different body from the guardian Safe in
`packages/evm-contracts/scripts/deploy.ts`, the 2-of-3 multisig that holds the emergency pause role.

## Proposal: rename `conditions_hash`

The note field `conditions_hash` is reserved today: every mint constrains it to zero
(`packages/circuits/shared/src/mint.nr`, "note conditions_hash must be zero"). At the next note-format version it becomes
one slot holding the hash of a typed rule struct (spend conditions such as a timelock, a policy or a circle), so the note
layout stays frozen while the rules it can carry grow.

The current name describes the encoding. A name that describes the role would read better at every call site once the
slot carries rules. Candidates:

| Name                     | For                                                   | Against                                                  |
| ------------------------ | ----------------------------------------------------- | -------------------------------------------------------- |
| `spend_policy`           | Says what the slot governs: how the note may be spent | Can be misread as the policy itself rather than its hash |
| `rules_hash`             | Matches the typed rule struct it commits to           | Generic                                                  |
| `conditions_hash` (keep) | No churn                                              | Describes the encoding, not the role                     |

Recommendation: `spend_policy`, renamed in the same change that introduces the typed rule struct, so the rename and the
format change ship and are audited together. The field appears in the Noir note struct and its tests, the prover and
witness types, the wallet SDK and runtime, and the contract tests: about 250 references across eight packages. Renaming
it outside a format change would move circuit ABIs and witness types for no change in behaviour.
