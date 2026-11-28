# Avoid list

Design patterns from other shielded systems that Howl keeps out, with the reason and what Howl does instead. A change
that reintroduces one of them needs a written case that it beats the reason given here. Rows marked **rule** are
constraints on the next key, memo or yield design; the rest describe the code in this repository.

## Tree, nullifiers and notes

| Pattern                                                                   | Why Howl avoids it                                                                          | What Howl does                                                                                                                           |
| ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Tree numbers (several trees, a root per tree)                             | Splits the anonymity set across trees and adds a second index to every path and parent      | One append-only depth-32 LeanIMT (`TREE_DEPTH`, `packages/circuits/shared/src/lib.nr`); `parents` carries leaf indices only              |
| Short root windows                                                        | A wallet that is offline, slow or proving on a phone loses its proof when its root ages out | Every inserted root stays valid forever (`MerkleTreeLib.isKnownRoot`, never cleared)                                                     |
| Deriving a new note's randomness from the nullifier of the note it spends | Needs one-in-one-out actions, and the contract already assigns every leaf its position      | Each note's `psi` comes from its own fresh content key: `psi = Poseidon2(cek, PSI_DOMAIN)`                                               |
| Deriving each note's `psi` from the previous one                          | One secret then links a whole future of notes                                               | Same: a fresh content key per note                                                                                                       |
| Public fields inside notes                                                | A public field turns a private note into a tagged one and shrinks the set it hides in       | All eight note fields are private; the leaf is a Poseidon2 commitment to the plaintext                                                   |
| Revealing the sender to the recipient                                     | The recipient learns who paid, or which note paid                                           | Transfer ciphertexts carry no sender address, and transfer memos carry the `PARENTS_HIDDEN` sentinel in place of the sender's leaf index |
| Spend authority split across two generators                               | Extra curve machinery for a split that hash composition gives for free                      | `owner = Poseidon2(pk)`; spend proves the BabyJubJub scalar behind `owner`                                                               |

## Keys and addresses

| Pattern                                    | Why Howl avoids it                                                                         | What Howl does                                                                                                                |
| ------------------------------------------ | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| A second key curve                         | Every extra curve operation in a circuit costs gates on every spend                        | BabyJubJub for every note key, including FROST group keys                                                                     |
| Key registration tied to an EVM address    | Links the private account to a public one on chain                                         | No on-chain key registry; addresses are derived in the wallet                                                                 |
| A nullifier key derived from a viewing key | Whoever can view could then see every spend, which rules out an incoming-only viewing tier | **Rule** for the nullifier-key design                                                                                         |
| One key for every power                    | One leaked key then opens reading, spending and discovery together                         | **Rule** for the key redesign: one key per power                                                                              |
| Keys that can never rotate                 | A leaked key stays live forever                                                            | The compliance key rotates with versions (`rotateComplianceKey`); **rule** for user keys: a rotation path in the key redesign |

## Delivery, payments and memos

| Pattern                                    | Why Howl avoids it                                                                   | What Howl does                                                                                                                  |
| ------------------------------------------ | ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- |
| Off-chain or unproven delivery             | A recipient can be handed a note that never existed, or never receive one            | The note ciphertext is computed inside the proof and emitted on chain with the leaf                                             |
| Mandatory claim steps for private payments | An extra transaction per payment, and a timing link between payment and claim        | A private transfer mints the recipient's spendable note directly; only the public-to-private path settles through `publicClaim` |
| A cleartext per-recipient list             | Publishes who gets paid                                                              | Discovery by tags the wallet derives locally; the chain holds no list of recipients                                             |
| Clue keys for fuzzy detection              | Statistical, traffic-dependent privacy, and a detection key baked into every address | Discovery tags read through private information retrieval (Raven) for exact query privacy                                       |
| Memos not bound by the proof               | A relayer or server can swap the memo the payer meant to send                        | **Rule** for the memo design: memo words are proven                                                                             |

## Compliance and operations

| Pattern                                             | Why Howl avoids it                                                 | What Howl does                                                                                                                                                                                    |
| --------------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One compliance key inside a TEE                     | One hardware vendor and one machine become the whole trust model   | Decryption runs by quorum over verified partial shares (`packages/wallets/src/threshold/compliance.ts`); off the test chains the deploy script accepts only the compliance committee's public key |
| Committee decryption in the normal transaction path | Every transfer would then depend on a live committee               | Each transaction is self-contained; the compliance committee acts only on disclosure                                                                                                              |
| Operator proving by default                         | The operator sees every witness                                    | Clients prove locally with bb.js                                                                                                                                                                  |
| Yield from token emissions                          | Emission-funded yield decays and draws a crowd that leaves with it | **Rule** for the yield design: real yield only                                                                                                                                                    |
