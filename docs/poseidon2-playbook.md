# Poseidon2 playbook

Howl hashes with one Poseidon2 instance over the BN254 scalar field: state width 4, rate 3, the sponge whose
initial capacity word is the message length. The circuits use the vendored `poseidon` Noir library, the SDK uses
`poseidon2Hash` from `@aztec/foundation`, and the contracts use `LibPoseidon2Yul` behind `Poseidon2Lib`.

## How the instance is pinned

One set of known-answer vectors is checked in all three languages, so a changed round constant, matrix or IV
fails a test in each:

| What                                                | Noir                                                                                      | TypeScript                                                                          | Solidity                                                                                                                                           |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Arity 1, 2, 3 and 8 digests                         | `circuits/shared/src/sponge.nr` (lengths 1, 2, 3, 4, 7 and 9, equal to the vendored hash) | `wallets/src/__tests__/Poseidon2Arity.test.ts`                                      | `evm-contracts/test/poseidon-parity.test.ts`                                                                                                       |
| The raw permutation of `[1, 2, 0, 0]`               | through the digests above                                                                 | `wallets/src/__tests__/Poseidon2Arity.test.ts`                                      | through the digests above                                                                                                                          |
| Tagged sponge, note core and leaf, rule slot        | `circuits/shared/src/sponge.nr`, `note.nr`, `rule.nr`                                     | `wallets/src/__tests__/note.test.ts`                                                | `evm-contracts/test/note-lib.test.ts`                                                                                                              |
| Keystreams and the sender record stream             | `circuits/shared/src/sponge.nr`, `mint.nr`                                                | `wallets/src/__tests__/note.test.ts` (keystreams), `record.test.ts` (record stream) | none: no contract computes either stream; `evm-contracts/test/note-lib.test.ts` checks the completion addition and the record's keccak `data_hash` |
| Depth-32 LeanIMT roots for 16, 17, 33 and 40 leaves | `circuits/shared/src/lib.nr`                                                              | `wallets/src/merkle/LeanIMT.ts` (vector source)                                     | `evm-contracts/test/merkle-tree.test.ts`                                                                                                           |

## Where it carries soundness

`call_sites_have_distinct_capacity_words` in `circuits/shared/src/tags.nr`, and the matching test in
`wallets/src/__tests__/note.test.ts`, list every Poseidon2 call of the note format as (tag, input count) and fail
when two sites share a capacity word `count * 2^64 + tag`. The sites, by what a weakness would expose:

| Purpose                 | Inputs | Tag                       | A collision or preimage would let an attacker |
| ----------------------- | ------ | ------------------------- | --------------------------------------------- |
| note core               | 7      | `CORE`                    | open one leaf as two notes                    |
| note leaf               | 3      | `LEAF`                    | open one leaf as two notes                    |
| tree node               | 3      | none; input 2 is level    | prove membership of an absent leaf            |
| nullifier               | 3      | `NF`                      | spend one note under two nullifiers           |
| psi                     | 1      | `PSI`                     | link or forge the per-note secret             |
| owner                   | 3      | `OWNER`                   | spend a note under another key                |
| keystream, cek wrap pad | -, 1   | `ENC`, `ENC_CORE`, `WRAP` | read note contents                            |
| sender record stream    | -      | `OUT`                     | read whom a wallet paid                       |
| rule hash               | 9      | `RULE`                    | swap one rule for another                     |
| spend messages          | 4 to 7 | `MSG_*`                   | reuse a signature for another action          |
| FROST challenge         | 6      | none; input 0 is domain   | reuse a group signature                       |

## When a weakening is published

1. Classify the result: collision, second preimage, preimage, or an algebraic attack on the permutation, and the
   cost it claims at this instance's width and round count.
2. Map it to the table above. A collision result reaches the nullifier, leaf and tree rows first; a preimage result
   reaches psi and the DEM.
3. Reproduce it against the pinned vectors before acting on it.
4. Ship the replacement through the existing upgrade path: new circuits and verifiers through the
   `TimelockController` that holds the upgrader role (48 h default delay in `scripts/deploy.ts`), a new note
   version for new notes, and the current leaf hash kept for every note already in the tree, so each note stays
   spendable and every historical root stays valid.
5. Update the vectors in all three languages and the registry in the same change.
