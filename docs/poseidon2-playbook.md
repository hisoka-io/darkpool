# Poseidon2 playbook

Howl hashes with one Poseidon2 instance over the BN254 scalar field: state width 4, rate 3, the sponge whose
initial capacity word is the message length. The circuits use the vendored `poseidon` Noir library, the SDK uses
`poseidon2Hash` from `@aztec/foundation`, and the contracts use `LibPoseidon2Yul` behind `Poseidon2Lib`.

## How the instance is pinned

One set of known-answer vectors is checked in all three languages, so a changed round constant, matrix or IV
fails a test in each:

| What                                                | Noir                                     | TypeScript                                     | Solidity                                     |
| --------------------------------------------------- | ---------------------------------------- | ---------------------------------------------- | -------------------------------------------- |
| Arity 1, 2, 3 and 8 digests                         | `circuits/shared/src/poseidon2_arity.nr` | `wallets/src/__tests__/Poseidon2Arity.test.ts` | `evm-contracts/test/poseidon-parity.test.ts` |
| The raw permutation of `[1, 2, 0, 0]`               | `circuits/shared/src/poseidon2_arity.nr` | `wallets/src/__tests__/Poseidon2Arity.test.ts` | through the digests above                    |
| Depth-32 LeanIMT roots for 16, 17, 33 and 40 leaves | `circuits/shared/src/lib.nr`             | `wallets/src/__tests__/LeanImtParity.test.ts`  | `evm-contracts/test/merkle-tree.test.ts`     |

## Where it carries soundness

`wallets/src/__tests__/poseidon2Registry.test.ts` lists every Poseidon2 call in the circuits with its arity and
domain tag, and fails when a site appears, disappears, reuses a tag for a second purpose, or joins an arity that
another purpose already uses. Today's sites, by what a weakness would expose:

| Purpose                             | Arity   | Tag                                       | A collision or preimage would let an attacker |
| ----------------------------------- | ------- | ----------------------------------------- | --------------------------------------------- |
| note leaf                           | 8       | none; slot 0 is the asserted note version | open one leaf as two notes                    |
| tree node                           | 3       | none; slot 2 is the level                 | prove membership of an absent leaf            |
| nullifier                           | 2       | none                                      | spend one note under two nullifiers           |
| psi                                 | 2       | `PSI_DOMAIN`                              | link or forge the per-note secret             |
| owner                               | 2       | none                                      | spend a note under another key                |
| dem keystream, cek wrap pad         | 3, 1    | `ENC_DOMAIN`, none                        | read note contents                            |
| public memo id                      | 6       | none                                      | claim one public memo as another              |
| FROST challenge and action messages | 6, 7, 8 | `SCHNORR_DOMAIN`, `ACTION_*`              | reuse a group signature                       |

Note version 2 is planned to add a first-slot domain tag to each site; the registry's shared-arity list shrinks
with it.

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
