# Poseidon2 playbook

Howl hashes with one Poseidon2 instance (eprint 2023/323) over the BLS12-381 scalar field: state width 4, S-box `x^5`,
8 full and 56 partial rounds, rate 3. The capacity word starts at `count * 2^64 + tag`, with the number of inputs and a
domain tag. The round constants and the matrix are the published ones of
[HorizenLabs/poseidon2](https://github.com/HorizenLabs/poseidon2), instance `POSEIDON2_BLS_4_PARAMS`.

Three implementations compute it: `packages/circuits-circom/circuits/lib/poseidon2.circom` and `sponge.circom` in the
circuits, `packages/wallets/src/crypto/Poseidon.ts` and `src/note/sponge.ts` in the wallet, and
`packages/evm-contracts/contracts/Poseidon/LibPoseidon2Yul.sol`, used by the pool's tree and by `NoteLib`, in the
contracts.

## How the instance is pinned

The same answers are checked in all three, so a changed round constant, matrix or capacity word fails a test in each.
Test paths start at `packages/circuits-circom/test`, `packages/wallets/src/__tests__` and
`packages/evm-contracts/test`.

| What                                                 | circom                                           | TypeScript                                       | Solidity                                         |
| ---------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------ | ------------------------------------------------ |
| The published answer for the permutation `[0,1,2,3]` | `poseidon2.test.ts`                              | `Poseidon2Arity.test.ts`                         | `poseidon-parity.test.ts`                        |
| Untagged digests by input count                      | `sponge.test.ts` (0 to 9 words)                  | `Poseidon2Arity.test.ts`                         | `poseidon-parity.test.ts`                        |
| Tagged digests, note core and leaf, rule slot        | `sponge.test.ts`, `note.test.ts`, `rule.test.ts` | `note.test.ts`, `sponge.test.ts`, `rule.test.ts` | `note-lib.test.ts`                               |
| Keystreams                                           | `sponge.test.ts`                                 | `note.test.ts`, `sponge.test.ts`                 | none: no contract computes a stream              |
| Merkle nodes with the lean rule                      | `tree.test.ts`                                   | `noteTree.test.ts`                               | `merkle-tree.test.ts` (roots of 16 to 40 leaves) |

The contracts add two independent checks: `poseidon-parity.test.ts` compares the Yul code with a slow reference that
holds its own copy of the constants, and the Foundry suite `test/invariant/Poseidon2Differential.t.sol` does the same on
thousands of random states. The circom vectors come from a separate Python model, stored under
`packages/circuits-circom/test/vectors`.

## Where it carries soundness

The tests `gives every hash call site of the format its own capacity word` in
`packages/circuits-circom/test/tags.test.ts` and `gives every Poseidon2 call site its own capacity word` in
`packages/wallets/src/__tests__/note.test.ts` list the Poseidon2 calls of the note format as (tag, input count) and fail
when two sites share a capacity word. The sites, by what a weakness would expose:

| Purpose                     | Inputs | Tag                                              | A collision or preimage would let an attacker |
| --------------------------- | ------ | ------------------------------------------------ | --------------------------------------------- |
| note core                   | 7      | `CORE`                                           | open one leaf as two notes                    |
| note leaf                   | 3      | `LEAF`                                           | open one leaf as two notes                    |
| tree node, both trees       | 3      | none; input 2 is the level                       | prove membership of an absent leaf            |
| nullifier                   | 3      | `NF`                                             | spend one note under two nullifiers           |
| psi                         | 1      | `PSI`                                            | link or forge the per-note secret             |
| owner, key or account       | 2, 3   | `OWNER`, `HANDLE`, `OWNER_ACCOUNT`               | spend a note under another key                |
| owner tag                   | 2, 3   | `RECOVERY`, `OWNER_AUTHORITY`                    | open an owner with another recovery word      |
| keystream, CEK wrap pad     | -, 1   | `ENC`, `ENC_CORE`, `WRAP`                        | read note contents                            |
| sender record stream        | -      | `OUT`                                            | read whom a wallet paid                       |
| rule hash                   | 9      | `RULE`                                           | swap one rule for another                     |
| spend messages              | 4 to 9 | `MSG_*`                                          | reuse a signature for another action          |
| swap leg                    | 3      | `SWAP_LEG`                                       | settle a swap on other terms                  |
| keystore account and leaf   | 2 to 6 | `KS_ACCOUNT`, `KS_KEY`, `KS_RECOVERY`, `KS_LEAF` | open an account's leaf under another key      |
| Schnorr and FROST challenge | 6      | none; input 0 is the domain                      | reuse a signature                             |

The tags and their labels are listed in `docs/design/note-format.md` section 3. The wallet's key derivation uses the
same sponge under its own labels (`packages/wallets/src/keys/labels.ts`).

## When a weakening is published

1. Classify the result: collision, second preimage, preimage, or an algebraic attack on the permutation, and the
   cost it claims at this instance's width, field and round count.
2. Map it to the table above. A collision result reaches the nullifier, leaf and tree rows first; a preimage result
   reaches psi and the keystream.
3. Reproduce it against the pinned vectors before acting on it. A break that yields a forged proof or an
   unbacked spend is condition C1 or C2 of the freeze triggers (`docs/freeze-triggers.md`).
4. Replace the instance in the circuits, the wallet, the contracts and the vectors in one change, with a new note
   version, and run the key setup again. A pool's leaves, roots and escrows are made with its tree hash, so the
   replacement is a fresh pool: users withdraw from the old one and deposit into the new one. The two upgrade scripts
   refuse an implementation with another tree, leaf or escrow hash (`docs/deploy.md`).
