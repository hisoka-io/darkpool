# Hisoka Darkpool Protocol

Private transactions on EVM. Compliant by default.

Tokens are locked into shielded UTXO notes and spent with zero-knowledge proofs. The contract never learns
who owns what: ownership is proven in-circuit, so the on-chain surface only verifies proofs, tracks
nullifiers, and appends to a Merkle tree. Transactions can be relayed through a
[mixnet](https://github.com/hisoka-io/nox), and a note can pay the relay fee together with the action it pays for.
Two traders can swap notes inside the pool, and every note is readable by one rotatable compliance key.

This branch runs on circom circuits, Groth16 proofs over BLS12-381 and keys on Jubjub. Its proving keys come from a
test ceremony on one machine, and `deploy.ts` takes such keys on the local chain 31337 only. A public key ceremony is
the next milestone and opens public test networks.

## How it works

A note is a commitment to its plaintext fields, hashed with Poseidon2 into a depth-32 append-only Merkle tree.
Spending proves, in-circuit, a Schnorr signature by the key behind the note's owner field, and publishes one nullifier
per note so it cannot be spent twice. The owner is either a key or a keystore account, whose spend key can be rotated
or recovered without moving a note. Note contents are encrypted field by field with a Poseidon2 stream under a content
key derived by ECDH with the compliance key and wrapped to the recipient.

The pool takes a compliance key only with a proof that it is a point of prime order on Jubjub, and keeps the previous
key valid for a 7-day overlap after each rotation. The wallets package carries the distributed key generation that
produces the key (GJKR), and decryption by a quorum from partial decryptions with Chaum-Pedersen proofs, so no single
party holds the secret. `deploy.ts` verifies the ceremony transcript before its first transaction. The launch ceremony,
with one committee member per machine, is the next milestone.

Group-owned accounts spend with an in-circuit FROST threshold Schnorr signature, so a t-of-n group produces one
signature and the circuit verifies it like any other spend.

The specification is in [docs/design](docs/design): the [note format](docs/design/note-format.md), the
[key tree](docs/design/key-tree.md), [keystore accounts](docs/design/keystore.md),
[private swaps](docs/design/kage.md), the [kernel](docs/design/kernel.md) and the [guards](docs/design/guards.md).

## Packages

| Package                                     | What it does                                                                                        |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| [circuits-circom](packages/circuits-circom) | The pool's circuits, their key setup, the native prover and the browser prover                      |
| [wallets](packages/wallets)                 | Note format, keys and addresses, action builders, seed-only restore, FROST and threshold compliance |
| [prover](packages/prover)                   | Witness, proof and local check of every circuit, in Node through the native prover and in a browser |
| [wallet-runtime](packages/wallet-runtime)   | Pool reads, submission and a whole wallet client                                                    |
| [adaptors](packages/adaptors)               | Calldata for Uniswap v3, the bundle executor, native ether and paying a Nox exit from a note        |
| [evm-contracts](packages/evm-contracts)     | DarkPool (UUPS), verifier registry, keystore, guards, Kage settlement, Nox contracts, deployment    |
| [howl-protocol](packages/howl-protocol)     | Shared wire types: field words, proof envelope, deployment reference, circuit layouts               |
| [pss-client](packages/pss-client)           | Encrypted wallet state sync, client side                                                            |
| [pss-server](packages/pss-server)           | Encrypted wallet state sync, server side                                                            |
| [circuits](packages/circuits)               | An earlier design of the circuits, in Noir over BN254, kept with its tests                          |

## Quick start

- Node 20 (20 to 22 work), pnpm 10.24.0, [just](https://just.systems) 1.40 or later
- [circom](https://github.com/iden3/circom) 2.2.3
- Rust 1.95, for the native prover
- [Foundry 1.3.2](https://getfoundry.sh)
- [Nargo 1.0.0](https://noir-lang.org), for the Noir package

```bash
just setup    # check the toolchain, install dependencies
mkdir -p packages/circuits-circom/.tools
ln -s "$(command -v circom)" packages/circuits-circom/.tools/circom
cargo build --release --locked --manifest-path packages/circuits-circom/prover/Cargo.toml
ln -s ../prover/target/release/howl-circom-prover packages/circuits-circom/.tools/howl-circom-prover
just build    # compile circuits, TypeScript and contracts
just test     # run every package's tests; needs the proving keys, see below
```

The proving keys are large and stay out of git. The tests that make real proofs (`prover`, and the integration suites of
`evm-contracts`) read them from `packages/circuits-circom/keys`, and
[its README](packages/circuits-circom/keys/README.md) says how to make them. A new setup makes new keys and new
verifiers. These run without any key:

```bash
bash scripts/ci/circom-suite.sh                  # every circuit under its constraint ceiling, then the circuit tests
bash scripts/check-vk-identity.sh                # circuits, key hashes and verifiers against the key manifest
bash scripts/ci/test-package.sh wallets          # one package at its pinned test count
```

With the keys in place, `packages/evm-contracts/scripts/slice-local.sh` runs one payment end to end on a local chain:
deploy, shield, send, scan, withdraw and the compliance opening.
`packages/evm-contracts/scripts/rehearse-sepolia-fork.sh` runs everything on a local fork of Sepolia: the governed
deployment, two browser wallets that prove in the page, a relayer, private reads through Raven, a payment through a Nox
mesh, a swap, a group and the pool's books. Its header names the programs it needs.

## Security

Circuit soundness is the security boundary: `DarkPool.sol` has no `msg.sender` ownership checks, so every
constraint is load-bearing. The suite reflects that. Each circuit's tests change a valid witness and assert the
constraint system refuses it. `keys/manifest.json` records the hash of every constraint system, verifying key and
generated verifier, and `scripts/check-vk-identity.sh` compiles every circuit again and fails on any difference. Public
word counts, constraint ceilings, the tree depth, storage layouts and the pool's hash rules are pinned the same way.

Every point a circuit multiplies is proven to have prime order, and the compiler refuses a multiplication of a point
that was not checked. The generated verifiers call the EIP-2537 precompiles, so the target chain runs the Prague
upgrade or later.

An external audit is planned ahead of mainnet; until then, run it on test networks only.

## Related repos

- [nox](https://github.com/hisoka-io/nox) · mixnet
- [nox-sdk](https://github.com/hisoka-io/nox-sdk) · client SDK
- [docs](https://docs.hisoka.io) · protocol documentation

## License

[Apache 2.0](LICENSE)
