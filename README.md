# Hisoka Darkpool Protocol

Private transactions on EVM. Compliant by default.

Tokens are locked into shielded UTXO notes and spent with zero-knowledge proofs. The contract never learns
who owns what: ownership is proven in-circuit, so the on-chain surface only verifies proofs, tracks
nullifiers, and appends to a Merkle tree. Transactions can be relayed through a
[mixnet](https://github.com/hisoka-io/nox), and every note is readable by one rotatable compliance key. Private
in-pool swaps and a compliance key held as threshold shares by a committee are the next milestones on this note
format.

## How it works

A note is a commitment to its plaintext fields, hashed with Poseidon2 into a depth-32 append-only Merkle tree.
Spending proves, in-circuit, a Grumpkin Schnorr signature by the key behind the note's owner field, and
publishes one nullifier per note so it cannot be spent twice. Note contents are encrypted field by field with a
Poseidon2 stream under a content key derived by ECDH with a rotatable compliance key and wrapped to the
recipient. The pool stores the compliance key as a Grumpkin point, checks that it lies on the curve, and keeps the
previous key valid for a 7-day overlap after each rotation. The wallets package carries a per-party GJKR
distributed key generation over Grumpkin; the launch ceremony that produces the compliance key from it, and
quorum decryption from Chaum-Pedersen-checked partial decryptions, are the next milestones.

Group-owned accounts spend with an in-circuit FROST threshold Schnorr signature over Grumpkin, so a
t-of-n group produces one signature and the circuit verifies it like any other spend.

## Packages

| Package                                 | What it does                                                                                   |
| --------------------------------------- | ---------------------------------------------------------------------------------------------- |
| [circuits](packages/circuits)           | Noir crates for deposit, withdraw, transfer, split, join and public claim, on a shared library |
| [wallets](packages/wallets)             | Note format, Grumpkin keys, FROST signing, Poseidon2 sponges and stream cipher                 |
| [prover](packages/prover)               | UltraHonk proving via bb.js, plus native bb for the optimized Solidity verifiers               |
| [adaptors](packages/adaptors)           | DeFi intent encoding (Uniswap V3)                                                              |
| [evm-contracts](packages/evm-contracts) | DarkPool (UUPS), ComplianceRegistry, BundleExecutor, MerkleTreeLib, Nox contracts              |

## Quick start

- Node 20
- pnpm 10
- [Nargo 1.0.0](https://noir-lang.org)
- [Foundry](https://getfoundry.sh)

```bash
just setup    # install deps, check toolchain
just build    # compile circuits + contracts + ts
just test     # run everything
```

Each circuit's verification-key hash is pinned in `packages/prover/scripts/circuits.js`, and
`scripts/check-vk-identity.sh` recompiles every circuit and fails on any drift. The pool's verifiers are generated
from these circuits with the pool wiring, the next milestone.

## Security

Circuit soundness is the security boundary: `DarkPool.sol` has no `msg.sender` ownership checks, so every
constraint is load-bearing. The suite reflects that. Each circuit's tests mutate a valid witness and assert the
constraint system rejects it. The frozen seams (verification-key pins, public-input layout, tree depth) are pinned
by checks that fail on drift. The Poseidon2 hash library is vendored in-tree at a pinned commit and frozen by a hash
manifest, so a moved upstream tag cannot silently change a circuit.

An external audit is planned ahead of mainnet; until then, run it on test networks only.

## Related repos

- [nox](https://github.com/hisoka-io/nox) · mixnet
- [nox-sdk](https://github.com/hisoka-io/nox-sdk) · client SDK
- [docs](https://docs.hisoka.io) · protocol documentation

## License

[Apache 2.0](LICENSE)
