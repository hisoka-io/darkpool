# Turnstile: a value ledger per note version, on one tree

The pool runs one or more note versions side by side. A note version is a complete circuit set (deposit,
withdraw, transfer, join, split, public claim and their FROST-multisig twins) registered under a version
number. Version 1 is the circuit set `initialize` installs. Every version shares the one Merkle tree, the one
nullifier map and the one public-memo map.

The turnstile bounds what a circuit bug can release: a version pays out at most the value that entered it, and
anyone can read that balance on chain (`poolValue(version, asset)`), the way Zcash audits each shielded pool's
supply.

## Properties

1. Each version's balance, `poolValue[version][asset]`, equals what entered that version (deposits, posted public
   memos, migration in) minus what left it (withdraws, migration out). The pool's token balance equals the sum of
   all version balances.
2. A withdraw or a migration out of version `v` succeeds only while `poolValue[v][asset]` covers it
   (`VersionInsolvent` otherwise). A broken version `v` releases at most `poolValue[v]`.
3. Every version from 2 up writes shared state under its own domain, so its writes are inert to version 1's
   circuits and to every other later version's (section "The shared-tree drain"). Version 1 and settlement
   modules write raw words; isolation of later versions from them is the launch rule in that section.
4. A retired version runs only exits: withdraw, migration out and claims of memos already bound to it.
5. Every historical Merkle root stays valid, withdraw stays its own circuit, and shield and unshield carry the same
   fees as before (none).

## State

A new ERC-7201 namespace `hisoka.darkpool.versions`
(`0xab3ee606f7215347465051a15a772413a855197c68afaa29b68d987ba6780e00`):

| member          | key                    | meaning                                           |
| --------------- | ---------------------- | ------------------------------------------------- |
| `verifierWords` | `[version][circuitId]` | verifier word of versions 2 and up                |
| `poolValue`     | `[version][asset]`     | the version's balance                             |
| `codeVersion`   | verifier code hash     | the one version allowed to use that verifier code |
| `ledgerPhase`   | none                   | unseeded / seeding / live (section "Shipping")    |

A verifier word is the verifier address in bits 0..159 and the drain-only flag in bit 160, so one storage read
returns both. Version 1's words stay in the existing `hisoka.darkpool.verifiers` slots (declared `address`,
read and written as whole words), so a pool that already holds version-1 verifiers reads each as the same
verifier with the flag clear. Tree, nullifier and memo slots keep their meaning. Storage-layout tooling sees those
slots as `address`: a later implementation must keep reading and writing them as whole words, because a write
through the declared `address` type clears bit 160 and silently un-retires version 1. A test upgrades a retired
pool to a fresh implementation and checks the flag survives.

The version is a `uint32` in every external signature, so the ABI decoder refuses any version at or above 2^32
before the pool runs. `registerVersion` reserves 0 and 1.

## Entrypoints and their ledger effect

| call                                                                                                    | version | ledger effect                                                        |
| ------------------------------------------------------------------------------------------------------- | ------- | -------------------------------------------------------------------- |
| `deposit`, `withdraw`, `privateTransfer`, `join`, `split` (+ multisig), `publicClaim`, `publicTransfer` | 1       | as below                                                             |
| `submit(version, circuitId, proof, inputs)`                                                             | any     | same paths, version selected, version-1 layouts                      |
| `publicTransferToVersion(version, ...)`                                                                 | any     | memo bound to `version`                                              |
| deposit                                                                                                 | `v`     | `poolValue[v] += value`                                              |
| withdraw                                                                                                | `v`     | `poolValue[v] -= value` (checked)                                    |
| transfer, join, split, settle                                                                           | `v`     | none                                                                 |
| public memo post                                                                                        | `v`     | `poolValue[v] += value` (the escrow is `v`'s from the post)          |
| public claim                                                                                            | `v`     | none                                                                 |
| `migratePaired(from, ..., to, ...)`                                                                     | both    | `poolValue[from] -= value`, `poolValue[to] += value`, no token moves |

Crediting a memo at post keeps the claim ledger-neutral, which matters twice: the claim's public inputs carry no
asset or value, and a retired version can still redeem the memos bound to it (a memo has no refund path).

Settlement modules (Kage) spend and mint version-1 notes, so their verifiers sit in version 1's trust base and a
drain-only version 1 closes `settle`.

## The shared-tree drain, and how one tree stays safe

A ledger alone leaves a drain open when versions share a tree and a nullifier set. It takes three calls. Version 1 is sound; version 2's verifier accepts anything.

1. An honest user deposits `D` into version 1. `poolValue[1] = D`.
2. The attacker sends a version-2 transfer whose change output is `L`, a leaf in version 1's note format for a
   note of value `X` that the attacker made up. Version 2's verifier accepts. The pool inserts `L`.
3. The attacker spends `L` with version 1's sound withdraw: `L` really is in the tree, so the proof is valid, and
   version 1's ledger pays `X <= D`. The honest user's money is gone.

The fix keeps one tree and binds each write to the version that made it. Version 1 writes raw values, exactly as
before. Version `v >= 2` writes:

| shared state    | what version `v >= 2` writes                         |
| --------------- | ---------------------------------------------------- |
| tree leaf       | `Poseidon2([VERSION_LEAF_DOMAIN, v, commitment], 3)` |
| nullifier key   | `keccak256(abi.encode(v, nullifier)) \| 1 << 255`    |
| public-memo key | `keccak256(abi.encode(v, memoId)) \| 1 << 255`       |

`VERSION_LEAF_DOMAIN = keccak256("hisoka.darkpool.version-leaf") mod p`
`= 0x1673e8e3b77b8a841c8f2c3f57964903042a936a98c55cf038d59257e6f844b4`.

Replaying the three calls:

1. Same: `poolValue[1] = D`.
2. The pool inserts `T = Poseidon2([VERSION_LEAF_DOMAIN, 2, L], 3)` in place of `L`.
3. Version 1's withdraw must open the leaf at that position as Poseidon2 over 8 note fields. That leaf is `T`, a
   3-input Poseidon2 output under a different sponge IV, so the opening needs a Poseidon2 collision. The proof
   fails and `poolValue[1]` stays `D`.

What the attacker keeps is version 2's own balance: version 2's withdraw pays up to `poolValue[2]`, which holds
only what entered version 2.

The same domains close two more paths through shared state:

- Nullifier front-run. A broken version 2 that copies an honest version-1 nullifier from the mempool would burn it
  and freeze that note. Version 2's key for the same value is a different slot, so the honest spend still lands.
- Memo cross-claim. A memo posted for version 1 lives under its raw id; version 2's claim looks under its own key
  and finds nothing (`MemoInvalid`). A version-2 key has bit 255 set, above every field element, so version 1's
  circuits (whose public inputs are canonical field elements) reach no version-2 nullifier or memo either.

Versions 2 and up are therefore isolated from each other in both directions, and version 1 is protected from every
later version.

The tag uses the same function as a LeanIMT internal node, `Poseidon2([left, right, level], 3)`. A tag equals a
node only if a subtree root equals the constant `VERSION_LEAF_DOMAIN` (a Poseidon2 preimage) and the commitment
equals a level below 32, which no Poseidon2 note commitment is. A tagged version's circuits keep this argument by
never accepting a small integer as a commitment.

### One circuit set, one version

The contract applies the version domains; today's circuits carry no version input. If the same circuit set were
registered under two versions, each note of one would open under the other as well, with a different nullifier
key, so it could be spent twice and the second version's ledger would pay. `registerVersion` therefore refuses
any verifier whose runtime code hash already belongs to another version (`VerifierInUse(verifier, version)`), and
`setVerifier` refuses version-2+ code for version 1. Version 1's code is claimed at `initialize` and every
`setVerifier`, and by `seedVersionLedger` on an upgraded pool. This is a guard against misconfiguration, keyed on
the generated verifier bytecode (the same VK and generator give the same code). The full binding is a version
public input in the tagged version's layouts, checked by the contract and used by the circuit in its leaf tag;
it lands with the first tagged circuit set.

### The one direction raw writes leave open, and the launch rule that closes it

Version 1 writes raw field elements, so a bug in version 1's own circuits could insert a leaf of the form
`Poseidon2([VERSION_LEAF_DOMAIN, 2, c], 3)` and a sound version-2 circuit would open it. Retiring version 1
narrows this to the change note of each version-1 withdraw. Settlement modules (Kage) insert raw version-1 leaves
through `settle`, so a broken module verifier reaches later versions the same way: modules share version 1's
trust base in this direction too. So "a bug in one version loses at most that version's balance" holds for every
version from 2 up; a bug in version 1 or a module can also reach later versions while version 1 writes raw. The
rule that gives every value-holding version two-way isolation: launch the live note format as a tagged version (2
or above), and keep contract version 1 for today's circuits and test networks. The launch format's circuits then open `Poseidon2([VERSION_LEAF_DOMAIN, v,
commitment], 3)` for each input, one Poseidon2 per input leaf.

## Privacy across versions

A transaction shows which version it runs (the verifier it calls), and each version's circuits open only that
version's leaves, so a spend hides among the notes of its own version. `poolValue` also publishes each version's
supply. While two versions hold value, the per-spend anonymity set is therefore split by version, against the
one-shared-pool goal; every design that isolates versions has this split, separate trees included. One tree keeps
one root history, one indexer feed and one private-retrieval index for every version, and paired migration moves
holders to the newest version so its set grows as the old one drains. Registering a second version is a
governance decision that accepts this split for a bounded transition window.

## Drain-only

`retireVersion(version)` (UPGRADER_ROLE, one-way) sets bit 160 in each of the version's ten words.

| circuit                                                                                    | drain-only version          |
| ------------------------------------------------------------------------------------------ | --------------------------- |
| withdraw, withdraw multisig                                                                | runs                        |
| migration out (`migratePaired` source)                                                     | runs                        |
| public claim of a memo bound to it                                                         | runs                        |
| deposit, transfer, join, split (+ multisig), memo post, migration in, `settle` (version 1) | `VersionDrainOnly(version)` |

Version 1's self mints leave the output owner free (shared/src/mint.nr), so its split and join could pay a third
party; they close with the rest. A version whose self mints pin `owner_out == owner_in` could reopen them.
`setVerifier` keeps the flag when it replaces a version-1 verifier.

Only `setVerifier` replaces a verifier, and only version 1's. A version from 2 up keeps the verifiers it registered
with: drain-only keeps its withdraw open, so a soundness bug there stays live (capped at its balance) and a
completeness bug blocks its exits. Either is fixed by pausing the pool and an implementation upgrade.

## Paired migration

`migratePaired(fromVersion, withdrawCircuitId, withdrawProof, withdrawInputs, toVersion, depositProof,
depositInputs)` moves one note's value between versions with no token transfer:

- `withdrawInputs` is `fromVersion`'s own withdraw (or multisig withdraw) with recipient = the pool and intent
  hash = `migrationIntent(toVersion, leaf)` =
  `keccak256(abi.encode(keccak256("hisoka.darkpool.migration"), chainid, pool, toVersion, leaf)) mod p`.
- `depositInputs` is `toVersion`'s deposit minting `leaf`, for the same asset word and value.
- The pool checks both proofs, both compliance keys and the root, spends the nullifier under `fromVersion`'s key,
  debits `fromVersion`, credits `toVersion`, inserts the change note under `fromVersion`'s domain and the new note
  under `toVersion`'s, and emits `Migrated(from, to, asset, value)`. Migration amounts are public, as at any
  turnstile.
- The intent pins the destination version and leaf, so a copied withdraw proof funds only the note it was made
  for. The plain withdraw refuses a proof that pays the pool (`WithdrawToPool`).

Each version's own circuit authorises its own side of the ledger. One-proof migration (a new version's circuit
spending an old version's note) would let the new circuit debit the old version, so the pool offers paired
migration only and every version's circuits spend only that version's notes.

## Cost

Measured with the gas benches (real proofs, `test/benchmark/Gas.bench.ts`) and stub-verifier receipts.

Version 1, real proofs (`Gas.bench.ts`, every op its own transaction):

| entrypoint                           | before    | after     | delta   |
| ------------------------------------ | --------- | --------- | ------- |
| deposit (first deposit of the asset) | 974,243   | 996,997   | +22,754 |
| withdraw                             | 1,015,039 | 1,020,797 | +5,758  |
| privateTransfer                      | 1,075,058 | 1,075,645 | +587    |
| split                                | 1,072,502 | 1,073,078 | +576    |
| join                                 | 1,017,569 | 1,018,115 | +546    |
| publicClaim                          | 962,401   | 962,946   | +545    |
| withdrawMultisig                     | 1,015,031 | 1,021,021 | +5,990  |
| transferMultisig                     | 1,075,266 | 1,075,807 | +541    |
| splitMultisig                        | 1,072,455 | 1,073,112 | +657    |
| joinMultisig                         | 1,017,481 | 1,018,079 | +598    |
| Kage settleSwap                      | 1,443,612 | 1,446,757 | +3,145  |

Same op sequence at identical tree positions, stub verifiers, before and after:

| op                            | delta, version 1 | version 2 over version 1 |
| ----------------------------- | ---------------- | ------------------------ |
| deposit, first of an asset    | +22,838          | +21,438                  |
| deposit, steady               | +5,738           | +21,438                  |
| withdraw                      | +5,830           | +21,679                  |
| privateTransfer (two outputs) | +515             | +42,664                  |
| split (two outputs)           | +516             | +42,776                  |
| join                          | +558             | +21,893                  |
| public memo post              | +7,788           | +472                     |
| public claim                  | +461             | +21,875                  |

A steady version-1 deposit or withdraw pays about 0.6% more, a private transfer about 0.05%. A version-2 output
pays one on-chain Poseidon2 for its leaf tag, about 21.4k gas per leaf. `registerVersion` 269,707 gas,
`retireVersion` 85,362, `migratePaired` 326,453 to 365,191 with stub proofs (plus two proof verifies with real
proofs).

`DarkPool` deployed bytecode 19,788 to 24,007 bytes (569 under EIP-170), with DarkPool's optimizer override at
`runs = 100` (from 200), which is what fits the seeding and verifier-code checks; the library split gives the
room the next features need. The runs change moves every action's gas slightly; the measured tables are in the
build evidence.

## Tests

- `test/behaviors/VersionLedger.test.ts`: ledger credits and debits, `VersionInsolvent`, the broken-version cap,
  memo binding both ways, leaf and key domains with the golden vector, the drain-only matrix (version 2 and
  version 1 with a settlement module), the flag surviving `setVerifier`, registration rules, the 2^32 cap through
  raw calldata, verifier code bound to one version, paired migration (success, every refusal including an unknown
  root and a stale compliance key on either half, replay), and in-place upgrade from the pre-ledger
  implementation (seeded in the upgrade call, seeded late, unseeded, and the drain flag across an implementation
  swap).
- `test/invariant/VersionTurnstileInvariant.t.sol` (forge): a sound model of version 1 against an accept-all
  version 2 on one tree, 512 runs x 64 calls per invariant. The attacker mints version-1-format leaves through
  version 2, front-runs honest nullifiers, claims version-1 memos through version 2, migrates version-2 value
  into version 1, migrates a version-1 note out of a tree it built offline, and spends everything it can open. Invariants: the attacker never takes out more than it paid
  in; every honest version-1 note and memo stays covered and every honest exit succeeds; tokens equal the sum of
  the ledgers. Planted mutations turn it red: leaf domain off (the 3-call drain above reappears), key domain
  off (a version-1 memo claimed through version 2), ledger check off, migration root check off.

Golden vector, pinned by the Solidity and TypeScript tests and reproduced with the vendored Noir Poseidon2 (the
value a tagged version's circuits compute):
`Poseidon2([VERSION_LEAF_DOMAIN, 2, 1], 3) = 0x0f59f80dc6206a9a11e3baa2bd7425a2ef3915ae3dba305fb539557148129f58`.

## Shipping

Shipping the ledger in the first mainnet deployment needs no seeding: every balance starts at zero with the pool,
and `initialize` marks the ledger live.

An in-place upgrade of a pool that already holds value runs `seedVersionLedger(assets)` (UPGRADER_ROLE) as the
upgrade's `upgradeToAndCall` payload. Until the first version from 2 up registers, version 1 is the only version,
so it owns everything the pool holds: the seed sets `poolValue[1][asset] = balanceOf(pool)` for each asset given
(open memos included, since every open memo is a version-1 memo) and claims version 1's verifier code. The pool
keeps no asset list, so governance supplies the assets from the `Deposited` and `NewPublicMemo` history; a missed
asset can be seeded by a later call. `registerVersion` refuses until the first seed (`LedgerUnseeded`) and ends
seeding (`LedgerSeeded` after it), so a seed can never count a later version's tokens as version 1's. An upgrade
without the seed payload leaves version-1 withdraws reverting `VersionInsolvent` until the seed call lands, so the
seed belongs in the upgrade transaction itself.

Rolling back to an implementation without the ledger stops the accounting and drops the drain flag from version 1's
words (that implementation reads them as `address`). A forward upgrade after a rollback starts from stale ledgers;
the supported path keeps a ledger implementation in place once a version from 2 up holds value.
