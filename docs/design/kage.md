# Kage: private swaps inside the pool

Kage settles a swap between two notes of different assets without either note leaving the pool. This note describes
the two circuits and what the settlement module checks; the note format itself is `docs/design/note-format.md`.

Code:

- Noir: `packages/circuits/kage/kage_lib` (both statements, the terms commitment, the recursion pins),
  `kage/swap_intent` and `kage/swap_settle` (thin entry points), test witnesses in `packages/circuits/fixtures`.
- TypeScript: `packages/prover/src/provers/kage/` (provers, input checks, the bound hash of one side, the settle
  layout), the terms commitment and the swap messages in `packages/wallets/src/note/` (`bound.ts`, `message.ts`).
- Solidity: `kage/KageSettlement.sol` (the module), `verifiers/KageVerifier.sol` (generated), the generic module
  path in `DarkPool.settle` and `DarkPoolAdmin.requireModuleStatement`, `NoteLib.swapActionParams`.

## 1. Shape

Four self-notes, two minted by each party, and one solver fee note per party. The taker proves `swap_intent` alone: it spends one input into a change
output in the input's asset and a received output in the target asset, both to itself. The maker proves
`swap_settle`, which verifies the intent proof inside, spends the maker's input in the target asset and mints the
maker's received output (in the taker's asset) and change, and mints both fee notes (section 3). Each party mints only to its own owner, so neither can
redirect or shortchange the other's outputs, and neither learns the other's `psi` or leaf index. Both spends follow
the spend statement of every other spend: either owner kind (key or keystore account), the keystore root and the time
word, `parents` bound to the party's own input, the rule slot zero, every output under the current compliance key.

The intent proof is a `noir-recursive` UltraHonk proof made on bb.js (client side). The settle verifies it with
`std::verify_proof_with_type(key, proof, words, INTENT_VK_HASH, 6)`; the key is a witness the settle prover supplies,
and the compile-time `INTENT_VK_HASH` is the only thing that ties it to `swap_intent`. The settle is proved on native
bb (bb.js excludes recursion) and verified on chain by its own verifier.

## 2. Conservation and the surplus rule

Per asset, across the two proofs:

- give asset: `taker_in = give_value + taker_change` (intent); `give_value = maker_received + taker_fee` (settle);
- want asset: `maker_in = taker_received + maker_fee + maker_change` (settle).

Each party pays its fee in the asset it gives. Each party gives exactly its signed give value, its fee included, and
receives exactly what the other party gives net of that party's fee. That receipt must be at least the party's own
signed minimum return, and whatever lies above the minimum stays with the party that receives it. The six outputs are
the only notes a settlement creates: four self-owned, and two fee notes at the values and payees the parties signed,
so a solver or third party receives exactly those two fees and no other part of a swap. The taker's received value is fixed in her own proof: a better price than her intent
can only reach the maker.

## 3. Bound hashes

Each party signs its own bound hash (note-format section 7), with:

- `circuit_id` the settle statement's id, 32 (`CIRCUIT_SWAP_SETTLE`; module statement ids start past the pool's
  per-circuit tables, and the intent never reaches the chain on its own);
- `submitter` the settlement module;
- `expiry` the side's own, after its proof time and at most the keystore window (`Keystore.rootWindow`, 6 h) after
  it. A side can never settle later than that window anyway, since the pool refuses an older proof time, so a
  resting Kage order lives at most the keystore window after its proof time, and a taker re-proves to refresh it.
  The keystore accepts a proof time up to `NOW_TOLERANCE` (15 min) ahead of the block, so counted from the moment
  an order is made its life is at most the window plus 15 min (6 h 15 min at the deployed window);
- `action_params = keccak256(abi.encode(ACTION_SWAP, terms_commitment))`, where
  `terms_commitment = H_SWAP_TERMS([give_asset, give_value, want_asset, min_return, fee_value, fee_owner, fee_tag,
salt])`, where `fee_value` is the solver fee in the give asset (zero allowed, below `give_value`), `fee_owner` the
  payee's note owner and `fee_tag` the x of the payee's view key;
- `data_hash` over the side's own 64-byte sender record.

The taker signs `H_MSG_SWAP_INTENT([nf, change_leaf, received_leaf, bound])` in the intent; the maker signs
`H_MSG_SWAP_SETTLE([nf, received_leaf, change_leaf, bound])` in the settle. The two leaves fix each side's whole
outcome; the bound hash fixes its terms, expiry and submitter.

The settle recomputes both terms commitments from the values it enforces (the taker's from its verified intent words
plus its minimum, its fee note and salt, the maker's from its input asset, the taker's received value plus its fee as
its give value, the taker's give asset, its minimum, its fee note and salt) and exposes them. The settlement module recomputes both bound hashes with
`NoteLib.boundParamsHashFor` from those words and its own context and compares them with the two bound-hash words.
The salt keeps the terms off the chain: only the two commitments are public. Each side draws a fresh random salt (a
uniform field element) for every order; the wallet and the prover refuse a zero salt, and a salt reused across
orders would let anyone who learns one order's terms test the others.

Solver fee. The settle mints each fee note itself, as a payment without a memo to the address the side's terms name
(the owner recomputed from the address, parents hidden, the payee's NK.x in the plaintext, the CEK wrapped to the
payee's view key), and takes the fee's value, owner and view-key x into that side's terms commitment. A settlement
that drops a fee leg, pays less, or pays another owner or another view key yields another terms word, so the module's
bound hash no longer matches what that side signed and the settlement is refused. A copy of a settlement landed by
anyone else mints the same fee notes to the same payees. Anyone may still submit; the fee binds who is paid, never
who submits.

## 4. Statements

`swap_intent` (26 public words): the spend prefix `bound, time_word, ks_root, hook_root, C.x, C.y`, then
`nullifier, root, give_asset, want_asset, give_value, received_value`, then the change and received outputs as
`(leaf, eph_x, ct[5])`.

`swap_settle` (61 public words): the maker's spend prefix, then the taker's `bound, time_word, ks_root, hook_root`,
`taker_terms, maker_terms`, the taker's and the maker's fee `(tag, cek_wrap)`, `taker_nf, maker_nf, root`, then taker
change, taker received, maker received, maker change, taker fee, maker fee. Indices: `SETTLE_LAYOUT` in `packages/prover/src/provers/kage/layout.ts`, pinned against the compiled ABI.

Both inputs open under one root (any historical root), so one root word serves both sides and both time words carry
its stamp. The root is the one the taker proved against, so the maker's input must already sit under it: a maker
fills with a note inserted before the order's root, and a taker anchors to a recent root so that most makers' notes
qualify. The two compliance keys must match. The six outputs must use six distinct ephemerals.

## 5. On chain: the settlement module and the pool

`KageSettlement` is a settlement module: DarkPool verifies its proofs with the verifier it holds for the module
(`KageVerifier`, generated from `swap_settle` like every other verifier). A module arrives, changes verifier or resumes
after a guardian halt only through `VerifierRegistry`, under the governor's delay floors and, after the kernel freeze,
its 30-day notice; the registry preflights the verifier on a valid settle proof (accepted, and refused once with a
statement word changed and once with a proof bit flipped). It registers with two spent notes, six outputs and six
module words (the terms commitments and each fee note's tag and wrapped CEK), and no proof-time rule of its own (the keystore window bounds both proof times).

Anyone may submit a settlement: each side's bound hash already names the module as the only submitter, the settle
statement id, its expiry and its salted terms, and each side signs its own leaves, so a submitter can neither redirect
nor reshape a swap, and each fee is bound to its side's terms (section 3).

The pool reads no bound hash, expiry or submitter from a module statement: it relies on the module for all three. So a
settle verifier serves exactly one module. A second module registered with `KageVerifier` and without these checks
could land any outstanding Kage proof, from any sender and after its expiry, until the keystore window closes (each
proof still fixes its outcome, so no value moves to anyone else). Governance keeps this invariant at registration:
one settle verifier, one module.

The module, per side: rebuilds the bound hash with `NoteLib.boundParamsHashFor` from this chain, the pool, the settle
id, itself as submitter, the side's expiry and record (calldata) and its terms word (the statement), and refuses a
mismatch; refuses an expiry in the past, or more than the keystore window (`Keystore.rootWindow`, read through the
pool's spend keystore) after the side's proof time; emits the side's sender record, maker first; after the pool settles, emits `SolverFeeNote(tag, leaf, cekWrap)`
for each fee note, taker first, so the payee finds the pool's `NewNote` for that leaf under its view key. It refuses a note
already spent before the pool verifies anything.

The pool (`DarkPool.settle`, generic for every module): the statement length; per party, the checks every spend
statement gets, over the one root: the time word's root time equals that root's stamp, `requireSpendable(ks_root,
now)` on the pool's spend keystore, the hook root is the current one or the previous one inside its overlap; the
compliance key; then the proof, both nullifiers and the six leaves with their events. A settlement is the record a
relayer fee pairs with, like every other action: the maker's bound hash and the first nullifier (the taker's).

Module statement layout (`CircuitIds.moduleStatementLength`): the first party's six spend words, four for each further
party, the module words, the nullifiers, the root, the outputs. `swap_settle` is that layout with the maker first.

## 6. Numbers (bb 5.3.0, nargo 1.0.0, `bb gates -t evm`)

| circuit     |   gates | LOG_N | public words |
| ----------- | ------: | ----: | -----------: |
| swap_intent |  15,152 |    14 |           26 |
| swap_settle | 723,079 |    20 |           61 |

Intent key: `INTENT_VK_HASH 0x2402..b337`, 115 key words, 458 proof words. Settle evm proof: 322 words.

Gas of one `settleSwap` with a real proof on a fresh pool (`KageSettlementGas.bench.ts`, hardhat network; a local
anvil prices the verify about 8,100 gas lower). The pool runs the settle body in its linked `DarkPoolAdmin` library,
which keeps `DarkPool` inside its bytecode budget:

| part                                   |       gas |
| -------------------------------------- | --------: |
| total                                  | 1,443,048 |
| intrinsic                              |    21,000 |
| calldata (proof, 61 words, two sides)  |   193,576 |
| module checks (two bound hashes, etc.) |    20,942 |
| verify (`KageVerifier`)                |   808,922 |
| pool settle without verify             |   398,608 |
