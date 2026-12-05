# Kage: private swaps inside the pool

Kage settles a swap between two notes of different assets without either note leaving the pool. This note describes
the two circuits and what the settlement module checks; the note format itself is `docs/design/note-format.md`.

Code:

- Noir: `packages/circuits/kage/kage_lib` (both statements, the terms commitment, the recursion pins),
  `kage/swap_intent` and `kage/swap_settle` (thin entry points), test witnesses in `packages/circuits/fixtures`.
- TypeScript: `packages/prover/src/provers/kage/` (provers, input checks, the bound hash of one side, the settle
  layout), the terms commitment and the swap messages in `packages/wallets/src/note/` (`bound.ts`, `message.ts`).
- Solidity: `NoteLib.swapActionParams`.

## 1. Shape

Four self-notes, two minted by each party. The taker proves `swap_intent` alone: it spends one input into a change
output in the input's asset and a received output in the target asset, both to itself. The maker proves
`swap_settle`, which verifies the intent proof inside, spends the maker's input in the target asset and mints the
maker's received output (in the taker's asset) and change. Each party mints only to its own owner, so neither can
redirect or shortchange the other's outputs, and neither learns the other's `psi` or leaf index. Both spends follow
the spend statement of every other spend: either owner kind (key or keystore account), the keystore root and the time
word, `parents` bound to the party's own input, the rule slot zero, every output under the current compliance key.

The intent proof is a `noir-recursive` UltraHonk proof made on bb.js (client side). The settle verifies it with
`std::verify_proof_with_type(key, proof, words, INTENT_VK_HASH, 6)`; the key is a witness the settle prover supplies,
and the compile-time `INTENT_VK_HASH` is the only thing that ties it to `swap_intent`. The settle is proved on native
bb (bb.js excludes recursion) and verified on chain by its own verifier.

## 2. Conservation and the surplus rule

Per asset, across the two proofs:

- give asset: `taker_in = give_value + taker_change` (intent); `maker_received = give_value` (settle);
- want asset: `maker_in = taker_received + maker_change` (settle).

Each party gives exactly its signed give value and receives exactly the other party's give value. That receipt must
be at least the party's own signed minimum return, and whatever lies above the minimum stays with the party that
receives it. The four outputs are the only notes a settlement creates, all self-owned, so no solver or third party
can receive any part of a swap. The taker's received value is fixed in her own proof: a better price than her intent
can only reach the maker.

## 3. Bound hashes

Each party signs its own bound hash (note-format section 7), with:

- `circuit_id` the settle circuit's router id (the intent never reaches the chain on its own);
- `submitter` the settlement module;
- `expiry` the side's own, after its proof time and at most the keystore window (`Keystore.rootWindow`, 6 h) after
  it. A side can never settle later than that window anyway, since the pool refuses an older proof time, so a
  resting Kage order lives at most 6 h and a taker re-proves to refresh it;
- `action_params = keccak256(abi.encode(ACTION_SWAP, terms_commitment))`, where
  `terms_commitment = H_SWAP_TERMS([give_asset, give_value, want_asset, min_return, salt])`;
- `data_hash` over the side's own 64-byte sender record.

The taker signs `H_MSG_SWAP_INTENT([nf, change_leaf, received_leaf, bound])` in the intent; the maker signs
`H_MSG_SWAP_SETTLE([nf, received_leaf, change_leaf, bound])` in the settle. The two leaves fix each side's whole
outcome; the bound hash fixes its terms, expiry and submitter.

The settle recomputes both terms commitments from the values it enforces (the taker's from its verified intent words
plus its minimum and salt, the maker's from its input asset, the taker's received value as its give value, the
taker's give asset, its minimum and salt) and exposes them. The settlement module recomputes both bound hashes with
`NoteLib.boundParamsHash` from those words and its own context and compares them with the two bound-hash words.
The salt keeps the terms off the chain: only the two commitments are public.

## 4. Statements

`swap_intent` (26 public words): the spend prefix `bound, time_word, ks_root, hook_root, C.x, C.y`, then
`nullifier, root, give_asset, want_asset, give_value, received_value`, then the change and received outputs as
`(leaf, eph_x, ct[5])`.

`swap_settle` (43 public words): the maker's spend prefix, then the taker's `bound, time_word, ks_root, hook_root`,
`taker_terms, maker_terms`, `taker_nf, maker_nf, root`, then taker change, taker received, maker received, maker
change. Indices: `SETTLE_LAYOUT` in `packages/prover/src/provers/kage/layout.ts`, pinned against the compiled ABI.

Both inputs open under one root (any historical root), so one root word serves both sides and both time words carry
its stamp. The two compliance keys must match. The maker's two outputs and the taker's two must use four distinct
ephemerals.

## 5. What the settlement module checks

The module is built with the pool wiring. Per side: the bound hash it recomputes equals the side's bound word; `expiry` is not past and at most
`rootWindow` after the side's `now`; `requireSpendable(ks_root, now)`; the hook root is the current or the previous
one; the root is a known root whose stamp equals the time word's `root_time`. Then both nullifiers, the four leaves
and their events, as for every spend.

## 6. Numbers (bb 5.3.0, nargo 1.0.0, `bb gates -t evm`)

| circuit     |   gates | LOG_N | public words |
| ----------- | ------: | ----: | -----------: |
| swap_intent |  15,152 |    14 |           26 |
| swap_settle | 717,190 |    20 |           43 |

Intent key: `INTENT_VK_HASH 0x1b94..3ddb`, 115 key words, 458 proof words. Settle evm proof: 322 words.
