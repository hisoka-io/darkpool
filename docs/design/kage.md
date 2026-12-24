# Kage: private swaps inside the pool

Kage settles a swap between two notes of different assets without either note leaving the pool. Each trader proves
one statement about its own note, the side statement, and the pool accepts two side proofs together as one swap.
This note describes that statement, what binds the two proofs, and what the settlement module and the pool check;
the note format itself is `docs/design/note-format.md`.

Code:

- circom: `packages/circuits-circom/circuits/kage_side.circom` (the side statement) over the shared library in
  `circuits/lib/` (`spend.circom`, `mint.circom`, `schnorr.circom`); its main is `circuits/main/kage_side.circom`.
- TypeScript: `packages/prover/src/provers/kage/swapSide.ts` (`proveSwapSide`), the order and its checks in
  `packages/wallets/src/tx/settle.ts` (`SwapOrder`, `assertSwapOrder`, `encodeSwapOrder`, `decodeSwapOrder`), the
  side assembler `assembleSwapSide` in
  `packages/wallets/src/tx/assemble.ts`, the leg and message hashes in `packages/wallets/src/note/`.
- Solidity: `kage/KageSettlement.sol` (the module), `verifiers/KageSideVerifier.sol` (generated), the pair path
  `DarkPool.settlePair` in `libraries/DarkPoolModules.sol`, `interfaces/IDarkPoolPairSettlement.sol`, and the pair
  preflight in `governance/VerifierRegistry.sol`.

## 1. Shape

Six notes: each party mints a change note and a received note to itself and one solver fee note. Both parties prove
the same circuit, each about its own input, so neither holds a witness of the other and neither learns the other's
`psi` or leaf index. A side proof on its own spends one asset and mints another: it conserves nothing alone. The pool
accepts a side proof only beside a second one whose legs cross with it (section 2), so the pair creates no value.

No proof carries a role. The trader who opens an order is called the taker and the one who fills it the maker; the
module's `taker` and `maker` arguments name the order the two sides are submitted in and nothing else.

Each spend follows the spend statement of every other spend: either owner kind (key or keystore account), the
keystore root and the time word, `parents` of both self notes bound to the party's own input, the rule slot zero,
every output under the compliance key the statement names.

## 2. The side statement

One party's proof shows, for its input note `in`:

1. the spend: authority over `in`, its inclusion under `root`, its nullifier;
2. conservation in the given asset: `in.value = change.value + fee.value + give_value`, all four below 2^128, with
   `give_value` and the received value non-zero;
3. the change and fee notes carry `in`'s asset, and the received note carries another asset;
4. change and received are self notes of the spender (`owner = self_owner(blind)`, `parents = index of in`); the fee
   note is a payment without a memo to the address the party chose, with hidden parents;
5. the three notes have pairwise different `psi`, so they have three different content keys;
6. the two legs: `give_leg = H_SWAP_LEG([in.asset_id, give_value, salt])` and
   `want_leg = H_SWAP_LEG([received.asset_id, received.value, salt])`;
7. one signature by the spend key over
   `H_MSG_SWAP_SIDE([nullifier, change_leaf, received_leaf, fee_leaf, fee_tag, give_leg, want_leg, partner,
bound_params_hash])`.

The received note is minted from nothing by this proof. What pays for it is the other side's `give_value`, which
the pool ties to it through the legs.

`partner` is a word the prover chooses: zero, or the one nullifier this side may settle with. `salt` is a uniform
non-zero field element the taker's wallet draws for each order; it seals both legs of both sides, so the legs show
neither asset nor amount, and whoever holds the salt and the terms can recompute them. The circuit takes any salt;
the wallet and the order check refuse zero.

## 3. What binds the two proofs

The pool (`DarkPoolModules._settlePair`) requires, before it checks either proof:

- A's `give_leg` equals B's `want_leg` and B's `give_leg` equals A's `want_leg`. With one salt on both sides this
  makes what each side mints as received exactly the asset and value the other side gives;
- the two nullifiers differ, so one note cannot stand behind both sides;
- both statements name the same compliance key, and it is one the pool accepts;
- each `partner` is zero or the other side's nullifier.

Conservation per asset then follows from the two proofs: in A's asset,
`A.in = A.change + A.fee + A.give` and `B.received = A.give`; the same holds with the roles swapped. Each party pays
its fee in the asset it gives, on top of what it gives.

Each side opens under its own root and carries that root's time, so a maker fills with a note of any age and neither
party waits for the other. Both roots and both root times are public words of the settlement.

## 4. Orders, partners and bound hashes

A taker's wallet assembles its side first and hands on a `SwapOrder`: the two assets and values in the taker's terms,
the salt, the expiry, the taker's nullifier and the x of the compliance key. A maker's wallet checks the order
(`assertSwapOrder`), proves its own side with the legs crossed, mints under the key the order names, and by default
names the taker's nullifier as its partner. A taker's side names no partner unless the taker asks for one, so any
holder of the order can fill it; a maker's side with a partner settles with that taker only. A side built from an
order never outlives the order.

**The order as a string.** The taker hands the order on as one string (`encodeSwapOrder`), `hisoswap1` followed by
bech32m (BIP 350, without the length limit, as the address string) over 229 bytes at fixed widths:

| field             | bytes |
| ----------------- | ----: |
| version, 1        |     1 |
| chain id          |     8 |
| pool              |    20 |
| give asset id     |    32 |
| give value        |    16 |
| want asset id     |    32 |
| want value        |    16 |
| salt              |    32 |
| expiry, seconds   |     8 |
| taker's nullifier |    32 |
| compliance key x  |    32 |

The maker's wallet reads it for the pool it settles on and its own proof time (`decodeSwapOrder`) and accepts only the
string the encoder writes for an order the side statement takes, in lower case, so an order has one spelling. Each
refusal has a typed reason: another prefix, a mistyped or corrupted string (the bech32m checksum; any single changed
character is caught), upper or mixed case, another
version, a payload of another length (a cut string, or one with anything after the last field), a field outside its
range (an asset id of 2^232 or more, a zero value, a salt or nullifier that is zero or not below the field modulus,
one asset on both legs), a compliance key x that is the x of no key of the prime-order subgroup, another chain,
another pool, and an order past its expiry. The proof time is a uint64: a reader that passes none is refused, since
a missing time compares as before every expiry. The string holds the salt, so whoever reads it can recognise the fill on
chain and, while the taker's side names no partner, fill it: it travels over a channel only the two traders and
their solver read. `decoders.test.ts` checks both this decoder and the address decoder by property.

**The solver address.** A side publishes its fee's tag for a zero fee too, so the assembler refuses a solver address
its own spending key issued on the pool, and a swap without a solver pays its zero fee to a throwaway payee
(key-tree section 6).

Each party signs its own bound hash (note-format section 7), with:

- `circuit_id` the side statement's id, 32 (`CIRCUIT_SWAP_SETTLE`; module statement ids start past the pool's
  per-circuit tables);
- `submitter` the settlement module;
- `expiry` the side's own, after its proof time and at most the keystore window (`Keystore.rootWindow`, 6 h) after
  it. The pool refuses an older proof time anyway, so a resting order lives at most the keystore window after its
  proof time, and a taker proves again to refresh it on the same note and salt. The keystore accepts a proof time
  up to `NOW_TOLERANCE` (15 min) ahead of the block;
- `action_params = keccak256(abi.encode(ACTION_SWAP))`: the terms are the two legs, which the party signs in its
  message beside this hash;
- `data_hash` over the side's own 64-byte sender record.

The signature covers the nullifier, the three leaves, the fee tag, both legs, the partner and the bound hash, so a
submitter can change none of them.

Solver fee. Each side mints its fee note itself, to the payment address its wallet was given, and signs the fee leaf
and the fee tag (the x of the payee's view key). A zero fee is allowed and still names a valid address. Anyone may
submit; the fee binds who is paid, never who submits.

## 5. Statement

`kage_side` has 34 public words: the spend prefix `bound, time_word, ks_root, hook_root, C.x, C.y`, then
`nullifier, root, give_leg, want_leg, partner, fee_tag, fee_cek_wrap`, then the change, received and fee notes as
`(leaf, eph_x, ct[5])`. Every word is an output of the circuit; the prefix words and `partner` are private inputs
copied out. Indices: `CircuitIds.PAIR_*` in Solidity and `SIDE` in `packages/evm-contracts/test/kage/pairFixtures.ts`.

## 6. On chain: the settlement module and the pool

`KageSettlement` is a pair module: the pool verifies both side proofs with the one verifier it holds for the module
(`KageSideVerifier`, generated from `kage_side` like every other verifier). It registers with the pair layout (two
nullifiers, six outputs, the pair marker in place of a module word count) and no proof-time rule of its own. A pair
module arrives or changes verifier only through `VerifierRegistry.registerPairModule` and
`replacePairModuleVerifier`, under the governor's delay floors. The registry's preflight takes three side proofs:
both sides of one swap and a side of another. Each must pass a circuit verifier's preflight alone, and the pool's
pair check must accept the matching pair, refuse one side standing for both, and refuse the pair whose legs differ.

A pair verifier accepts a statement that conserves nothing alone, so the pool keeps it out of every one-proof path,
by address and by code hash and for good: `settle` and every one-proof module refuse it, no circuit slot takes it,
and a pair module is refused a verifier that a circuit slot already holds. No circuit statement and no one-proof
module layout has 34 words.

The module, per side: rebuilds the bound hash with `NoteLib.boundParamsHashFor` from this chain, the pool, the side
statement id, itself as submitter, the side's expiry and record (calldata), and refuses a mismatch; refuses an expiry
in the past, or more than the keystore window after the side's proof time; emits the side's sender record. It
refuses a note already spent before the pool verifies anything. After the pool settles it emits
`SolverFeeNote(tag, leaf, cekWrap)` for each fee note, so the payee finds the pool's `NewNote` for that leaf under
its view key.

The pool (`DarkPool.settlePair`): the checks of section 3; then per side the checks every spend statement gets under
that side's own root (the time word's root time equals the root's stamp, `requireSpendable(ks_root, now)` on the
pool's spend keystore, the hook root current or the previous one inside its overlap); canonical words and both
proofs; then both nullifiers and the six leaves with their events. A settlement is the record a relayer fee pairs
with, like every other action: the first side's bound hash and nullifier.

The pool reads no bound hash, expiry or submitter from a side statement: it relies on the module for all three, so a
pair verifier serves exactly one module.

## 7. What an observer sees

Two nullifiers, six leaves with their ciphertexts, both legs twice, the partner words, both fee tags, two roots with
their times, and two proof times on the hour grid. From the calldata: each side's expiry and its 64-byte sender
record, and the order in which the two sides were submitted. From the module's events: which leaf is each side's fee
note, with its tag and wrapped key. By default the side whose partner is zero is the opener; a taker may name a
partner too. The legs open only to a holder of the salt. Each root time is the pool's stamp of that root, which is
finer than the proof time.

## 8. Numbers (circom 2.2.3 at O2, Groth16 over BLS12-381)

| circuit   | constraints | domain | public words |
| --------- | ----------: | -----: | -----------: |
| kage_side |      39,468 |   2^16 |           34 |

Gas of one `settleSwap` with two real proofs on a fresh pool (`KageSettlementGas.bench.ts`, hardhat network). The
verifier runs twice, once per side. A proof is random, so a run differs from the next by a few hundred gas.

| part                                   |       gas |
| -------------------------------------- | --------: |
| total                                  | 1,357,402 |
| module checks (two bound hashes, etc.) |    29,138 |
| verify (`KageSideVerifier`, twice)     |   875,726 |
| pool settle without verify             |   381,358 |
