# Kage and DeFi: order notes, settlement shape, accounts and relayer pay

Design note with a measured prototype. It covers private trading on Kage (order notes for offline makers, RFQ block
trades, the settlement shape, a claim step, an opt-in batch lane, the wallet and solver side), DeFi access (adaptors,
per-action EIP-7702 accounts, shadow accounts, one shared executor) and two payment questions (a relayer paid when the
action fails, an in-circuit fee output). Costs are measured unless marked [estimate].

Toolchain for every number: nargo 1.0.0, bb 5.3.0 (`--optimized` ZK verifiers, `-t evm` proofs), Hardhat on chain
31337, solc 0.8.28 cancun. Gas figures for the same code move by a few hundred gas between runs, because proof bytes
and quote timestamps change the calldata.

## 1. Summary

| topic                         | recommendation                                                                                                                        | measured cost                                                                                                                                         |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Order notes (offline makers)  | Build next, on the existing settlement hook, as the Kage path for resting limit orders whose maker goes offline                       | fill circuit 37,372 gates, LOG_N 16; fill 1,311,693 gas near an empty tree (about 2.1M on a mature tree [estimate]); placement about 1.07M [estimate] |
| Settlement shape              | Order notes for resting liquidity; recursive `swap_settle` for solver-quoted swaps and RFQ until halves are measured                  | swap_settle 723,869 gates, LOG_N 20; `settleSwap` 1,443,600 gas                                                                                       |
| RFQ block trades              | Default to the recursive Kage path (the market maker is online and cheaper per trade); order-note quotes as an opt-in privacy variant | order-note quote about 2.38M per trade [estimate] vs 1.44M                                                                                            |
| SwapClaim-style claim step    | Fold into the note-format bump if batch pro-rata is wanted; order notes already cover offline makers                                  | design only                                                                                                                                           |
| Opt-in public-flow batch lane | Later, after order notes; fits the rules with a permissionless refund well inside 72 h                                                | design only                                                                                                                                           |
| Wallet-side caller and solver | Wallet witness builder and offline recovery built here; order book and solver daemon next                                             | TypeScript, tested                                                                                                                                    |
| Per-action EIP-7702 accounts  | Explore; gas funding is the open design point                                                                                         | design only                                                                                                                                           |
| Shadow accounts               | Same key-tree branch as per-action accounts, one persistent nonce per position                                                        | design only                                                                                                                                           |
| One shared executor           | Route adaptors through `BundleExecutor` once it gains a balance-delta re-shield primitive (new code, own audit)                       | design only                                                                                                                                           |
| Adaptors at launch            | Ship the Uniswap adaptor on its own path at launch                                                                                    | existing code                                                                                                                                         |
| Relayer paid on failure       | Already the Nox shape for action failure; close the gaps in section 13 with a gas floor plus a client-fault filter, never a catch-all | race loser 410,870 vs 939,826 gas; catch-all trial paid 33 of 111 starved limits, floor trial 0                                                       |
| In-circuit fee output         | One extra output on module circuits (Kage, orders), never on shield or unshield                                                       | about +4k gates per output [estimate]                                                                                                                 |

## 2. Fixed rules, checked for every mechanism

- One shared crowd: every mechanism here mints ordinary notes into the one tree. Order notes are CONDITIONAL notes in the
  same tree. Payback, remainder and taker outputs share that tree, and on chain they are tagged as outputs of the order
  module by `ModuleSettled` and `OrderFilled`, as any module's outputs are tagged by its events.
- Compliance only inside the transaction and its proof: every output CEK is ECDH-derived to the compliance key, so
  compliance decrypts every note these mechanisms make. Nothing adds a registry, service or waiting room to a spend.
- No freeze-capable registry in the spend path, and exits within 72 h: the fill runs through a settlement module, and
  one `PAUSER_ROLE` call (`DarkPool.disableModule`) halts it until `DEFAULT_ADMIN_ROLE` re-enables it. The order's value
  must never depend on that module to leave. So the owner-proof cancel (section 3.6) is a launch requirement and lives
  in the core spend circuits, outside any module, where a module disable cannot reach it. Built as another module, it
  would share the disable and break this rule.
- Roots valid forever: the fill proves against any known root, like every spend.
- No fees on shield or unshield: the fee output (section 14) is for module circuits only.
- Withdraw stays its own circuit and `parents` stays: no production circuit is touched; maker outputs carry
  `parents = [order_index]`.

## 3. Order notes (offline makers)

### 3.1 Property

A maker posts a limit order and goes offline. Anyone holding the order's plaintext can fill any part of it at the
maker's price or better for the maker, in one proof the taker makes alone, on the existing settlement hook. The
taker proof is a LOG_N 16 circuit; it proves in 0.75 to 0.84 s natively and 1.6 to 1.9 s with bb.js in Node on a
desktop, and phone proving is unmeasured [estimate: phone-sized]. The maker later finds its proceeds and the unfilled
remainder from chain data alone.

### 3.2 Mechanism

An order is a CONDITIONAL note (type 2) whose `conditions_hash` commits to its terms:

```
conditions_hash = Poseidon2(ORDER_RULE_DOMAIN, buy_asset, price_num, price_den, min_fill, expiry,
                            payback_owner, order_seed)          ORDER_RULE_DOMAIN = keccak256("hisoka.order.v1") mod p
```

The note's `asset_id` and `value` are the sell side. The fill needs no spend key: the terms are the spend authority
for a fill. The note's `owner` is the maker's key commitment and authorises only the cancel.

The fill circuit (`packages/circuits-experimental/order_fill`) proves, for a fill of `f` units:

1. The order note is CONDITIONAL, opens to the terms, and sits in the tree at `order_index` (LeanIMT inclusion, the
   same fold as every spend). Its nullifier is the standard `Poseidon2(psi, leaf_index)`.
2. The taker spends a STANDARD buy-asset note with an owner proof under the same root.
3. `current_timestamp < expiry`; the module registers `maxPast = 0`, so the fill lands before expiry.
4. `min_fill > 0`, `0 < f <= value`, and `f >= min_fill` unless `f` takes the whole remainder.
5. The payment `pay = taker_in - taker_change` is exactly `ceil(f * price_num / price_den)`: rounding favours the maker,
   checked as `0 <= pay * den - f * num < den` with each product below 2^192, so no field wrap.
6. Four outputs, in hook order:
   - payback: STANDARD, buy asset, value `pay`, owner `payback_owner`, parents `[order_index]`;
   - remainder: CONDITIONAL, sell asset, value `value - f`, the same `conditions_hash` and owner, parents `[order_index]`;
   - taker received: sell asset, value `f`; taker change: buy asset. Both are the taker's self-notes.
7. Payback and remainder ephemerals derive from public order data:
   `eph = Poseidon2(domain, order_seed, order_nullifier, ctr)`, with a u8 counter that skips candidates outside the
   subgroup range or with odd y (each candidate passes with probability 1/16, so a counter in [0, 256) fails with
   probability below 1e-7). The mint checks `psi = Poseidon2((eph * C).x, PSI_DOMAIN)` and the even-y tag as for any
   self-note, so compliance decrypts both outputs the usual way.
8. All four output ephemerals are distinct (no shared keystream).

Provenance: output secrets derived from an order seed, with no spend key at claim, follow Penumbra's SwapClaim
(penumbra-zone/penumbra@36a31c1, `docs/protocol/src/dex/swap.md`: the swap's `rseed` derives each output's `rseed`,
and SwapClaim carries no spend authorization signature). The concrete derivation in item 7 (salted by the order
nullifier, a rejection-sampled counter, BabyJubJub range and even-y rules) is new to Howl and goes to the outside
cryptographer review together with the v2 nullifier.

Public inputs follow the hook layout `k = 2, m = 4, e = 0`: compliance x, y, timestamp, order nullifier, taker
nullifier, root, then 4 x (leaf, eph.x, 7-word ciphertext). This is the same 42-word shape Kage uses today, so DarkPool
needs no change: the prototype registers a new module, `OrderFillSettlement`, with its own verifier.

### 3.3 Offline discovery

The maker (and the order book) watch for the order's nullifier. The fill's `OrderFilled(orderNullifier, ...)` event and
DarkPool's `NullifierSpent` both carry it. The first two `NewNote` events of that settlement are the payback and the
remainder. For each, the maker tries counters 0..255, keeps the candidate whose public x matches the event, derives
the CEK, decrypts, recomputes the leaf and checks it against the event. `recoverFill` in
`packages/wallets/src/experimental/orderNote.ts` does exactly this and is tested against a payback minted under a
non-first counter. The remainder's nullifier is again derivable from public data, so the next fill needs nothing from
the previous taker.

### 3.4 Who learns what

| actor                                  | learns                                                                                                               | can do                                                                                |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Public chain                           | that the order module settled: 2 nullifiers, 4 notes, the order nullifier in the module event, the submitter address | nothing more than for any module settlement                                           |
| Submitter (`msg.sender` of `fill`)     | it is public; a taker submitting from its own EOA links that EOA to its spent nullifier and its two outputs          | so fills go through Nox paid execution or a relayer, as every private spend should    |
| Order book (holds the order plaintext) | the terms, every fill's size and time (it can decrypt payback and remainder), the payback note's nullifier           | follow the order chain; it never learns the taker from the proof                      |
| Maker                                  | each fill's size and time                                                                                            | spend paybacks, cancel the remainder                                                  |
| Taker                                  | the order plaintext                                                                                                  | fill on the terms only; it cannot redirect or shortchange the maker                   |
| RFQ market maker (section 5)           | that the filler is whoever it sent the quote to                                                                      | link the fill to the requester's identity unless the request travelled over Nox       |
| Compliance                             | every output, as for any note                                                                                        | decrypt everything, as today; it cannot fill (the terms preimage is in no ciphertext) |
| Attacker filling first                 | nothing extra                                                                                                        | win the race for that order version; the loser reverts early and cheaply (section 13) |

The privacy cost under today's format is the payback link: anyone holding the order plaintext can compute the
payback's nullifier and see when the maker spends it. Wallet policy for today's note format: spend each payback alone
into a fresh self-note before joining it with other notes, and use a fresh `payback_owner` per order. Section 3.7 covers
what the v2 format changes.

### 3.5 Measured

| item                                                      | value                                                                                      | how                                                                                 |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------- |
| `order_fill` gates                                        | **37,372** (ACIR 22,026), LOG_N **16**                                                     | `bb gates`, verifier `LOG_N = 16`                                                   |
| `swap_settle` gates (today's maker proof)                 | 723,869, LOG_N 20                                                                          | `bb gates` on the base                                                              |
| `swap_intent` gates (today's taker proof)                 | 22,587                                                                                     | `bb gates` on the base                                                              |
| `split` gates (the base of the placement variant)         | 22,567                                                                                     | `bb gates` on the base                                                              |
| native prove, order_fill                                  | 0.75 to 0.84 s wall, 92 to 96 MiB peak RSS                                                 | `golden.sh` with bb 5.3.0                                                           |
| bb.js prove, order_fill (Node, shared desktop under load) | 1.6 to 1.9 s prove, 0.45 to 0.74 s witness, 234 to 312 MiB process RSS                     | `@aztec/bb.js` 5.3.0, `verifierTarget: "evm"`, proof verifies                       |
| proof size                                                | 8,768 bytes (Kage settle: 10,304)                                                          | native `-t evm`                                                                     |
| fill on chain, real proof, near-empty tree                | 1,311,693 gas                                                                              | `test/experimental/OrderFillSettlement.test.ts`                                     |
| fill on a mature tree (frontier near 2^20)                | about 2.14M [estimate: the Kage bench's 4-insert mature-tree delta, +827,587]              | not measured for the fill                                                           |
| race loser through the module                             | 410,870 gas                                                                                | same test                                                                           |
| race loser through a bare forwarder                       | 939,826 gas                                                                                | same test                                                                           |
| `split` on chain, near-empty tree                         | 1,072,466 gas                                                                              | `GAS_BENCH=1` `test/benchmark/Gas.bench.ts`                                         |
| place an order (split variant)                            | about 1.07M gas [estimate: split measured; the variant adds only an in-circuit terms hash] | design only                                                                         |
| `OrderFillSettlement` deployed size                       | 1,031 bytes; its verifier 16,359 (KageVerifier 18,185)                                     | Hardhat artifact                                                                    |
| Kage `settleSwap` today, same tree                        | 1,443,600 gas (verify 798,495, solver guard 28,195)                                        | `GAS_BENCH=1` `Gas.bench.ts`; breakdown from `test/kage/KageSettlementGas.bench.ts` |
| DarkPool                                                  | unchanged                                                                                  | no DarkPool edit                                                                    |

Parity: the TypeScript order module reproduces all 39 circuit output words of the circuit's partial-fill KAT, and the
on-chain golden's 42 public inputs equal the TypeScript prediction before the export accepts the proof. The KAT sits
in a three-leaf tree (genesis, order at leaf 1, taker at leaf 2) with a `payback_owner` distinct from the order owner,
so a dropped parents binding or a swapped owner changes a pinned word. The hardhat golden records the sha256 of the
circuit source and fails when the source changes without a `golden.sh` re-run, since no CI job compiles this crate.

### 3.6 What breaks, and what each depends on

- The note format today forces `conditions_hash = 0` and enables only STANDARD and MULTISIG in every mint. The fill
  mints its remainder through a local copy of the self-mint without that rule; production needs the typed rule struct
  behind `conditions_hash` and CONDITIONAL enabled in the shared mint, which belong to the note-format bump.
- Placing an order needs a mint path for a CONDITIONAL output: a split variant whose first output is the order
  [estimate: split plus one terms hash, about 23k gates; about 1.07M gas].
- Cancel (a launch requirement, section 2): an owner-proof spend of an ORDER note in the core spend circuits (split
  into a STANDARD self-note for a private exit, withdraw for a public one), never a settlement module, so a module
  disable cannot freeze it. It is accepted only when `conditions_hash` opens to `OrderTerms` under
  `ORDER_RULE_DOMAIN`, never for CONDITIONAL notes in general: widening `verify_spend` to every CONDITIONAL note would
  let the owner key alone spend any future rule kind and skip its conditions. Under a soft pause it rides whichever
  path stays open for exits (wt01-exit keeps withdraw open), so the withdraw variant matters. Cost [estimate]: one
  8-input Poseidon2 of the terms over today's split or withdraw, a few hundred gates. It changes production spend
  circuits, so it ships with the typed rule struct (row 219).
- Throughput: one fill per order version per block. Two takers racing for the same version both prove, one lands,
  the other reverts at the module's nullifier read (410,870 gas) and re-proves against the remainder. `min_fill > 0` is
  enforced in the circuit and in the TypeScript terms check, so holding the version with 1-unit fills costs the
  griefer a fill of at least the order's minimum each block.
- A full fill leaves a zero-value remainder leaf (fixed layout). It is unfillable and harmless.
- Price stops on an oracle (TWAP or a signed feed) need a public price input bound in the proof and read on chain by
  the module; that is a module word (`e = 1`) and a separate measurement.

### 3.7 Under the v2 note format (wt09, `docs/design/note-format-v2.md` at `fb01879`)

The v2 format changes what an order note needs. The fill as built does not carry over unchanged:

- Nullifier: v2 sets `nf = H_NF([(nk * C_mint).x, psi, leaf_index])` and `owner = H_OWNER([AK.x, AK.y, NK.x])`. A taker
  never holds an offline maker's `nk`, so a v2 order note as specified cannot be filled. An order needs a keyless
  nullifier rule a terms holder can compute: for example `nk_order = H(ORDER_NK_DOMAIN, order_seed)`, with the order's
  owner opened as `H_OWNER([AK_maker, NK_order])` so the fill derives `NK_order` from the terms and the cancel proves
  `ask` behind `AK_maker`. That keeps one nullifier per note under compliance rotation (`C_mint` is fixed by the leaf)
  and lets compliance compute it (`(c * NK_order).x`). It also keeps the remainder chain visible to plaintext holders,
  as today. This is a requirement handed to wt09 and needs its own review; it is not designed here.
- Payback link: the payback is a STANDARD note owned by the maker's ordinary v2 key, so its nullifier needs the
  maker's `nk`. Plaintext holders still decrypt it (the CEK is seed-derived) but can no longer see when it is spent.
  That half of the link closes under v2 with no extra mechanism.
- Note type and rule: v2 has `note_type` 0 (single key) and 1 (group) only; an order is a typed rule
  (`conditions_hash = H_RULE([ORDER, params...])`), a kind wt09 does not yet reserve (its list is TIMELOCK, POLICY,
  CIRCLE, HTLC, ESCROW, VESTING, RIPEN, EXCLUDE). Row 219 names ORDER as a later kind.
- Curve: Grumpkin (cofactor 1, every non-zero scalar valid, x-only use sign-independent, no even-y rule). The derived
  ephemeral then accepts every candidate, so the counter and its 1/16 acceptance math go away; the outputs of one
  action must have distinct `psi`, which the fill's distinct-ephemeral check becomes.
- Leaf and ciphertext: the leaf gains `c_mint_x` and is a tagged 9-input hash; self-output ciphertexts are 5 words;
  each circuit gains `bound_params_hash` as a public input. The hook layout (words per output) changes with it, so the
  module and its verifier are regenerated.

## 4. Settlement shape

Three shapes were on the table:

| shape                           | maker proof                   | taker proof          | maker online         | notes                                                                       |
| ------------------------------- | ----------------------------- | -------------------- | -------------------- | --------------------------------------------------------------------------- |
| Recursive `swap_settle` (today) | 723,869 gates, native bb only | 22,587, phone        | yes, a solver server | solver sees the taker's nullifier and root before the fill                  |
| Two hash-matched halves         | about 25k [estimate]          | about 25k [estimate] | yes                  | two proofs on chain, about +0.6M to +0.7M gas per swap unbatched [estimate] |
| Order notes (this note)         | split-sized placement, once   | 37,372, LOG_N 16     | no                   | one proof per fill, plus a placement and a cancel per order                 |

Cost per trade, near an empty tree (placement and cancel are [estimate], fill and `settleSwap` measured):

| case                                  | order notes                            | recursive Kage |
| ------------------------------------- | -------------------------------------- | -------------- |
| one trade (RFQ quote, filled once)    | place 1.07M + fill 1.31M = about 2.38M | 1.44M          |
| resting order, N fills, no cancel     | 1.07M + 1.31M \* N                     | 1.44M \* N     |
| resting order, N fills, then a cancel | 2.14M + 1.31M \* N                     | 1.44M \* N     |

Break-even: about 9 fills without a cancel, about 17 with one. Order notes are not the cheaper path per trade; they
buy an offline maker, no 723,869-gate native recursion and no solver signature.

Recommendation: order notes for resting liquidity whose maker goes offline. Keep recursive `swap_settle` for
solver-quoted swaps and as the default for RFQ, where the market maker is online anyway and pays 0.94M less per trade.
The halves shape is worth its spike (row 365's default) before either is frozen as the only 1:1 path.

## 5. RFQ block trades and intents

Default: the market maker runs the recursive Kage path; it is online for the quote, prices against an outside venue,
and settles at 1,443,600 gas. Opt-in privacy variant: the market maker mints an order note for one large trade
(`min_fill` equal to the value, a short expiry) and sends its plaintext to the requester. The trader fills it with one
proof, and the market maker never sees the trader's nullifier or root before the fill. It costs about 2.38M gas per
trade [estimate]. In both shapes the market maker knows the filler is whoever it quoted, so RFQ requests travel over
Nox and the fill is submitted through Nox or a relayer; otherwise the quote request links the trader's network
identity to the fill. A taker intent in the other direction (the large trader posts, solvers compete) is today's
`swap_intent` path or a reverse order note; both settle through the same hook.

## 6. SwapClaim-style claim step

Penumbra's claim step commits a swap and mints its outputs later, with output secrets derived from the swap's seed and
no spend key at claim (section 3.2 provenance). Order notes already give the two properties this note needs (outputs
found from the seed, no maker online). A claim step adds value for batch pro-rata (section 7), where the clearing price
is known only after the batch closes. It changes the note format (a committed swap is a new note kind), so it goes with
the format bump, with each claim bound to its own batch.

## 7. Opt-in public-flow batch lane

Pair and amounts public, swappers hidden, one clearing price per batch. Shape: each participant spends into a batch
commitment through a module; when the batch closes (minimum size or timeout), one public settlement computes the
pro-rata on chain and each participant claims its share as a fresh note. Rules: the participants stay in the one tree
(no split crowd); a permissionless refund opens at the timeout, which must sit well inside 72 h; the clearing price is
computed on chain, never in a claim circuit. A module disable must not strand committed value, so the refund rides the
core spend path as the order cancel does. Cost [estimate]: one module spend per participant plus one claim each.
Build after order notes, since it needs the claim step.

## 8. Wallet-side caller and solver service

Built here: `buildFillWitness` (the taker's full witness and the predicted 42-word vector), `planFill` (maker outputs,
rounding and every reject case as typed `OrderError`s), and `recoverFill` (offline discovery). Next: a place-order and
cancel path, an order-book service that indexes `OrderFilled` and serves order plaintext, and the solver daemon for the
recursive path (native bb, tree history per root). The maker never sees the taker's nullifier before the fill on the
order path; on the recursive path the solver does, and that path keeps it.

## 9. Per-action EIP-7702 accounts

A fresh EOA per DeFi action, delegated by EIP-7702 to one shared adapter, receives a withdraw, acts (Aave, Morpho),
and deposits the result back. Bounded session keys limit what a leaked key can do. The open design point is gas: the
fresh EOA has no ETH, so a relayer or paymaster pays, and that payer is the link to watch. Depositing a result whose
size is known only after the action needs the same balance-delta re-shield as section 11, so this rides on that
primitive rather than on `BundleExecutor` as it stands. Polymarket and Hyperliquid need a bridge design first.

## 10. Shadow accounts

A per-app pseudonym from a key-tree branch plus a nonce: one nonce held for a position that must persist (an Aave
loan), a new nonce per action otherwise. It shares the derivation with per-action accounts, so it is one wallet
feature with two policies. The persistent account links every action on that position, which is the price of the
position itself.

## 11. One shared executor

`BundleExecutor` is permissionless and runs any bound call bundle against one shielded withdraw. Routing every adaptor
through it would make the withdraw recipient the same address for every action; the external calls stay public, so it
hides which adaptor contract ran, not which protocol was touched.

It cannot host a swap that re-shields its output today. The bound calls are static calldata fixed in the intent hash at
proof time (`BundleExecutor.sol:213-219`), an approval token must be tracked (`:434-439`), and every tracked balance must
end where it started (`:279-291`). A swap's re-shield amount is known only after the swap (`UniswapAdaptor.sol:210-211`,
`:238-239` for exact input; the unused-input refund at `:270-277`, `:308-315` for exact output). A bound re-shield of a
fixed amount reverts `BalanceChanged` on any real slippage; leaving the output untracked strands the surplus in the
shared executor. The shared executor needs a new primitive: re-shield the full post-call balance of a tracked asset to
a recipient identity bound in the intent. That is new code with its own audit.

## 12. Adaptors at launch

Launch the Uniswap adaptor on its own path, as it exists. Move it and further adaptors onto the shared executor as
bundle templates once the section 11 primitive ships and is audited.

## 13. Relayer paid when the action fails

### 13.1 What already holds

`NoxEntryPoint.execute` settles the fee first (a Howl withdraw through `HowlPaymentAdapter`) and then runs the action
in a sandbox through a low-level call. An action that reverts records `actionSuccess = false` and the exit keeps its
fee (`test/nox/NoxEntryPoint.test.ts`, "retains the fee and records bounded failure when the inner action reverts").
This is the setup-phase shape the question asks for.

### 13.2 Remaining gaps

1. A sandbox revert rolls the fee back. Any revert inside the sandbox (a tracked balance that changed, a tracked asset
   whose balance read fails, too little gas) makes `_callSandbox` re-revert with `SandboxExecutionFailed`, and the
   whole transaction unwinds, fee included. A client whose execution passes the exit's simulation and reverts in the
   sandbox on chain makes the exit pay gas with no fee and keeps its fee note. The probe (`SandboxFlipAsset`) is a
   tracked asset whose balance read the client flips after simulation.

   The same rollback is what protects clients from exits: the exit picks the transaction gas limit, and the sandbox's
   `InsufficientActionGas` revert stops an exit from starving the action and still being paid. The entry point checks
   only `paymentGasLimit + actionGasLimit + 250,000`, while the sandbox needs `43,000 + 18,000` per tracked asset, up to
   two 20,000-gas balance reads per asset, and `actionGasLimit * 64/63`. So keeping the fee on every sandbox revert
   (trial X1, a catch-all) is wrong: with 16 tracked assets, a 60,000 payment budget and a 300,000 action budget, the
   committed scan (`test/experimental/NoxSandboxGrief.test.ts`, 111 gas limits from 900,000 to 2,000,000) finds 33
   limits (900,000 to 1,220,000) where X1 pays the exit and the action never runs. Today it finds none.

   Fix (trial X3, with X2): before the sandbox call, require `gasleft() >= g + g/63 + 40,000` and call the sandbox with
   exactly `g = 100,000 + 50,000 * trackedAssets + 2 * actionDataBytes + actionGasLimit * 64/63`, so an exit cannot
   starve the sandbox at all; then keep the fee only when the sandbox reverts with a client-caused selector
   (`NativeBalanceChanged`, `TokenBalanceChanged`, `TokenBalanceReadFailed`) and re-revert on anything else (an empty
   revert, `InsufficientActionGas`). The 50,000 per asset covers two balance reads at the full 20,000 cap, which is
   what makes a failed read attributable to the client's token rather than to the exit's gas. Measured: the scan finds
   0 starved limits; the flip grief now pays the exit; the honest minimum transaction gas at 16 tracked assets rises
   from 1,310,000 to 1,790,000 (a higher gas limit, not higher gas used). X1 without X2 would charge every tracked-asset
   execution without running it, because today's balance read always fails, so X2 is a hard prerequisite. The
   constants are prototype values: the tier-A builder derives them from worst cases (including actionData at
   `MAX_ACTION_CALLDATA_BYTES`) and adds a large-calldata scan.

2. Fee-note race. If the fee note is spent first, `DarkPool.withdraw` reverts after proof verification, so the exit pays
   for a full verification. An early `isNullifierSpent` read in the payment adapter on the withdraw's nullifier word
   (`publicInputs[5]`), before the withdraw, makes the loser revert before verification, the same guard
   `KageSettlement` and `OrderFillSettlement` use. Keyed on the nullifier word, not on `paymentId`, it survives row 150
   decoupling the two.
3. The sandbox's balance read builds its call word with `shl(224, selector)` on a left-aligned `bytes4`, which yields a
   zero selector, so a standard token rejects the read and every execution with tracked assets reverts at that read.
   Fix (trial X2): `mstore(ptr, selector)`. Applied as a trial patch, `NoxEntryPoint.test.ts`,
   `HowlPaymentAdapter.test.ts`, `DeployScript.test.ts` and the experimental grief tests pass;
   `NoxMixnetE2E.test.ts` needs a live mixnet and was not run.

Hand-off for X2 plus X3: two tests pin today's rollback and must be inverted into regression tests of the new
behaviour, "rolls payment and credit back when sandbox invariants fail" (`test/nox/NoxEntryPoint.test.ts`) and "a
tracked asset that flips after simulation costs the exit gas and pays no fee" (`test/experimental/NoxSandboxGrief.test.ts`).
The starvation scan stays as is and must stay green.

### 13.3 Grief economics, measured

| case                                                  | gas the honest submitter loses                                                                      | gas the griefer spends                          |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| Order fill race, module reads nullifiers first        | 410,870                                                                                             | one real fill (1,311,693), which pays the maker |
| Order fill race, bare forwarder (check after verify)  | 939,826                                                                                             | same                                            |
| Nox sandbox flip, today                               | about 473,050 with a mock fee adapter, plus the fee withdraw's proof verification with the real one | 43,318 to arm, fee kept                         |
| Nox sandbox flip, with X2 plus X3                     | none: the fee is paid                                                                               | the fee                                         |
| Nox gas starvation of the client, catch-all X1        | the client loses its fee and the action does not run                                                | the exit spends nothing extra                   |
| Nox gas starvation of the client, today or X2 plus X3 | none: the transaction reverts                                                                       | the exit pays the reverted gas                  |

Repeating the flip against an exit that re-simulates: the probe as committed has no disarm, so a simulating exit sees
it armed and refuses. A real repeat needs a resettable asset, a disarm before the exit's simulation and an arm ordered
ahead of the exit's transaction: two cheap transactions and a won ordering race per round. The economics stand
(two small transactions against about 473,000 plus a verification), with that qualification.

With the fixes the remaining loss per grief is the losing transaction's calldata and pre-checks, and a griefer must pay
for a real spend each time to cause it.

## 14. In-circuit fee output

Fees today route through a bound withdraw (Nox) and the solver's spread (Kage). An extra fee output would mint a fee
note to a treasury owner inside the module circuit: one more output on the hook (`m = 5`), about +4k gates per output
[estimate: the fill adds 14,785 gates over swap_intent, about 7k of it inclusion and hashing, the rest two mints] and
one more insert on chain. It fits module circuits (Kage, order fills) where a protocol take is wanted. It never applies
to shield or unshield. Parked until a protocol fee on Kage is decided (row 346).

## 15. Conflicts with other rows and worktrees

| item                                                                                           | conflict                                                                                                           | resolution here                                                                                                                                         |
| ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C13, row 128 (open submission, decided), Not-doing "Submitter allowlist or blocklist", row 337 | `KageSettlement` requires a staked solver's EIP-712 signature on the recursive path                                | Order fills need no signature and are open submission, so they comply. The signature on the recursive path is not resolved here: needs Jay              |
| Row 365 (trees Q6 default: halves for 1:1 swaps)                                               | Section 4 recommends order notes for resting liquidity and the recursive path for RFQ without measuring the halves | Needs Jay; the halves spike stays open and should run before freezing a 1:1 path                                                                        |
| Row 150 (wt03b-sdk: decouple paymentId from the fee nullifier)                                 | Gap 2's early check keyed on `paymentId` breaks once they differ                                                   | Re-keyed to the withdraw's nullifier word `publicInputs[5]`                                                                                             |
| Row 219 (wt09: typed rule struct, later ORDER kind)                                            | Order notes need CONDITIONAL in the shared mint, the ORDER rule kind and the rule-typed cancel                     | Owned by wt09; section 3.7 lists the requirement, including a keyless nullifier rule                                                                    |
| Row 301 (wt13: completion path for order paybacks)                                             | A second design for how paybacks are minted                                                                        | Order paybacks here are minted in the fill proof and need no completion step; wt13's path matters only for adaptor returns of unknown size (section 11) |
| Row 346 (wt16: Kage fee on fills)                                                              | Overlaps the in-circuit fee output                                                                                 | Section 14 stays a mechanism note; the fee decision is wt16's                                                                                           |
| wt01-exit (soft pause)                                                                         | Cancel must stay open under a soft pause                                                                           | Cancel rides the core spend path, with a withdraw variant (section 3.6)                                                                                 |

## 16. Reproduce

```
packages/circuits-experimental/order_fill:   nargo test            # 27 tests
                                             nargo compile && bb gates -b target/order_fill.json
                                             ./golden.sh            # witness, native proof, verifier, golden
packages/wallets:                            npx vitest run src/__tests__/experimental/orderNote.test.ts
packages/evm-contracts:                      npx hardhat test test/experimental/OrderFillSettlement.test.ts
                                             npx hardhat test test/experimental/NoxSandboxGrief.test.ts
                                             GAS_BENCH=1 npx hardhat test test/benchmark/Gas.bench.ts
```
