# Kage and DeFi: order notes, settlement shape, accounts and relayer pay

Design note with a measured prototype. It covers private trading on Kage (order notes for offline makers, RFQ block
trades, the settlement shape, a claim step, an opt-in batch lane, the wallet and solver side), DeFi access (adaptors,
per-action EIP-7702 accounts, shadow accounts, one shared executor) and two payment questions (a relayer paid when the
action fails, an in-circuit fee output). Costs are measured unless marked [estimate].

Toolchain for every number: nargo 1.0.0, bb 5.3.0 (`--optimized` ZK verifiers, `-t evm` proofs), Hardhat on chain
31337, solc 0.8.28 cancun.

## 1. Summary

| topic                         | recommendation                                                                                                    | measured cost                                                    |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| Order notes (offline makers)  | Build next, on the existing settlement hook, as the default Kage path for limit orders and RFQ                    | fill circuit 37,371 gates, LOG_N 16; fill on chain 1,311,717 gas |
| Settlement shape              | Order notes for resting liquidity; keep recursive `swap_settle` for solver-quoted swaps until halves are measured | swap_settle 723,869 gates, LOG_N 20                              |
| RFQ block trades              | An RFQ quote is an order note with `min_fill` equal to its value and a short expiry                               | same as a fill                                                   |
| SwapClaim-style claim step    | Fold into the note-format bump if batch pro-rata is wanted; order notes already cover offline makers              | design only                                                      |
| Opt-in public-flow batch lane | Later, after order notes; fits the rules with a permissionless refund well inside 72 h                            | design only                                                      |
| Wallet-side caller and solver | Wallet witness builder and offline recovery built here; order book and solver daemon next                         | TypeScript, tested                                               |
| Per-action EIP-7702 accounts  | Explore behind the shared executor; gas funding is the open design point                                          | design only                                                      |
| Shadow accounts               | Same key-tree branch as per-action accounts, one persistent nonce per position                                    | design only                                                      |
| One shared executor           | Route adaptors through `BundleExecutor`                                                                           | no new code                                                      |
| Adaptors at launch            | Uniswap through the shared executor; add niche adaptors as bundle templates                                       | no new code                                                      |
| Relayer paid on failure       | Already the Nox shape for action failure; close the three gaps in section 13                                      | loser 410,930 gas vs 939,850                                     |
| In-circuit fee output         | One extra output on module circuits (Kage, orders), never on shield or unshield                                   | about +4k gates per output [estimate]                            |

## 2. Fixed rules, checked for every mechanism

- One shared crowd: every mechanism here mints ordinary notes into the one tree. Order notes are CONDITIONAL notes in the
  same tree; payback, remainder and taker outputs are indistinguishable from other module outputs on chain.
- Compliance only inside the transaction and its proof: every output CEK is ECDH-derived to the compliance key, so
  compliance decrypts every note these mechanisms make. Nothing adds a registry, service or waiting room to a spend.
- Exits never blocked beyond 72 h: an order note is fillable on its terms until expiry and must be cancellable by its
  owner at any time, so the owner-proof cancel path (section 3.6) is a launch requirement: without it an expired order
  would hold its value. The batch lane (section 7) refunds permissionlessly.
- Roots valid forever: the fill proves against any known root, like every spend.
- No fees on shield or unshield: the fee output (section 14) is for module circuits only.

## 3. Order notes (offline makers)

### 3.1 Property

A maker posts a limit order and goes offline. Anyone holding the order's plaintext can fill any part of it at the
maker's price or better for the maker, in one proof the taker makes alone (phone-sized), on the existing settlement
hook. The maker later finds its proceeds and the unfilled remainder from chain data alone.

### 3.2 Mechanism

An order is a CONDITIONAL note (type 2) whose `conditions_hash` commits to its terms:

```
conditions_hash = Poseidon2(ORDER_RULE_DOMAIN, buy_asset, price_num, price_den, min_fill, expiry,
                            payback_owner, order_seed)          ORDER_RULE_DOMAIN = keccak256("hisoka.order.v1") mod p
```

The note's `asset_id` and `value` are the sell side. The order carries no spend key: the terms are the spend authority.

The fill circuit (`packages/circuits-experimental/order_fill`) proves, for a fill of `f` units:

1. The order note is CONDITIONAL, opens to the terms, and sits in the tree at `order_index` (LeanIMT inclusion, the
   same fold as every spend). Its nullifier is the standard `Poseidon2(psi, leaf_index)`.
2. The taker spends a STANDARD buy-asset note with an owner proof under the same root.
3. `current_timestamp < expiry`; the module registers `maxPast = 0`, so the fill lands before expiry.
4. `0 < f <= value`, and `f >= min_fill` unless `f` takes the whole remainder.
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

| actor                                  | learns                                                                                                     | can do                                                                                |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Public chain                           | that a module settled: 2 nullifiers, 4 notes, the order nullifier in the module event                      | nothing more than for any module settlement                                           |
| Order book (holds the order plaintext) | the terms, every fill's size and time (it can decrypt payback and remainder), the payback note's nullifier | follow the order chain; it never learns the taker                                     |
| Maker                                  | each fill's size and time                                                                                  | spend paybacks, cancel the remainder                                                  |
| Taker                                  | the order plaintext                                                                                        | fill on the terms only; it cannot redirect or shortchange the maker                   |
| Compliance                             | every output, as for any note                                                                              | decrypt everything, as today                                                          |
| Attacker filling first                 | nothing extra                                                                                              | win the race for that order version; the loser reverts early and cheaply (section 13) |

The one privacy cost is the payback link: anyone holding the order plaintext can compute the payback's nullifier and
see when the maker spends it. Wallet policy for today's note format: spend each payback alone into a fresh self-note
before joining it with other notes, and use a fresh `payback_owner` per order. The nullifier-key change in the next
note format (`nf` includes `nk * C_mint`) closes the link with no change to this circuit beyond the format itself.

### 3.5 Measured

| item                                                      | value                                                                  | how                                                           |
| --------------------------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------- |
| `order_fill` gates                                        | **37,371** (ACIR 22,024), LOG_N **16**                                 | `bb gates`, verifier `LOG_N = 16`                             |
| `swap_settle` gates (today's maker proof)                 | 723,869, LOG_N 20                                                      | `bb gates` on the base                                        |
| `swap_intent` gates (today's taker proof)                 | 22,587                                                                 | `bb gates` on the base                                        |
| native prove, order_fill                                  | 0.75 to 0.84 s wall, 92 to 96 MiB peak RSS                             | `golden.sh` with bb 5.3.0                                     |
| bb.js prove, order_fill (Node, shared desktop under load) | 1.6 to 1.9 s prove, 0.45 to 0.74 s witness, 234 to 312 MiB process RSS | `@aztec/bb.js` 5.3.0, `verifierTarget: "evm"`, proof verifies |
| proof size                                                | 8,768 bytes (Kage settle: 10,304)                                      | native `-t evm`                                               |
| fill on chain, real proof, near-empty tree                | 1,311,717 gas                                                          | `test/experimental/OrderFillSettlement.test.ts`               |
| race loser through the module                             | 410,930 gas                                                            | same test                                                     |
| race loser through a bare forwarder                       | 939,850 gas                                                            | same test                                                     |
| `OrderFillSettlement` deployed size                       | 1,031 bytes; its verifier 16,359 (KageVerifier 18,185)                 | Hardhat artifact                                              |
| Kage `settleSwap` today, same tree                        | 1,443,612 gas (verify 798,495, solver guard 28,195)                    | `GAS_BENCH=1` `test/kage/KageSettlementGas.bench.ts`          |
| DarkPool                                                  | unchanged                                                              | no DarkPool edit                                              |

Parity: the TypeScript order module reproduces all 39 circuit output words of the circuit's partial-fill KAT, and the
on-chain golden's 42 public inputs equal the TypeScript prediction before the export accepts the proof.

### 3.6 What breaks, and what each depends on

- The note format today forces `conditions_hash = 0` and enables only STANDARD and MULTISIG in every mint. The fill
  mints its remainder through a local copy of the self-mint without that rule; production needs the typed rule struct
  behind `conditions_hash` and CONDITIONAL enabled in the shared mint, which belong to the note-format bump.
- Placing an order needs a mint path for a CONDITIONAL output: a split variant whose first output is the order
  [estimate: split plus one terms hash, about 23k gates]. Cancelling (required, see section 2) needs an owner-proof spend that accepts the ORDER
  type: today's `verify_spend` accepts STANDARD only.
- One fill per order version per block: two takers racing for the same version both prove, one lands, the other
  reverts at the module's nullifier read and re-proves against the remainder.
- A full fill leaves a zero-value remainder leaf (fixed layout). It is unfillable and harmless.
- Price stops on an oracle (TWAP or a signed feed) need a public price input bound in the proof and read on chain by
  the module; that is a module word (`e = 1`) and a separate measurement.

## 4. Settlement shape

Three shapes were on the table:

| shape                           | maker proof                   | taker proof          | maker online         | notes                                                                       |
| ------------------------------- | ----------------------------- | -------------------- | -------------------- | --------------------------------------------------------------------------- |
| Recursive `swap_settle` (today) | 723,869 gates, native bb only | 22,587, phone        | yes, a solver server | solver sees the taker's nullifier and root before the fill                  |
| Two hash-matched halves         | about 25k [estimate]          | about 25k [estimate] | yes                  | two proofs on chain, about +0.6M to +0.7M gas per swap unbatched [estimate] |
| Order notes (this note)         | none at fill time             | 37,371, phone        | no                   | one proof on chain                                                          |

Recommendation: order notes as the default for resting liquidity, limit orders and RFQ. They remove the 723,869-gate
recursion from the common path and need no solver signature. Keep recursive `swap_settle` for solver-quoted swaps
where the solver prices against an outside venue; the halves shape is worth a spike only if the recursion's native-bb
requirement becomes a blocker for solvers.

The staked-solver signature (`KageSettlement`) and open submission: an order fill needs no signature, because the
maker's terms are checked inside the proof and anyone may submit it. The signature stays on the recursive path, where
it guards a solver-chosen witness.

## 5. RFQ block trades and intents

An RFQ quote is an order note the market maker mints for one large trade: `min_fill` equal to the value (all or
nothing), a short expiry, and the quote's plaintext sent privately to the requesting trader instead of a public book.
The trader fills it with one phone proof. The market maker sees the fill's time and size and never sees the trader. A
taker intent in the other direction (the large trader posts, solvers compete) is today's `swap_intent` path or a
reverse order note; both settle through the same hook.

## 6. SwapClaim-style claim step

Penumbra's claim step commits a swap and mints its outputs later, with blinders derived from the order seed and no
spend key at claim. Order notes already give the two properties this note needs (outputs found from the seed, no maker
online). A claim step adds value for batch pro-rata (section 7), where the clearing price is known only after the
batch closes. It changes the note format (a committed swap is a new note kind), so it goes with the format bump, with
each claim bound to its own batch.

## 7. Opt-in public-flow batch lane

Pair and amounts public, swappers hidden, one clearing price per batch. Shape: each participant spends into a batch
commitment through a module; when the batch closes (minimum size or timeout), one public settlement computes the
pro-rata on chain and each participant claims its share as a fresh note. Rules: the participants stay in the one tree
(no split crowd); a permissionless refund opens at the timeout, which must sit well inside 72 h; the clearing price is
computed on chain, never in a claim circuit. Cost [estimate]: one module spend per participant plus one claim each.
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
fresh EOA has no ETH, so a relayer or paymaster pays, and that payer is the link to watch. Route the delegated call
through the shared executor (section 11) so every action shows the same delegate. Polymarket and Hyperliquid need a
bridge design first.

## 10. Shadow accounts

A per-app pseudonym from a key-tree branch plus a nonce: one nonce held for a position that must persist (an Aave
loan), a new nonce per action otherwise. It shares the derivation with per-action accounts, so it is one wallet
feature with two policies. The persistent account links every action on that position, which is the price of the
position itself.

## 11. One shared executor

`BundleExecutor` is already permissionless and runs any bound call bundle against one shielded withdraw. Routing every
adaptor through it makes the withdraw recipient the same address for every action. The external calls stay public, so
it hides which adaptor contract ran, not which protocol was touched. No new code: the Uniswap paths become bundle
templates.

## 12. Adaptors at launch

Launch with Uniswap through the shared executor and the existing Uniswap adaptor logic as a bundle template; add
niche adaptors as further templates. The bots that use them see only the shared executor and their own fresh notes.

## 13. Relayer paid when the action fails

### 13.1 What already holds

`NoxEntryPoint.execute` settles the fee first (a Howl withdraw through `HowlPaymentAdapter`) and then runs the action
in a sandbox through a low-level call. An action that reverts records `actionSuccess = false` and the exit keeps its
fee (`test/nox/NoxEntryPoint.test.ts`, "retains the fee and records bounded failure when the inner action reverts").
This is the setup-phase shape the question asks for.

### 13.2 Remaining gaps

1. A sandbox revert rolls the fee back. Any revert inside the sandbox (a tracked balance that changed, a tracked
   asset whose balance read fails, too little action gas) makes `_callSandbox` re-revert with
   `SandboxExecutionFailed`, and the whole transaction unwinds, fee included. A client whose execution passes the
   exit's simulation and reverts in the sandbox on chain makes the exit pay gas with no fee, keeps its fee note, and
   can repeat. The probe (`SandboxFlipAsset`) is a tracked asset whose balance read the client flips after
   simulation. Fix: record a sandbox revert as a failed action (`ActionOutcome(false, 0, 0)`) and keep the fee; the
   sandbox frame's own effects still unwind, so nothing stays in the sandbox. Applied as a trial patch, the probe's
   exit is paid, and the only other test that moves is the one that pins today's rollback.
2. Fee-note race. If the fee note is spent first, `DarkPool.withdraw` reverts after proof verification, so the exit pays
   for a full verification. An early `isNullifierSpent(paymentId)` read in the payment adapter, before the withdraw,
   makes the loser revert before verification, the same guard `KageSettlement` and `OrderFillSettlement` use.

3. The sandbox's balance read builds its call word with `shl(224, selector)` on a left-aligned `bytes4`, which
   yields a zero selector, so a standard token rejects the read and every execution with tracked assets reverts at
   that read. Fix: `mstore(ptr, selector)`. Applied as a trial patch, every Nox test passes.

### 13.3 Grief economics, measured

| case                                                 | gas the honest submitter loses                                                                | gas the griefer spends                          |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| Order fill race, module reads nullifiers first       | 410,930                                                                                       | one real fill (1,311,717), which pays the maker |
| Order fill race, bare forwarder (check after verify) | 939,850                                                                                       | same                                            |
| Nox sandbox flip, today                              | 473,053 with a mock fee adapter, plus the fee withdraw's proof verification with the real one | 43,318 per attempt, fee kept                    |
| Nox sandbox flip, with the fix                       | none: the fee is paid                                                                         | the fee                                         |

With the first two fixes the remaining loss per grief is the losing transaction's calldata and pre-checks, and a griefer must
pay for a real spend each time to cause it.

## 14. In-circuit fee output

Fees today route through a bound withdraw (Nox) and the solver's spread (Kage). An extra fee output would mint a fee
note to a treasury owner inside the module circuit: one more output on the hook (`m = 5`), about +4k gates per output [estimate: the fill adds 14,784 gates over swap_intent, about 7k of it inclusion and hashing, the rest two mints] and one more insert on chain. It fits module circuits (Kage, order
fills) where a protocol take is wanted. It never applies to shield or unshield. Parked until a protocol fee on Kage is
decided.

## 15. Reproduce

```
packages/circuits-experimental/order_fill:   nargo test            # 26 tests
                                             nargo compile && bb gates -b target/order_fill.json
                                             ./golden.sh            # witness, native proof, verifier, golden
packages/wallets:                            npx vitest run src/__tests__/experimental/orderNote.test.ts
packages/evm-contracts:                      npx hardhat test test/experimental/OrderFillSettlement.test.ts
```
