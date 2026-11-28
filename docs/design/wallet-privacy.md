# Wallet privacy around the pool

The pool hides who owns what. Most of what still links a user to their activity sits around the pool: which
root a spend proves against, which notes a wallet picks, what the private-state server (PSS) and the discovery
service (Raven) see, and when. This note covers nine mechanisms on the wallet side, rules each one against the
pool's fixed rules, and records what was built and measured.

Prototypes live in `packages/wallet-runtime/src/experimental/` with tests in
`packages/wallet-runtime/src/__tests__/experimental/`. They are off the package barrel and off the build entry,
so no production path imports them.

Notation: "measured" numbers come from those tests; "[estimate]" marks a number that was reasoned, and
"[cited]" one taken from an earlier measurement that this work did not repeat.

## Fixed rules every mechanism is checked against

1. One shared crowd: no split of the anonymity set by version, tier, circle or compliance status.
2. Compliance lives only inside the transaction and its proof: no service, registry or waiting room can stop a
   spend.
3. Exits are never blocked longer than 72 hours.
4. Every historical Merkle root stays valid.
5. No fees on shield or unshield.

Every mechanism below runs in the wallet or in a read service, so rules 4 and 5 hold for all of them by
construction. Rules 1 to 3 are checked one by one.

## Summary

| mechanism                                | built                                         | verdict                                                                                  |
| ---------------------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Privacy meter and freshest-root default  | meter with claims and adaptor trace, 17 tests | guidance once the trace comes from the wallet's own log scan; newest root for every exit |
| Dust-poisoning guard                     | screen plus guarded planner, 8 tests          | ship both rules; it narrows payer linkage, it does not remove it                         |
| PSS path stub and spend set              | stub builder, layout, capacity, 7 tests       | ship with base64 stubs under a top-level key                                             |
| PSS write timing and read auth           | journaled counter lease, 12 tests             | cadence and signed reads first; leases wait for the rho mix and a wider restore window   |
| PSS retention, multi-writer, blob policy | design, capacity measured                     | leases are a multi-writer path only under the same two conditions                        |
| Raven session and read metadata          | design                                        | Raven-side changes listed; Howl adapter requires per-request keys                        |
| Production Raven adapter                 | interface diff                                | two changes in Howl's adapter, one in Raven                                              |
| Decoy transactions                       | design                                        | decoy joins from independent senders; the gain is measured with a weak analyst model     |
| Privacy schedule for large exits         | 1-2-5 split in the meter                      | opt-in, bounded in time; a shared cohort root only once checkpoint roots exist           |

Mechanisms stopped, and why:

- **A root choice keyed on value.** A finalized root for large exits buys nothing: a dropped root makes the
  spend revert `InvalidRoot` before any effect (`DarkPool.sol` `_withdraw`), which costs gas and a re-prove
  whatever the value, while the older root shrinks the set for exactly the largest exits. For internal transfers
  it would also publish which ones are large, since the root's age is public. Every spend uses the newest root.
- **A live screening lookup in the dust guard.** A flag service consulted at spend time is a registry in the
  spend path (rule 2). The guard reads local hints only, and the user can always spend any note explicitly.
- **Decoy blocks fetched at spend time.** A fresh decoy set each time lets Raven intersect fetches across sessions
  until the real block remains, the same failure as decoy padding on shard ids. The stub removes the spend-time
  fetch instead.
- **A path stub stored inside each `unspentNotes` entry.** Today's `parseUnspentNote`
  (`packages/pss-client/src/state/payload.ts`) keeps only known keys, so a current client would drop the stub on
  its first merge. The stub rides a new top-level key, which current clients carry verbatim.
- **Decoys from one operator counted as cover.** Whoever sends every decoy can subtract them all. Decoys count
  only when spread across independent senders.
- **Counter leases on today's note format.** A forking PSS server turns a shared lease into a two-time pad on up
  to L notes (section 4). Leases wait for a per-transaction value in the content key.

## 1. Privacy meter and freshest-root default

**Property.** Before an exit (a withdraw, or an adaptor action that publishes asset and value) the wallet shows
an upper bound on how many funders could have supplied it and what would make it worse, using only public data
and the wallet's own history. Spends default to the newest root.

**Mechanism.** `meterExit` in `experimental/privacyMeter.ts` follows the non-heuristic pipeline of Guo,
Chaliasos, Feng and Xu, "The Anonymity Gap: Understanding Real Privacy in Shielded UTXO-based Protocols for DeFi"
(arXiv 2608.22987): start from every value source in the tree at the proof's root, then prune with public
constraints. On Howl the constraints are:

- the root: a source after the root's leaf count cannot fund the proof;
- the asset: every circuit binds each output's asset to an input's asset (standard and multisig transfer,
  split, join and withdraw; `public_claim` binds the memo's asset), and Kage requires the two swapped assets to
  differ and binds each output to one party's input (`kage_lib` `assert(from_asset != to_asset)` and the
  per-output asset asserts). So value of an asset enters a note only through a deposit or a public claim of that
  asset. The one public conversion is an adaptor action: `UniswapAdaptor.executeSwap` withdraws one asset, swaps
  in public and posts the output as a public memo through `publicTransfer`, all in one transaction. The trace
  records that conversion, and an adaptor claim's sources are the sources of the adaptor's withdraw, in the
  input asset;
- the value: a withdraw spends one note, so a source smaller than the exit funds it only if a join came after it
  and before the root. "Join" here means every action that can add two notes' values: standard and multisig
  joins, and every settlement module that spends two or more notes, except Kage, whose circuit binds each output
  to one input.

The set is counted in distinct funder addresses (depositors and memo senders, never an adaptor), as the paper
counts depositors. It is a ceiling, and a model-limited one: an analyst that solves value flow across earlier
exits, or bounds each depositor's value, prunes more. A small number is always a valid warning; a large one is
an upper bound.

Wallet-local linkers, computed on the device: the recipient has deposited or sent a public memo (severe, unless
the recipient is an adaptor); the exit equals one of the wallet's own deposit amounts (severe); the set is below a
policy minimum (severe); too few other depositors of the asset since the wallet's own newest deposit, not
counting the wallet's own addresses (warn); the root is older than the head and loses depositors (warn); the
amount has more significant digits than policy allows (warn, with a 1-2-5 split offered).

**Freshest root.** The spend pipeline already pins the newest root at the chain's spendable depth
(`SpendPipeline.#pin`, `packages/wallet-runtime/src/spend/pipeline.ts`), and that stays the rule for every exit.
Under lazy checkpoint roots the newest root is the newest checkpoint, which every spender in the same window
shares, so the root itself says little; the meter's `rootLeafCount` then becomes a checkpoint's leaf count.

**The trace, and who learns what.** The meter sends nothing. Its inputs, and where each comes from:

- deposits: `Deposited` gives depositor, asset and value; its leaf index is the `NewNote` the same transaction
  emits;
- claims: `NewPublicMemo` gives asset and value, the `publicTransfer` transaction's sender is the funder, and the
  claim leaf is the `NewNote` in the transaction that emits `PublicMemoSpent` for that memo;
- adaptor conversions: the `Withdrawal` to an adaptor and the `NewPublicMemo` in the same transaction, with the
  withdraw's root from its calldata;
- joins: output leaves of join transactions and of `ModuleSettled` for modules with two or more nullifiers, read
  from calldata. A `BundleExecutor` batch carries several actions in one transaction, so the builder must decode
  each inner call. A join the trace misses prunes a true source, so the trace builder must fail closed on a
  transaction it cannot decode.

The trace must come from the wallet's own scan of public logs over its own RPC, done for all assets so the read
does not name the asset of interest. An indexer's table is acceptable only when checked against that scan: an
unchecked table can add sybil deposits and inflate the number. Addresses that are not lowercase hex are refused
(`TRACE_INVALID` or `INTENT_INVALID`), so a checksummed recipient cannot slip past the recipient linker. A sybil
attacker who deposits from many addresses inflates the count in any case; the UI shows it as "at most N".
Compliance already sees every note and is unchanged.

**Measured.** 17 tests. The soundness property plays 300 random histories of 120 actions (deposit, public memo
claim, 1-in-2-out transfer, join, a 2-in-2-out merging settlement module, a Kage-shaped swap, 1-in withdraw with
change, and an adaptor round trip whose output truly descends from a note of another asset) and checks, at every
withdraw, that every source whose value reached the spent note survives pruning: over 5,000 withdraws and over
1,000 adaptor claims. Planted mutants that drop claims, stop tracing adaptor conversions, count a join at or
after the root, count the wallet's own addresses as crowd, accept checksummed addresses or ignore memo funders in
the recipient check each turn a test red. The property checks the pruning rules against the shapes it plays. It
does not prove the asset rule; the circuit constraints above do.

**What breaks.** Low traffic: sets are small early on, and the meter says so. Wallets that prove from a cached
root (offline or slow links) keep working, since old roots stay valid; the meter warns. Age-based rules that
need old anchors pull against the newest-root default; epoch anchors resolve that. A settlement module added
later must be classified (join or not) before the meter trusts its outputs.

**Recommendation.** Ship the meter as guidance in the exit flow once the trace builder above exists and is
checked against the wallet's own log scan. Keep the newest root for every exit.

## 2. Dust-poisoning guard

**Property.** Automatic note selection never puts an incoming note into an exit, and never spends a flagged
note or an unreviewed incoming note that arrived on a public address, below the asset's floor or in an asset with
no floor.

**Why it matters on Howl.** The payer of a note knows its nullifier: it chose the content key and sees the leaf
index. So spending any incoming note tells its payer exactly when, and in which transaction, the wallet acted,
and an exit that spends it also names the exit's recipient. The planner in `packages/wallets/src/tx/plan.ts`
picks the smallest note that covers a target, so a note planted just above a likely withdraw amount is picked
first. The tests reproduce the shapes against the real planner: a planted 101 on a public address, and a 101 on
an issued address above the floor, each beat the victim's own 500 for a withdraw of 100, and a 1-unit note is
merged into a spend that needs every note.

**Mechanism.** `screenNotes` in `experimental/dustGuard.ts` screens per purpose. For an exit (a WITHDRAW) every
incoming note is held back, accepted or not, so an incoming note reaches an exit only after the user re-mints it
into a self note (a self split or join) at an unrelated time. For every purpose it quarantines a note flagged by
a local hint, or unreviewed and either on a public address, below the asset's dust floor, or in an asset with no
floor. `guardedPlanSpend` plans over eligible notes only. When they fall short it refuses with
`NEEDS_SELF_REMINT` if re-minting held incoming notes would cover the target, with `NEEDS_QUARANTINED_NOTES` if
only a review would, and otherwise passes the planner's own refusal through.

**What it does not stop.** A payer still learns when its note is spent, including the re-mint. An unreviewed note
above the floor on an issued address stays eligible for private transfers and joins; its payer then learns the
timing, not where the value went. Any counterparty that holds an issued address can plant such a note for the
price of the floor.

**Who learns what.** Nobody new. The guard reads local state only. The user can still spend any note on purpose,
alone, to a fresh address.

**Fixed rules.** No exit is blocked: the guard limits automatic selection, never an explicit spend. The flag
hint is local, so no service sits in the spend path.

**Measured.** 8 tests; the unguarded planner fails every attack shape, the guarded one passes.

**Under the next note format.** The v2 nullifier needs the owner's `nk` (`note-format-v2.md`, section 5), so a
payer can no longer compute the payee's nullifier. The exit rule then stops mattering for timing, and the guard's
remaining job is flagged and sub-floor value.

**Recommendation.** Ship both rules in front of every automatic selection, with per-asset floors in app
configuration, an "accept" action per incoming note, and a "re-mint" action the exit flow offers.

## 3. PSS path stub and spend set

**Property.** A spend reads nothing positional from Raven, so Raven no longer sees which 1,024-leaf block holds
the note seconds before the nullifier lands.

**Mechanism.** Once a note's block is full, levels 0 to 9 of its Merkle path are fixed. The wallet stores those
10 siblings (the stub) with the note and folds levels 10 to 31 from the level-10 nodes it already syncs.
`pathStub`, `blockNode` and `upperSiblings` in `experimental/pathStub.ts` build both halves. The spend set holds
what spending needs besides the path: parents, note type, conditions hash, and the content-key source (the self
counter index, or the memo's public `eph_x` and `cek_wrap`). `psi` and the content key stay off the server.

**Measured.** The capacity rows use `emptyStatePayload` plus synthetic notes with 19-digit amounts, so they are upper bounds: real payloads also carry counters, issued addresses and tombstones. A schema change re-pins the table.

- The stub built from the block's leaves alone equals the pool tree's path at levels 0 to 9 and stays equal as
  the pool grows; stub plus upper siblings from level-10 nodes alone fold to the pool root through the
  production `foldPath`, for 5 leaves across two full blocks and a partial tail.
- Stub size: 320 B binary, 428 B base64, 691 B as a JSON array of hex strings.
- PSS per note, measured with the real `serializeStatePayload`:

| layout                          | bytes per note | notes at 16 KiB | at 128 KiB | at 1 MiB |
| ------------------------------- | -------------- | --------------- | ---------- | -------- |
| today (`unspentNotes` only)     | 287            | 56              | 455        | 3,652    |
| + self spend set                | 389            | 41              | 336        | 2,688    |
| + memo spend set                | 603            | 26              | 216        | 1,736    |
| + stub, hex                     | 998            | 16              | 131        | 1,050    |
| + stub, base64                  | 737            | 21              | 177        | 1,422    |
| + memo spend set + stub, hex    | 1,302          | 12              | 100        | 804      |
| + memo spend set + stub, base64 | 1,041          | 15              | 125        | 1,006    |

Two earlier estimates move: today's top tier holds 3,652 notes, since each note now carries its inclusion block
and block hash (287 B), and a memo note's spend set is 316 B, because `eph_x`, `cek_wrap` and the hidden-parents
sentinel are each a 66-character hex string. The hex stub lands at about 1,000 notes per MiB, as expected;
base64 brings it to 1,422.

**When the stub is available.** A live wallet holds the newest block's leaves through Raven sync, so it can save
the stub the moment its block fills. A wallet that was offline then, or a note found on a cold restore, fetches
the block once, at discovery time, and saves the stub; that single fetch is decoupled from the spend and never
repeats. Raven's client needs a hook to hand the wallet a block's leaves when it fills or is fetched.

**Fixed rules.** None touched. If PSS is gone, a spend falls back to a block read, so no exit waits on PSS.

**Recommendation.** Ship the spend set and base64 stubs under a new top-level `noteSpend` key keyed by leaf
index. It is a cache: losing it costs one block read, never funds.

## 4. PSS write timing and read authentication

**Property.** The PSS server, and anyone who learns an account id, cannot line up the account's writes with its
transactions on chain.

**Today.** Every self mint reserves its counter index through a durable write that must land before the mint
(`packages/wallet-runtime/src/pss/counterStore.ts`), plus a 5 s debounce and a 300 s flush
(`packages/pss-client/src/sync/config.ts`). Every write carries the account's one signing key. A GET by account
id needs no signature (`packages/pss-server/src/http/server.ts`).

**Mechanism.**

1. Counter leases (`CounterLease` in `experimental/counterLease.ts`). Reserve a span of L indices in one durable
   compare-and-swap write and let mints consume the lease locally. Today's allocator accepts only span 1
   (`reserveSelfEphemeral` in `packages/wallets/src/state/SelfEphemeralAllocator.ts`), so leases need an allocator
   change that keeps commit-before-return and the odd-y skip. Indices stay unique while the server serializes
   writes honestly: the high-water mark in PSS covers a lease before any of its indices is used, every index is
   journaled on the device as taken before it is returned, and calls on one device run one at a time. The
   in-flight lease lives in a device-local journal (`LeaseJournal`), so closing the app resumes it rather than
   abandoning it, and a journal the server no longer covers is refused (`PERSISTENCE_REWOUND`). The first lease
   is taken lazily at the first mint; the next is prefetched on the write cadence once the current one is half
   used.
2. A fixed write cadence. Note changes wait for the next tick instead of a debounce, and every tick writes,
   changed or not. The ciphertext is freshly encrypted and padded to the same tier.
3. Signed reads. A read carries the same signature and replay guard as a write, over the method, account id,
   collection and timestamp, and moves the account id from the URL path to the signed body, so proxy logs do not
   collect it.

**Restore gap.** A seed-only restore finds self notes by scanning `DISCOVERY_LOOKAHEAD` (20) indices past the
highest one found, over a half-open window (`discoverWallet` in `packages/wallet-runtime/src/discovery/sync.ts`),
so a run of 20 unused indices already hides every later self note; the limit is 19. With span 1 a run needs about
20 failed mints and odd-y skips in a row. A lease adds unused indices: one device holds at most
`floor(L/2) + L` (12 at L = 8), and every device whose lease falls between two landed self notes adds its own,
whether it is idle, lost, or an app session that kept its lease only in memory. The tests reproduce both losses
at today's window: three app sessions without a journal (4 used, one mint that never lands, then index 24, a run
of 20), and two idle devices holding prefetched leases (a run of 20 before index 32). Both are found with
`restoreLookahead(L, D) = D * (floor(L/2) + L) + 20`, 56 for L = 8 and three devices, which keeps today's margin
for failed mints and odd-y skips on top of the lease waste. Leases therefore need the self family's restore
window, in `discoverWallet` and in the pipeline's counter reconcile, raised to that value; each extra index costs
one key derivation and one tag in the match request, once per restore [estimate].

**Forking server.** A server that hands two devices the same lease makes them reuse up to L self indices. A reused
index gives the same ephemeral key, so the same content key and the same public `eph_pub.x`, and the DEM pad
`Poseidon(cek, ENC_DOMAIN, k)` (`packages/wallets/src/crypto/dem.ts`) repeats: anyone reading the event log can
subtract two ciphertexts and learn the difference of every transmitted note field, and with one side known (a
deposit's value, or change beside a public withdraw) the other note's value. The repo already names this
(`PersistentEphemeralCounterStore.ts`, `pss-client/src/sync/config.ts`). Span 1 has the same exposure at one index
per fork; a lease multiplies it by L, and the local base guard sees only one device's history. Funds stay safe:
spend authority never depends on the index. The defence is a per-transaction value in `psi` and the keystream
(build-list row 316, conflict C16). The v2 format as written today (`note-format-v2.md` at `fb01879`) sets
`psi = H_PSI([cek])` and keys the keystream by the content key alone, so it does not yet remove the pad.

**Write timing.** A resumed lease takes no write at a mint. Two mint-timed writes remain: an install's first
mint, and a burst of mints that empties the current and prefetched lease before the next tick. The tier is
visible to the server, so a tick that crosses a tier shows growth; with stubs (section 3) the 16 KiB crossing
moves from 56 notes to 15 to 21, where most wallets sit. Padding to the next tier ahead of growth closes that.

**Measured** (12 tests, the real `pssCounterPersistence` over an honest in-memory server): 100 mints cost 100
durable writes today and 14 with L = 8 (1 at the install's first mint, 13 on the cadence), assuming one cadence
tick per two mints; a resumed session takes its next index with no write; prefetch waits for half the lease;
concurrent takes on one device get one contiguous run; three devices interleaved at random over 50 seeds never
share an index; the two losses above; 200 random histories with up to three devices, app restarts, lost devices,
failed mints and odd-y skips stay inside `restoreLookahead` (none of them reached a run of 20 either, so the
random property alone does not show the wider window is needed: the two deterministic losses do); the restore
model agrees with the real `discoverWallet` on a run of 19 (found) and 20 (missed); a server that hands back a
leased base, or a journal the server no longer covers, is refused. The bound is reasoned per device and checked
on these shapes, not proved for every interleaving.

**Who learns what.** The server still links every write to one account; that is what an account store is. With
the cadence it learns when a wallet is open (one write per tick). Routing PSS over Nox hides the address it
comes from.

**Fixed rules.** None touched.

**Recommendation.** Build the fixed cadence and signed reads first. Keep span 1 for self mints until the
per-transaction value of row 316 lands; then add leases with the journal, the allocator change and the wider
self-family restore window together. Cost per signed read is one signature [estimate].

## 5. PSS retention, multi-writer and blob policy

- **Retention.** The server keeps state until an authenticated delete (the retention column was removed in
  `packages/pss-server/migrations/002_remove_slot_retention.sql`). A dormant account loses only what a deleted or
  lost server loses, and recovery from seed plus Raven still works, because the counter is re-derived by
  scanning. Add a re-push: a device whose local version floor is above what the server returns, or that gets a
  missing account, writes its local state back.
- **Multi-writer.** Leases let two devices mint at once without a CAS per mint, but only under the conditions of
  section 4: the row 316 value against a forking server, and a restore window sized for the number of devices.
  Until then two devices share the span-1 counter, and the per-field merge handles the rest of the payload.
- **Keep `unspentNotes` in the blob.** Spending needs it fast and the stub only makes sense beside it. The PSS state
  key is therefore a viewing-grade secret and is documented as one.
- **The 1 MiB blob.** With memo spend sets and base64 stubs the top tier holds 1,006 notes (measured). When a
  payload would pass the top tier, evict stubs first (a stub is one block read away), then spend sets (Raven
  re-derives them), and never counters, high-water marks or tombstones.

## 6. Raven session and read metadata

What Raven's Howl SDK reveals today, read in its source (`adapters/howl-node/sdk/src/source.ts` and
`client-wasm/src/lib.rs` in the Raven repository):

- the shard of each private-read slot travels in plain text, and the cell cache is left out of the saved
  snapshot, so each restart reads every owned position again and the real shards recur across sessions;
- the sync cursor `since` (rounded to 64 rows) and `held` announce the last view, the session handle links
  batches for up to an hour, and the first read after a restart is padded only to the 1, 2, 4, 8, 16 ladder;
- `merkleWitness` reads the note's own block in plain text just before the spend.

**Howl side.** Require Raven's `inline` key mode (a fresh secret per request) for every Howl read; persist Raven's
snapshot and cell cache encrypted on the device, never in PSS (the feed alone is 6 B per leaf, 6 MB at a million
leaves); route Raven over Nox with a fresh route per sync and a separate route for block reads; take spends off
Raven entirely with the path stub (section 3).

**Raven side.** Listed for the Raven repository: save the cell cache in the snapshot, pad every read batch to one
fixed size, coarsen the sync cursor so many wallets share it, expose a block-filled hook for the stub, and
answer the pool identity it serves.

**Fixed rules.** None touched. Raven only reads.

## 7. Production Raven adapter

`RavenDiscovery` (`packages/wallet-runtime/src/adapters/raven.ts`) maps a structural client whose shape was
provisional. Against Raven's `RavenHowlSource`:

| member          | Howl adapter expects                               | Raven serves                                                      | change                                                               |
| --------------- | -------------------------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------------------------- |
| `sync()`        | `block: BlockRef`, `root: Fr`                      | `block: number`, `root: Uint8Array`                               | adapter reads the block hash from its own RPC and decodes the root   |
| `probeFirst`    | `tag, positions, records`                          | the same plus `record`, `occurrenceCount`                         | fits                                                                 |
| `confirmNote`   | `(leafIndex)` with the leaf, plus a `phantom` case | `(record, commitment)` returning `"confirmed"` or `"unconfirmed"` | Howl's leaf port takes the commitment and asks "confirmed or unheld" |
| `merkleWitness` | `(leafIndex, leafCount)`                           | the same, `leafCount` optional                                    | fits                                                                 |
| `deployment()`  | optional                                           | absent                                                            | Raven answers the pool it serves                                     |

Every answer stays untrusted: the runtime already checks the leaf, folds the witness and checks the root on
chain, so Raven can at worst hide notes. The adapter, the Raven contract review and Raven's production
deployment close together.

## 8. Decoy transactions

**Property.** Extra pool activity that blends with real use.

**What decoys buy, measured with the meter's model.** A plain decoy transfer or split adds no deposit and no
join, so it leaves the meter's set unchanged; it helps only against timing heuristics ("nothing happened between
this deposit and that exit"). A decoy join lets every earlier same-asset source fund a larger exit, so the
meter's number grows. That gain is model-limited: the meter's value rule accepts any join anywhere, so in a live
pool the value prune mostly vanishes anyway, and an analyst with per-depositor value bounds or cross-proof
propagation (as in Guo et al.) is not moved by it. The gain must be re-measured against such a model before it is
claimed. Under lazy checkpoint roots, decoys also fill quiet checkpoints sooner, which keeps the newest root
fresh.

**Mechanism.** Independent senders (relayers, volunteers) run decoy joins and transfers of their own notes on a
random schedule, paid through Nox like any relayed action.

**Cost.** One relayed action each: the pinned gas ceilings are 1,046,000 for a join and 1,104,000 for a transfer
on a small tree (`packages/evm-contracts/test/benchmark/Gas.bench.ts`) [cited]; a large tree adds the insert cost,
which lazy checkpoint roots cut.

**Fixed rules.** Decoys are ordinary pool actions in the one pool; compliance reads them like any other note.

**Recommendation.** Start with decoy joins from a few independent senders on a test pool, and measure the set
before and after with the meter and with a per-depositor value-bound analyst; publish both.

## 9. Privacy schedule for large exits and migrations

**Property.** A large exit or a version migration does not stand out by amount or timing.

**Mechanism**, after Zcash ZIP 318: split the amount into 1-2-5 denominations (`oneTwoFive` in the meter: 493
becomes 200, 200, 50, 20, 20, 2, 1), prepare the pieces with split self-sends, then withdraw them in shuffled order
with exponential delays, each to a fresh recipient, over Nox. Prepared pieces matter: spending change from piece
to piece forces an order and a chain. Each piece proves against the newest root at its own time. On today's
per-action roots a shared older root would be a public fingerprint linking every piece that cites it; a shared
cohort anchor becomes possible only with lazy checkpoint roots, where everyone in the window proves against the
same checkpoint.

**Cost.** For k pieces, k - 1 splits and k withdraws, each one proved and relayed. With the pinned ceilings
(1,102,000 per split, 1,044,000 per withdraw, small tree [cited]) the 7-piece example costs about 13.9M gas
[estimate]. That limits the schedule to large exits, or to chains where gas is cheap.

**Fixed rules.** The schedule is the user's choice and can be cancelled at any time, so it never blocks an exit.
Its total span stays well inside 72 hours, and it compresses to fit an announced exit window.

**Recommendation.** Offer it above a per-asset threshold, starting with migrations, where every user moves at
once and amounts and timing link first.

## What changes under the next note format

Read against `docs/design/note-format-v2.md` on the v2 format branch (`fb01879`):

- The spend set grows with the conditions preimage and the committed compliance-key field (`c_mint_x`); the stub
  is unchanged.
- The v2 nullifier needs the owner's `nk`, so a payer can no longer compute the payee's nullifier. That shrinks
  the dust guard to flagged and sub-floor value and closes the payer's timing view behind the meter's linkers.
- v2 keeps `psi = H_PSI([cek])` and a keystream keyed by the content key, so index reuse under a forked PSS server
  is still a two-time pad. Leases wait for row 316.
- Payment outputs use the recipient's `V.x` as the tag, which changes Raven's reads, not the stub or the meter.

## Conflicts with other rows and branches

- **C1 (offline proof lifetime vs root policy).** Resolved here by keeping old roots valid and the newest root as
  the default; the meter only warns on a stale root.
- **C14 (lazy roots vs event consumers).** The meter's trace builder is an event consumer. Under lazy roots
  `rootLeafCount` is a checkpoint's leaf count, and the join-before-root rule must use the checkpoint, not the
  head.
- **C16 (outgoing key vs multiple devices).** Section 4: leases amplify the fork exposure; row 316 is the fix.
- **Lazy checkpoint roots (row 101).** The privacy schedule's cohort anchor and the meter's root semantics depend
  on it; both fall back to the newest per-action root until it ships.
- **Wallet address hygiene branch.** Moves the PSS payload to schema 4 and adds `publicIssueHighwater` to every
  payload. The 16 KiB capacity pin (56 notes "today") has 9 B of slack, so that merge re-pins the capacity table;
  the branch also edits `spend/pipeline.ts`, behind the freshest-root claim, and the wallet-runtime test-count pin.
- **SDK and pool hardening branch, lazy roots branch.** Both edit `spend/pipeline.ts` and the wallet-runtime pin.
  Whoever merges last re-measures the pin.
