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

| mechanism                                | built                                   | verdict                                                                 |
| ---------------------------------------- | --------------------------------------- | ----------------------------------------------------------------------- |
| Privacy meter and freshest-root default  | meter, root policy, 12 tests            | ship the meter as guidance; the root default already holds              |
| Dust-poisoning guard                     | screen plus guarded planner, 4 tests    | ship; it closes a real deanonymisation                                  |
| PSS path stub and spend set              | stub builder, layout, capacity, 7 tests | ship with base64 stubs under a top-level key                            |
| PSS write timing and read auth           | counter lease, 4 tests                  | counter leases plus a fixed write cadence; signed reads                 |
| PSS retention, multi-writer, blob policy | design, capacity measured               | leases are the multi-writer path; evict stubs first at the top tier     |
| Raven session and read metadata          | design                                  | Raven-side changes listed; Howl adapter requires per-request keys       |
| Production Raven adapter                 | interface diff                          | two changes in Howl's adapter, one in Raven                             |
| Decoy transactions                       | design                                  | decoy joins, from independent senders; plain transfers help only timing |
| Privacy schedule for large exits         | 1-2-5 split in the meter                | opt-in, bounded in time, cohort roots                                   |

Mechanisms stopped, and why:

- **A root choice that depends on a hidden value.** Pinning a finalized root for "large" internal transfers would
  publish which transfers are large, since the root's age is public. The large-spend rule applies only to exits,
  whose value is public anyway.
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

## 1. Privacy meter and freshest-root default

**Property.** Before an exit (a withdraw, or an adaptor action that publishes asset and value) the wallet shows
how many depositors could have funded it and what would make it worse, using only public data and the wallet's
own history. Spends default to the newest root.

**Mechanism.** `meterExit` in `experimental/privacyMeter.ts` follows the non-heuristic pipeline of Guo,
Chaliasos, Feng and Xu, "The Anonymity Gap: Understanding Real Privacy in Shielded UTXO-based Protocols for DeFi"
(arXiv 2608.22987): start from every deposit in the tree at the proof's root, then prune with public
constraints. On Howl the constraints are:

- the root: a deposit after the root's leaf count cannot fund the proof;
- the asset: the exit names its asset, and value of an asset only ever comes from deposits of that asset. A
  private swap settlement moves value between owners; it never converts it;
- the value: a withdraw spends one note, so a deposit smaller than the exit funds it only if a join (standard or
  multisig) came after it. Transfers, splits, swaps and claims never add two notes' values.

A private swap therefore helps the person rather than the funds: someone who deposited one asset and swapped
privately exits value whose provenance is the counterparty's deposit, so their own deposit sits outside the set.

The set is counted in distinct depositor addresses, as the paper counts it. It is a ceiling: an analyst that
also solves value flow across earlier exits can prune more, so a small number is always a valid warning and a
large one is an upper bound.

Wallet-local linkers, computed on the device: the recipient has deposited before (severe); the exit equals one
of the wallet's own deposit amounts (severe); the set is below a policy minimum (severe); too few other
depositors of the asset since the wallet's own newest deposit (warn); the root is older than the head and loses
depositors (warn); the amount has more significant digits than policy allows (warn, with a 1-2-5 split offered).

**Freshest root.** The spend pipeline already pins the newest root at the chain's spendable depth
(`SpendPipeline.#pin`, `packages/wallet-runtime/src/spend/pipeline.ts`). `rootPolicyFor` adds one rule for
exits: at or above a per-asset threshold, pin a finalized root, where a reorg that drops the root would cost
most. An asset with no threshold fails toward finality. Under lazy checkpoint roots the newest root is the
newest checkpoint, which every spender in the same window shares, so the root itself says little.

**Who learns what.** The meter sends nothing: its inputs are the public deposit and join events plus the
wallet's own deposits. Reading the deposit history costs the wallet one log scan of public events, best done for
all assets so the read does not name the asset of interest. An indexer can publish the same history as a static
table. Compliance already sees every note and is unchanged.

**Measured.** 12 tests. The soundness property plays 300 random histories of 120 actions with Howl's shapes
(deposit, 1-in-2-out transfer, join, a two-party swap that crosses assets, 1-in withdraw with change) and checks,
at every withdraw, that every deposit whose value reached the spent note survives pruning. It holds with swaps
present and no swap rule, which is the evidence for the asset rule above.

**What breaks.** Low traffic: sets are small early on, and the meter says so. Wallets that prove from a cached
root (offline or slow links) keep working, since old roots stay valid; the meter warns. Age-based rules that
need old anchors pull against the newest-root default; epoch anchors resolve that.

**Recommendation.** Ship the meter as guidance in the exit flow and keep the root default as it is. Add the exit
threshold per asset in app configuration.

## 2. Dust-poisoning guard

**Property.** A note the wallet did not ask for never enters automatic note selection.

**Why it matters on Howl.** The payer of a note knows its nullifier: it chose the content key and sees the leaf
index. So spending an unsolicited note tells its sender exactly when, and in which transaction, the wallet
acted. The planner in `packages/wallets/src/tx/plan.ts` picks the smallest note that covers a target, so a note
planted just above a likely withdraw amount is picked first, and the exit's recipient is then linked to the
victim. The tests reproduce both shapes against the real planner: a planted 101 beats the victim's own 500 for a
withdraw of 100, and a 1-unit note is merged into a spend that needs every note.

**Mechanism.** `screenNotes` in `experimental/dustGuard.ts` quarantines a note that is flagged by a local hint,
arrived unreviewed on a public address, arrived unreviewed below the asset's dust floor, or belongs to an asset
with no configured floor. Self notes (deposits, change, joins) and notes the user accepted pass.
`guardedPlanSpend` plans over eligible notes only; when they fall short and quarantined notes would cover the
gap, it refuses with `NEEDS_QUARANTINED_NOTES` so the user decides.

**Who learns what.** Nobody new. The guard reads local state only. The user can still spend any note on purpose,
alone, to a fresh address.

**Fixed rules.** No exit is blocked: the guard limits automatic selection, never an explicit spend. The flag
hint is local, so no service sits in the spend path.

**Measured.** 4 tests; the unguarded planner fails both attack shapes, the guarded one passes.

**Under the next note format.** If the nullifier moves to a key only the recipient holds, the payer can no
longer see when its note is spent, and the guard's remaining job is flagged value.

**Recommendation.** Ship it in front of every automatic selection, with the per-asset floors in app
configuration and an "accept" action per incoming note.

## 3. PSS path stub and spend set

**Property.** A spend reads nothing positional from Raven, so Raven no longer sees which 1,024-leaf block holds
the note seconds before the nullifier lands.

**Mechanism.** Once a note's block is full, levels 0 to 9 of its Merkle path are fixed. The wallet stores those
10 siblings (the stub) with the note and folds levels 10 to 31 from the level-10 nodes it already syncs.
`pathStub`, `blockNode` and `upperSiblings` in `experimental/pathStub.ts` build both halves. The spend set holds
what spending needs besides the path: parents, note type, conditions hash, and the content-key source (the self
counter index, or the memo's public `eph_x` and `cek_wrap`). `psi` and the content key stay off the server.

**Measured.**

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
   compare-and-swap write and let mints consume the lease locally. The counter interface already takes a span
   (`reserve(scope, span)` in `PersistentEphemeralCounterStore`). Safety holds while the server serializes
   writes honestly: the high-water mark in PSS covers a lease before any of its indices is used, so a restarted
   or second device starts above it. The first lease is taken lazily at the first mint, so an install that never
   mints leaves no gap; after that the next lease is prefetched on the write cadence once the current one is half
   used. A dead device then leaves at most `floor(L / 2) + L` unused indices in a row, and a seed-only restore
   crosses up to 20 (`DISCOVERY_LOOKAHEAD`), so L = 8 fits with room (12).
2. A fixed write cadence. Note changes wait for the next tick instead of a debounce, and every tick writes,
   changed or not. The ciphertext is freshly encrypted and padded to the same tier, so a tick does not show
   whether anything changed.

**Measured** (4 tests, the real `pssCounterPersistence` over an honest in-memory server): 100 mints cost 100
durable writes today and 14 with L = 8, of which 1 lands right before a mint (an install's first) and 13 on the
cadence; three devices interleaved at random over 50 seeds never share an index; a dead device's gap is 12; a
server that hands back an already-leased base is refused. 3. Signed reads. A read carries the same signature and replay guard as a write, over the method, account id,
collection and timestamp, and moves the account id from the URL path to the signed body, so proxy logs do not
collect it.

**Who learns what.** The server still links every write to one account; that is what an account store is. It
learns when a wallet is open (one write per tick), but no longer when it mints. Routing PSS over Nox hides the
address it comes from.

**Fixed rules.** None touched. A malicious server that hands two devices the same lease makes them reuse an
index, which links those two notes; funds stay safe. A per-note random mix in the next note format removes that.

**Recommendation.** Build leases first (they also unlock the multi-writer path below), then the cadence, then
signed reads. Cost per read is one signature [estimate].

## 5. PSS retention, multi-writer and blob policy

- **Retention.** The server keeps state until an authenticated delete (the retention column was removed in
  `packages/pss-server/migrations/002_remove_slot_retention.sql`). A dormant account loses only what a deleted or lost server loses,
  and recovery from seed plus Raven still works, because the counter is re-derived by scanning. Add a re-push: a
  device whose local version floor is above what the server returns, or that gets a missing account, writes its
  local state back.
- **Multi-writer.** Leases are the safe path to two devices at once: each device mints from its own lease, and the
  per-field merge already handles the rest of the payload. The remaining gap is a server that forks history,
  covered by independent witnesses later.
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
join, so it leaves the non-heuristic set unchanged; it helps only against timing heuristics ("nothing happened
between this deposit and that exit"). A decoy join is different: every deposit before it becomes a possible
source for a larger exit, so the provable set grows (the meter test "keeps a small deposit once a join follows
it" shows the effect). Under lazy checkpoint roots, decoys also fill quiet checkpoints sooner, which keeps the
newest root fresh.

**Mechanism.** Independent senders (relayers, volunteers) run decoy joins and transfers of their own notes on a
random schedule, paid through Nox like any relayed action.

**Cost.** One relayed action each: the pinned gas ceilings are 1,046,000 for a join and 1,104,000 for a transfer
on a small tree (`packages/evm-contracts/test/benchmark/Gas.bench.ts`) [cited]; a large tree adds the insert cost,
which lazy checkpoint roots cut.

**Fixed rules.** Decoys are ordinary pool actions in the one pool; compliance reads them like any other note.

**Recommendation.** Start with decoy joins from a few independent senders, measure the meter's set before and
after on a test pool, and publish the numbers.

## 9. Privacy schedule for large exits and migrations

**Property.** A large exit or a version migration does not stand out by amount or timing.

**Mechanism**, after Zcash ZIP 318: split the amount into 1-2-5 denominations (`oneTwoFive` in the meter: 493
becomes 200, 200, 50, 20, 20, 2, 1), prepare the pieces with split self-sends, then withdraw them in shuffled order
with exponential delays, each to a fresh recipient, over Nox, with every piece in a window proving against the
same checkpoint root (the cohort anchor). Prepared pieces matter: spending change from piece to piece forces an
order and a chain.

**Cost.** For k pieces, k - 1 splits and k withdraws, each one proved and relayed. With the pinned ceilings
(1,102,000 per split, 1,044,000 per withdraw, small tree [cited]) the 7-piece example costs about 13.9M gas
[estimate]. That limits the schedule to large exits, or to chains where gas is cheap.

**Fixed rules.** The schedule is the user's choice and can be cancelled at any time, so it never blocks an exit.
Its total span stays well inside 72 hours, and it compresses to fit an announced exit window.

**Recommendation.** Offer it above a per-asset threshold, starting with migrations, where every user moves at
once and amounts and timing link first.

## What changes under the next note format

- The spend set grows with the conditions preimage and any committed compliance-key field; the stub is unchanged.
- A nullifier key held only by the recipient removes the payer's view of when its note is spent, which shrinks
  the dust guard to flagged value and closes the payer's timing view behind the meter's linkers.
- A per-note random mix in the ephemeral derivation removes index reuse under a forked PSS server.
- Per-payment discovery tags change Raven's reads, not the stub or the meter.
