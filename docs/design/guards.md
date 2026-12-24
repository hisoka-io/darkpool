# Guards: deposit caps, the outflow limit, the exit queue, the freeze and the second proof

The guards bound what can enter and leave the pool while the proof system and the curve behind it are young. Each one
is plain Solidity with its numbers fixed in code or set in public by governance, and each one either restricts or ends
by itself. No guard can move, redirect or take a note's funds. This note covers what each guard does, its constants,
who holds each power, how long an honest exit can wait, and what a forger of the proof system could take with the
guards in place.

## 1. The rules every guard keeps

1. Every instant power only restricts. No power moves, redirects, cancels or takes a payout.
2. Entry limits apply to entries. A plain withdraw is never refused by an entry limit; an adaptor spend, which
   completes new notes from what the adaptor returns, follows the entry rules of the asset it brings back, and one
   that brings back more than one asset needs each of them listed (section 2).
3. Exits close only inside one shared closure episode: the hard pause, every exit-verifier suspension, the freeze's
   exit hold and a suspension of the second verifier all draw on it. An episode ends by itself at most 72 hours after
   it starts, and the next one can start 72 hours after it ends.
4. Outflow limits are fixed rules, set in public through the timelock and the same for everyone. They are always on.
5. Every power with an end has its end written in code.

## 2. Deposit caps

`AssetEntryPolicy` holds two caps per listed asset, in raw token units, so no price oracle sits in the entry path:

- **Deposit cap:** the most one entry may bring in. It bounds one entry. Anyone can make many deposits from many
  addresses, so it bounds no depositor.
- **Pool cap:** the most the pool may hold of the asset after an entry.

Caps apply to every entry path: a deposit, an escrowed payment for a partial note, and the tokens an adaptor returns
into the pool. A completion from an adaptor counts once: its size against the deposit cap, and the balance that already
holds it against the pool cap. A refused entry refuses that entry and nothing else; the pool never consults the policy
on a spend or an exit.

| power                        | holder                    | effect                                                                                         |
| ---------------------------- | ------------------------- | ---------------------------------------------------------------------------------------------- |
| `setCaps`                    | governance (the timelock) | sets both caps, up or down; a step up is public for the whole timelock delay before it applies |
| `lowerCaps`                  | guardian or governance    | lowers either cap at once; each new value must be at most the one in force                     |
| `denyAsset`, `disallowAsset` | guardian or governance    | refuses further entries of the asset at once                                                   |
| `liftCaps`                   | governance                | ends every cap for good; it cannot be undone                                                   |

An asset becomes capped when a cap is first set; a cap of zero refuses every entry. Lowered caps only stop further
entries.

**Several assets from one action.** An adaptor spend names one core per asset it may bring back; a swap names two, its
output and the unspent input. The pool reads each core's gain as the rise of its own balance at that core's token
address, so one address must stand for one balance. A spend with more than one core therefore completes only on a pool
whose policy is in allowlist mode, with every asset it brings back listed:

| pool                     | one core  | more than one core                                                         |
| ------------------------ | --------- | -------------------------------------------------------------------------- |
| no policy set            | completes | refused by the pool, `CompletionNeedsAssetPolicy(cores)`                   |
| policy in denylist mode  | completes | refused by the policy when a core gains, `CompletionNeedsAllowlist(cores)` |
| policy in allowlist mode | completes | completes; an unlisted asset refuses, `EntryNotAllowlisted`                |

The count is the number of cores the spend names, so a spend that names two is refused even when only one of them
gains. The pool makes its own check before it calls the adaptor, and passes the count to the policy in
`IAssetPolicy.checkCompletion` for each core that gains: under a denylist a spend of several cores in which no core
gains passes and makes no leaf. The reentrancy lock covers the whole adaptor call: a deposit, an escrowed payment, a
posting completion, a refund, a checkpoint or a second adaptor spend from inside it reverts, so the tokens an adaptor
returns are counted by its own cores and by nothing else. `setAssetPolicy` stays with governance (the pool's
`UPGRADER_ROLE`, the timelock); `allowAsset` and `setMode` stay with the policy's admin, the timelock; `disallowAsset`
and `denyAsset` with the guardian or the admin.

The list is the guard. With two addresses of one token listed, one return completes a note at each address, and no
contract can tell the two apart: rules 1 and 2 below are checked for every listing, and a proposal that lacks their
output is not scheduled.

**What a listed asset must be.** The pool measures every entry by its own balance at the listed address, so a listed
asset keeps five rules:

1. **One token, one listed address.** A token is listed once. For a proxy token that address is the proxy.
2. **One entry point.** No other contract address reads or moves the same balances.
3. **Balances move by transfers alone.** The asset is not a rebasing, elastic-supply, reflection or interest-accruing
   token: a holder's balance changes only when a transfer names that holder.
4. **Exact transfers.** The recipient receives the amount sent, and the token has no fee that someone can switch on.
   The pool already refuses a deposit that delivers less than the amount sent (`FeeOnTransferUnsupported`).
5. **Free to send.** The pool and the exit queue can always send it: a token whose issuer can block an address can
   hold the queue's payouts of that asset as it can hold the pool's own balance. Record that power when listing.

**Listing runbook.** Run every step on a fork of the target chain at a recent block, before the listing is proposed,
and attach the output to the proposal. `T` is the candidate address, `P` the pool, `H` a funded holder, `F` a fresh
address.

| rule | check                                                                                                                                                                                                                                                                                                                                                | passes when                                                        |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| 1    | Read `ruleOf` for every address the issuer publishes for the token (proxy, implementation, earlier deployments, bridged forms on this chain).                                                                                                                                                                                                        | none is listed, and `T` is the address users hold balances at      |
| 2    | Read the verified source of `T` and of its implementation for any path that lets another contract move balances without an allowance (a forwarding or earlier address, a controller, a balance-moving role). Then, from `H`, send 1 unit of `T` to `F` and read `balanceOf(F)` on every address already listed and on every address found in step 1. | no such path, and no other address reports the unit                |
| 2    | Send 1 unit of each listed asset to a second fresh address and read `T.balanceOf` of it.                                                                                                                                                                                                                                                             | `T` reports zero for each                                          |
| 3    | Read `balanceOf` in the source. Record `T.balanceOf(H)` and `totalSupply`, call every function anyone may call that changes supply or an index (`rebase`, `accrue`, `distribute` and the like), advance the fork by one day, read again.                                                                                                             | `balanceOf` returns a stored amount, and both values are unchanged |
| 4    | Send a round amount from `H` to `F`; read the source for a fee, tax or burn setting and who can change it.                                                                                                                                                                                                                                           | `F` receives exactly the amount, and no such setting exists        |
| 5    | Read the source for a pause, a block list or a seizure power.                                                                                                                                                                                                                                                                                        | each power found is written into the proposal with its holder      |
| all  | Deposit to a fork copy of the pool with the asset listed, run an adaptor spend that returns it, withdraw.                                                                                                                                                                                                                                            | each note's value equals the pool's balance change                 |

The listing itself is one governance batch through the timelock: `allowAsset(T)` and `setCaps(T, deposit cap, pool
cap)` on the policy, and the asset's outflow limits on the pool. The guardian or governance can take the asset off at
once with `disallowAsset` or `denyAsset`; neither touches notes of the asset already in the pool, which exit as
before. Repeat steps 2 and 3 whenever the token's implementation changes.

**Stage schedule.** Raw units per asset are in the network config; the dollar figures are the design intent.

| stage | deposit cap | pool cap    | earliest step up                |
| ----- | ----------- | ----------- | ------------------------------- |
| 0     | about $1k   | about $25k  | at launch                       |
| 1     | about $5k   | about $250k | `[[JAY: cap amounts]]`          |
| 2     | about $25k  | about $2.5M | `[[JAY: cap amounts]]`          |
| 3     | about $100k | about $25M  | with the second proof gate live |

Raw units per asset sit in each network's config. The Sepolia test pool lists two test tokens at stage 0: hUSD (6
decimals) at 1,000 per deposit and 25,000 per pool, and hETH (18 decimals) at 0.3 per deposit and 8 per pool. The
mainnet assets and amounts: `[[JAY: cap amounts]]`.

## 3. The outflow limit

Every token that leaves the pool passes one ledger, per asset, per window of one UTC day: the withdraw, the relayer-fee
withdraw and the withdraw that pays an adaptor (`OutflowLedger.payProven`, which also applies the second proof gate of
section 7), and the refund of an unclaimed escrow (`OutflowLedger.pay`). A settlement moves no tokens, so it needs no
meter.

**The ledger counts net outflow.** Every entry of an asset (a deposit, an escrowed payment) credits its window by its
amount. Capital that leaves and comes back in the same window frees the room it took. An entry counts in its own window
only: every window starts from zero.

Three numbers per asset (the Sepolia test pool: T = P/20, L = P/4 and D = 24 hours, so per window hUSD 1,250 and
6,250, hETH 0.4 and 2):

- **Instant budget (T):** net outflow in the window up to this amount pays at once.
- **Daily limit (L):** net outflow above the instant budget, up to this amount, is booked into the exit queue.
- **Queue delay (D):** a booked payout pays this long after it was booked, at most 72 hours.

Net outflow beyond the daily limit waits for the next window. The meter counts the window's cumulative outflow, never
the size of one exit, so splitting an exit changes nothing; a withdraw has a change output, so a large exit can be taken
in parts over several windows.

**Floors.** Whatever governance configures, the instant budget is at least 2% and the daily limit at least 10% of the
asset's pool balance at the window's first touch. An asset with no configured limit gets exactly the floors.

**Who can be booked.** A payout books to a recipient with no code. A recipient with code (a router, an adaptor,
an executor, an account with delegated code) handles its tokens in the same transaction, so it is paid from the instant
budget only, and its exit waits for the next window once that budget is spent. The one exception is a withdraw whose
proof binds `INTENT_NO_CALL` (note-format.md, section 7): it pays its recipient without asking it, so it books like one
to a plain address, unless the recipient is a contract that submits the withdraw itself. A user who prefers the queue
names a plain address or, for a smart account, binds that intent.

**Refusals carry their answer.** A refused payout reverts with the asset, the room left and the next window's start
(`DailyOutflowLimitReached`, `InstantOutflowSpent`). Wallets read the same numbers before they submit, through
`outflowRemaining(asset)`, and read a booked payout's id, value and release time from the withdraw's receipt
(`PayoutBooked`).

**Under a soft pause or a freeze** the hatch meter applies as well: an exit then passes both meters.

## 4. The exit queue

Booked payouts go to `ExitQueue`, a separate contract with no owner, no admin and no upgrade path. The pool sends it the
tokens with each booking, and it accepts a booking only when its balance of the asset covers everything it owes in that
asset. Each payout records its asset, recipient, value and release time.

- From its release time anyone may release a payout, and it pays its recorded recipient.
- The delay is fixed per queue, so release times follow booking order.
- Each payout releases on its own: one that its token refuses to pay holds no other.
- No power can change, cancel, hold or redirect a booking, and a pool upgrade cannot reach the queue.
- Governance can point the pool at a new queue bound to it, through the timelock. That changes where later bookings
  go and leaves every earlier one where it is. The pool checks that the new queue names it and carries a delay of at
  most 72 hours; the queue's code is governance's choice, so a queue swap carries the same trust as an implementation
  upgrade and is public for the same timelock delay.

## 5. How long an honest exit waits

Let B be the asset's pool balance, L the daily limit, T the instant budget, D the queue delay and v the exit's value,
with v at most L (a larger exit is taken in parts).

- A closure episode can hold an exit at most 72 hours. A freeze holds exits only through that episode (section 6).
- When the window has room, the exit pays at once (inside T) or after D (inside L).
- When other exits have spent the window's room, the exit waits for a later window. For a window to refuse it, more than
  L - v of net outflow has to stand in that window at the moment the exit arrives.
- So an exit to a plain address that finds room in its window waits 72 h + D at most, which is 144 h with D at its 72 h
  maximum. Each window without room adds up to 24 h.
- If nothing enters the pool meanwhile, at most floor(B / (L - v)) windows can be without room, because each one takes
  more than L - v out of the pool. With entries, the number of such windows depends on the traffic of each window, and
  the balance sets no bound on it.
- An exit to a recipient with code uses T in place of L, with no D; one that binds `INTENT_NO_CALL` waits as an exit to
  a plain address does.
- An adaptor round trip (`runAdaptor`) pays its outbound leg from the instant budget and credits nothing back, so a
  busy adaptor spends the window's instant room; other exits to recipients with code then pay from the next window,
  and exits to plain addresses book as usual.

The queue delay is a fixed, published rate rule, like the hatch meter: it sits outside the closure budget, and no
closure, freeze, upgrade or role holds a queued payout. The longest wait any power can add stays 72 hours per episode.

While the second proof gate is live (section 7), a payout that books also needs its second proof, which anyone can
produce with the public prover and record; outflow inside the instant budget never needs one. The wait above
therefore assumes the public second prover is running. Without it, booked outflow waits for a second proof while the
instant budget keeps paying, at least 2% of the balance per window, until governance replaces or removes the second
verifier. While the council's
suspension of the second verifier runs, nothing books, and the instant budget keeps paying; the suspension ends with
its episode, so it adds at most 72 hours, inside the same budget.

## 6. The freeze

A freeze is held by a 2-of-3 Safe (`FREEZER_ROLE`, named in each network's config) and follows the published trigger
note: for the Sepolia test pool `docs/freeze-triggers.md`, conditions C1 to C5, power sunset 180 days after the deploy.

**What a freeze is.** A soft pause that ends by itself. The freeze raises the soft pause the way `pause()` does (a fresh
pause episode, so the hatch meter takes a fresh base) and marks it to lapse at the freeze's end, the same lapse the hard
pause already uses for a soft pause it sets.

**While a freeze runs:**

- deposits, transfers, splits, joins, settlements and escrowed payments stop, as under a soft pause; completions of
  escrows run with the exits;
- every exit is held, but only inside the shared closure episode: the freeze opens the episode or joins the running
  one, and its exit hold ends with that episode, at most 72 hours. When the episode's cooldown is running, the freeze
  holds the other actions only;
- after the episode, exits run under the outflow ledger and the hatch meter until the freeze ends;
- queued payouts release on schedule, and escrow refunds pay through the ledger like every other payout;
- the pauser may still set a soft pause, which then outlives the freeze; a hard pause raised during a freeze runs to its
  own end even when the freeze ends first; the council may lift the exit hold early.

**How it ends.**

- It lapses by itself `FREEZE_WINDOW` (8 days) after it starts, so a verifier replacement through a 7-day timelock
  lands while it runs.
- The Safe may end it early; the next freeze can then start `FREEZE_SPACING` (7 days) later. Governance may end it
  early through the timelock; the next freeze can then start at once.
- An early end shortens the soft pause to the end of the episode's exit hold: deposits and the other actions reopen
  together with the exits when that hold ends. The security council can lift the hold at once (`liftHardPause`).
- Governance ends a freeze with `unfreeze`. An `unpause` alone lifts the soft pause and keeps the freeze's recorded end,
  so a hard pause raised later on the unpaused pool would hold the other actions until that end; the runbook therefore
  ends a freeze with `unfreeze` first.
- After a freeze lapses, the next can start 7 days later.
- The power ends at a dated sunset. Governance sets it at most `FREEZE_POWER_LIFETIME` (365 days) ahead; from then on
  the pool accepts only an earlier sunset, never zero, so the power keeps its end and stays ended once it ends. Until
  the first sunset is set, no freeze can be raised. Only an implementation upgrade through the timelock could extend
  it, and that upgrade is public for the whole timelock delay.

**The shared budget.** The freeze spends the same closure budget as the council. An episode a freeze opens is the
episode of its period: once it ends, every closure (the council's hard pause and suspensions included) waits out the
72-hour cooldown. A freeze Safe that raises and ends a freeze every 7 days can hold exits 72 hours in each 7 days and
keep the council's closures for the cooldowns between. The trigger note binds the Safe to its published triggers, and
the council's own hard pause remains available whenever an episode is not running or cooling down.

**Separate holders.** The pool refuses a freeze from an account that also holds `PAUSER_ROLE` or `HARD_PAUSER_ROLE`, so
the freeze always comes from a holder apart from both pause levels.

**At launch.** The freeze sunset, the key root, the `FREEZER_ROLE` grant, the exit queue and the outflow limits are
governance calls, scheduled in the first timelock batch after deployment. They take effect one timelock delay after
launch. Until then exits pay from the instant floors (2% of the balance per window, plus the window's entries) and the
council's hard pause is the closure power.

**Raising it without a signature.** Besides the Safe, a freeze can be raised with a one-time secret from a set
committed in advance. Each secret is two shares held by two different freeze holders; governance stores the Merkle root
of the set (`setFreezeKeyRoot`), whose leaves are `keccak256(bytes.concat(keccak256(abi.encode(shareOne, shareTwo))))`
with OpenZeppelin's sorted-pair tree. Raising takes two transactions from any sender:

1. `commitFreeze(keccak256(abi.encode(shareOne, shareTwo, trigger, evidenceHash)))`.
2. At least one block later, `revealFreeze` with both shares, the Merkle proof, the trigger and the evidence hash.

A reveal that passes the Merkle check spends its secret for good, and is recorded even when the freeze itself is
refused (one running, the spacing, the sunset), so a revealed secret never works twice. Someone who copies a reveal
can only raise the same freeze, bound to the same trigger and evidence. The leaf is hashed twice, so the children of an
inner node never pass as shares. The path uses keccak alone: no signature recovery, no precompile.

**Escrows in a freeze.** An escrow's completion is held only while the freeze's episode holds exits, as under a hard
pause; the refund delay (72 hours plus 72 hours after the expiry) outlasts it, so the payee keeps at least 72 hours of
open completion time. Two other instant powers leave an open escrow to its refund alone, which pays the payer back: a
removal of the posting verifier, and a revocation of the compliance key the escrow's core was minted under. The trigger
note names both.

**When the hash-only exit is live for every note.** Then a freeze may hold proof-verified exits for its whole window,
because every owner can still leave through the hash-only door. That step is planned for the capped mainnet as new
implementation code through the timelock, once that exit covers every note the pool holds. The Sepolia test pool runs
the current code, which keeps the exit hold inside the shared episode.

## 7. The second proof gate

A second verifier, in a proof system with different assumptions, can be required on outflow above the instant budget.

- **What it checks.** One word: `keccak256(abi.encode(circuitId, publicInputs)) mod p` of the exit it backs
  (`secondProofWord`), so any second proof system can attest any exit shape.
- **Recording.** Anyone may submit a second proof (`recordSecondProof`). The pool checks it against the live second
  verifier and records the word with that verifier's address. A booked payout whose statement has the word consumes the
  record. A record counts only while the verifier that made it is live, so a replacement starts from a clean slate.
- **When it is needed.** Exactly when a proven payout books: the window's net outflow passes the instant budget. The
  gate meters the window's cumulative outflow, never the size of one exit. A recipient with code books only under
  `INTENT_NO_CALL`, so no other payout to it meets the gate; an escrow refund has no proof behind it, so it never
  needs one.
- **On and off.** The gate is the circuit slot `CIRCUIT_DUAL_PROOF` (6). It is off while the slot is empty. The
  registry adds and activates the second verifier through the governor's delay; only the governor removes the live one,
  under the same delay rules as an activation (the governor's floor, and after the kernel freeze a public
  announcement 30 days ahead). A removal empties the slot and ends any suspension of it, so no second proof is
  required: a removal never holds an exit. Removal stays with the governor because it relaxes a check. The threshold
  is the instant budget, which governance sets through the timelock.
- **Suspension.** The security council may suspend the second verifier inside the shared closure episode. A suspension
  holds only booked outflow and records, never instant outflow, and ends with the episode.
- **A completeness fault** in the second verifier (it refuses honest proofs) throttles outflow to the instant budget,
  at least 2% of the balance per window, until governance removes or replaces it through the timelock.
- **The prover** must be public and runnable by anyone before a second verifier is activated.

The published upgrade route has three stages: Groth16 alone, then Groth16 with the second proof above the instant
budget, then the second system alone.

## 8. What a forger of the proof system could take

The bounds assume a response (a freeze or a council hard pause) within R hours of the first forged exit, the instant
budget T a twentieth and the daily limit L a quarter of the pool cap, and a 7-day timelock for the verifier
replacement. Honest entries made while exits are open add to every figure. The pool cap bounds every case.

| what is forged                                    | with the guards as built                                       | with the second proof gate live      |
| ------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------ |
| a withdraw proof only (one verifier at fault)     | at most 7 windows of L: the whole capped pool at the default L | at most T per window, with no freeze |
| any other circuit, or the proof system as a whole | the whole capped pool, at up to L per window                   | the same                             |

A forged transfer, split, join or settlement creates real notes with real owners. They stay withdrawable after any
verifier swap, and a second system proves their withdraw honestly, since the minted leaf is really in the tree. So for
the young proof system the pool cap is the honest bound, and every cap stage is set with that in mind. The second proof
gate covers the exit itself: it holds a forger of the withdraw verifier alone to T per window, and a second proof on
every circuit that creates notes is the step that extends it to the other rows.

A freeze that opens the closure episode sets the cooldown for every closure after it (section 6). If the Safe raises
one before the forged exits start, the council's first hard pause can come only after the episode and its cooldown,
so a forger gains up to three more windows of L (about 3L) on the first column, and up to three of T on the second.

## 9. Who holds what

| power                                                            | holder                                      | effect                                                                 | how it ends                                   |
| ---------------------------------------------------------------- | ------------------------------------------- | ---------------------------------------------------------------------- | --------------------------------------------- |
| cap step up, `liftCaps`                                          | governance (timelock)                       | loosens entry                                                          | public for the whole timelock delay first     |
| cap step down, deny an asset                                     | guardian                                    | restricts entry                                                        | lifted by governance                          |
| outflow limits, the exit queue                                   | governance (timelock)                       | sets the rule                                                          | public for the whole timelock delay first     |
| freeze sunset, freeze key root                                   | governance (timelock)                       | sets the freeze power's end and its secrets                            | the sunset only moves earlier, never to zero  |
| second verifier: add, activate, remove                           | governor (registry, through its delay)      | turns the second proof gate on, replaces it, or turns it off           | public for the governor's delay first         |
| soft pause                                                       | guardian (`PAUSER_ROLE`)                    | holds non-exits; exits run under the hatch meter                       | lifted by governance                          |
| unpause                                                          | governance (`DEFAULT_ADMIN_ROLE`, timelock) | ends a soft pause; refused while a hard pause or a main-door hold runs | public for the whole timelock delay first     |
| hard pause, exit-verifier suspension, second-verifier suspension | security council                            | closes exits (the second verifier: holds booked outflow)               | inside the shared 72 h episode                |
| lift a hard pause, or a freeze's or main-door hold's exit hold   | security council                            | reopens exits early                                                    | takes effect at once                          |
| freeze                                                           | freeze Safe (2-of-3), or a two-share secret | holds non-exits for its window, exits inside the shared episode        | lapses by itself; 7-day spacing; dated sunset |
| end a freeze early (`unfreeze`)                                  | freeze Safe, or governance (timelock)       | ends the window; the exit hold runs to the episode's end               | Safe: 7-day spacing; governance: none         |
| commit a freeze secret                                           | anyone                                      | records a commitment for a later reveal                                | a commitment raises nothing by itself         |
| queue release                                                    | anyone                                      | pays a due payout to its recorded recipient                            | none needed                                   |
| second proof record                                              | anyone with a valid second proof            | lets one booked payout through the gate                                | consumed on use                               |

Role holders: the four Safes each network's config names (the Sepolia ones in `docs/deploy.md`); mainnet:
`[[JAY: role holders]]`. Timelock and admin-transfer delays: 3,600 s on the Sepolia test pool; mainnet:
`[[JAY: mainnet delays]]`.

## 9a. The main-door hold and the hash-only exit's pay path

The hash-only exit (a test-only prototype today) protects a note's owner from a curve or proof-system attacker as far
as the main door holds back that attacker's proofs. The pool carries that part in production code: for the closure
episode the main door pays no proof-verified exit, and for as long as the hold stands after it, proof-verified payouts
take at most half of each window, so the hash exits always have the other half:

- **The hold.** Once the verifier registry declares a cryptographic emergency, anyone may call `holdMainDoor()`. The
  soft pause then stands for as long as the hold does (a lapsing pause found in force stops lapsing), and
  proof-verified exits wait to the end of the shared closure episode the hold opens or joins, inside the 72 h budget;
  in the episode's cooldown the hold holds non-exits only. One hold per declaration: a second call while it runs
  changes nothing, and a released declaration never raises it again. Governance alone (the timelock) ends it with
  `releaseMainDoor()`: a pause the hold set, or a lapsing pause it found (a hard pause's or a freeze's), lifts, or
  lapses with a hard pause or freeze still running; any other pause it found (the guardian's) stays. `unpause` is
  refused while the hold stands (`MainDoorStillHeld`), so a standing hold always keeps the pool paused and the release
  is the one way to end it. Past the closure episode, exits run under the soft pause's hatch meter for as long as the
  hold stands. The hash door's other openings (the council's, a key-curve canary solved in public) raise the same hold;
  the pairing canary does not, since the verifiers already fail closed without the pairing.
- **The reserved half.** While the hold stands, a proof-verified payout (withdraw, withdrawFee, an adaptor withdraw)
  may fill a window only up to half its daily limit (`HASH_EXIT_RESERVE_BPS`, 5,000); a hash exit may fill all of it.
  Past the closure episode a forger who goes first in every window therefore takes at most L / 2 per window, and the
  owners leaving by the hash door take at least the other L / 2. Without the hold, every payout shares the full window
  first-come, as section 5 states.
- **The pay path.** A hash exit pays through `payHashExit`, on the same per-asset window as every payout and on the
  hatch meter under a soft pause outside a hard pause, but on no closure budget: no pause, freeze or hold stops it.
  The part inside the instant budget pays at once (the signed relayer fee comes out of that part); the rest, up to the
  daily limit, books into the exit queue for the same payout, and only after the same call made a transfer to that
  payout (the at-once part, or a zero-value transfer once the instant budget is spent), so a payout that cannot
  receive never sits in the queue. An exit that only books pays its relayer no fee. What does not fit stays owed, and anyone may release it as
  room frees up. No second proof applies (a hash exit has no proof statement) and no recipient code gate (the owner
  bound the payout). A refused transfer pays nothing and leaves the note's claim owed and rebindable.
- **The stated wait.** With hash exits an asset's only outflow, an owed amount A has left after at most ceil(A / L)
  windows, L the asset's daily limit as the window computes it, and its booked parts pay one queue delay (at most
  72 h) after their window. Beside a forger's proof-verified payouts under a hold, L / 2 takes the place of L. For a
  token that refuses zero-value transfers, the instant budget I takes the place of L once the first exit of a window
  has spent it. The prototype's forge suite shows a 1-unit note against a 0.1-unit window leave in exactly ten
  windows, the first at once, a second owner book a whole note once a first has spent the instant budget, and a
  forger refused past half the window while the hold stands.
- **The standby keystore under a hold.** Once the hash exit ships, `refreshStandbyKeystore` and an
  `adoptStandbyKeystore` that takes the live root must also refuse while a main-door hold stands, as they refuse during
  a closure episode and a freeze. A declared emergency still adopts the announced standby at its own root.
- **Closing and re-arming** (prototype). The governor closes a declared or council opening, which releases the hold;
  anyone closes a pairing-canary opening once the pairing answers again; a key-curve-canary opening never closes. The
  next opening starts a new record with its own cutoff. A declaration opens the door once: if governance releases its
  hold before anyone opens the door (a false alarm), that declaration neither raises the hold nor opens the door
  again, and the registry declares once. The council's opening and the key-curve canary remain the routes to the door
  from then on.
- **The council's opening** (prototype) raises a hold no declaration keys, which governance alone ends. While the
  door stays in the test-only harness the council may close and reopen it at will, and each opening holds deposits,
  transfers and settlements again; exits stay open under the hatch and the hash door. Before the door moves toward
  production, council openings take a spacing and a sunset like the freeze's, and the power joins the table in
  section 9.

## 10. Where the code lives

- **`OutflowLedger`**, a linked library on the pool's own namespace `hisoka.darkpool.outflow`: `pay` and `payProven`
  for every payout, `credit` for every entry (from the entry path in `DarkPoolAdmin.pullEntry`), the hatch meter, the
  shared closure episode (opened and ended for the hard pause, the suspensions and the failover), the freeze, the
  second proof records, the main-door hold, `payHashExit`, and `dispatch`. The freeze, the second proof records and the
  hold live in the same namespace.
- **DarkPool's fallback** hands every selector DarkPool does not define to `OutflowLedger.dispatch`, which serves the
  calls of `IPoolGuards` (the freeze, the second proof records, the ledger's settings and views, and the exit views
  `exitState` and `hatchRemaining`) and refuses everything else with `UnknownSelector`.
- **`paused()`** reads the freeze's end only while a lapsing soft pause is set, so an unpaused pool pays nothing for it.
  It is a plain library call on typed storage pointers, so the pool's upgrade-safety gate stays as strict as before.
- **`ExitQueue`** is its own contract, one per pool.
- **`AssetEntryPolicy`** holds the list and the deposit caps, consulted only on entry. `DarkPoolAdmin.runAdaptor`
  refuses a spend of more than one core without a policy and passes the core count to `checkCompletion`. The pool's
  library and its policy come from one build: a policy whose `checkCompletion` takes no count answers none of the
  pool's completion calls, so every adaptor completion reverts until `setAssetPolicy` names a policy of this build.
  Deposits and plain withdraws do not depend on it.
- `ExitStorage` keeps its layout.
