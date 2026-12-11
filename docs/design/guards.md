# Guards: deposit caps, the outflow limit and the exit queue

The guards bound what can enter and leave the pool while the proof system and the curve behind it are young. Each one
is plain Solidity with its numbers fixed in code or set in public by governance, and each one either restricts or ends
by itself. No guard can move, redirect or take a note's funds. This note covers what each guard does, its constants,
who holds each power and how long an honest exit can wait.

## 1. The rules every guard keeps

1. Every instant power only restricts. No power moves, redirects, cancels or takes a payout.
2. Entry limits apply to entries. A plain withdraw is never refused by an entry limit; an adaptor spend, which
   completes new notes from what the adaptor returns, follows the entry rules of the asset it brings back.
3. Exits close only inside one shared closure episode (the hard pause and every exit-verifier suspension). An episode
   ends by itself at most 72 hours after it starts, and the next one can start 72 hours after it ends.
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

**What a listed asset must be.** The pool already refuses a token that delivers less than the amount sent. A listed
asset must also keep exact transfers, and leave the pool and the exit queue free to send: a token whose issuer can
block an address or switch on a transfer fee can hold the queue's payouts of that asset as it can hold the pool's own
balance.

**Stage schedule.** Raw units per asset are in the network config; the dollar figures are the design intent.

| stage | deposit cap | pool cap    | earliest step up                |
| ----- | ----------- | ----------- | ------------------------------- |
| 0     | about $1k   | about $25k  | at launch                       |
| 1     | about $5k   | about $250k | `[[JAY: cap amounts]]`          |
| 2     | about $25k  | about $2.5M | `[[JAY: cap amounts]]`          |
| 3     | about $100k | about $25M  | with the second proof gate live |

Values in raw units: `[[JAY: cap amounts]]`. Assets: `[[JAY: testnet assets]]`.

## 3. The outflow limit

Every token that leaves the pool passes one ledger, `OutflowLedger.pay`, per asset, per window of one UTC day: the
withdraw, the relayer-fee withdraw, the withdraw that pays an adaptor, and the refund of an unclaimed escrow. A
settlement moves no tokens, so it needs no meter.

**The ledger counts net outflow.** Every entry of an asset (a deposit, an escrowed payment) credits its window by its
amount. Capital that leaves and comes back in the same window frees the room it took, so holding the limit against
other people takes new value out of the pool.

Three numbers per asset, `[[JAY: outflow limit]]`:

- **Instant budget (T):** net outflow in the window up to this amount pays at once.
- **Daily limit (L):** net outflow above the instant budget, up to this amount, is booked into the exit queue.
- **Queue delay (D):** a booked payout pays this long after it was booked, at most 72 hours.

Net outflow beyond the daily limit waits for the next window. The meter counts the window's cumulative outflow, never
the size of one exit, so splitting an exit changes nothing; a withdraw has a change output, so a large exit can be taken
in parts over several windows.

**Floors.** Whatever governance configures, the instant budget is at least 2% and the daily limit at least 10% of the
asset's pool balance at the window's first touch. An asset with no configured limit gets exactly the floors.

**Who can be booked.** A payout books only to a recipient with no code. A recipient with code (a router, an adaptor,
an executor, an account with delegated code) handles its tokens in the same transaction, so it is paid from the instant
budget only, and its exit waits for the next window once that budget is spent. A user who prefers the queue names a
plain address.

**Refusals carry their answer.** A refused payout reverts with the asset, the room left and the next window's start
(`DailyOutflowLimitReached`, `InstantOutflowSpent`). Wallets read the same numbers before they submit, through
`outflowRemaining(asset)`.

**Under a soft pause** the hatch meter applies as well: an exit then passes both meters.

## 4. The exit queue

Booked payouts go to `ExitQueue`, a separate contract with no owner, no admin and no upgrade path. The pool sends it the
tokens with each booking, and it accepts a booking only when its balance of the asset covers everything it owes in that
asset. Each payout records its asset, recipient, value and release time.

- From its release time anyone may release a payout, and it pays its recorded recipient.
- The delay is fixed per queue, so release times follow booking order.
- Each payout releases on its own: one that its token refuses to pay holds no other.
- No power can change, cancel, hold or redirect a booking, and a pool upgrade cannot reach the queue.
- Governance can point the pool at a new queue bound to it, through the timelock. That changes where later bookings
  go and leaves every earlier one where it is.

## 5. How long an honest exit waits

Let B be the asset's pool balance, L the daily limit, T the instant budget, D the queue delay and v the exit's value,
with v at most L (a larger exit is taken in parts).

- A closure episode can hold an exit at most 72 hours.
- When the window has room, the exit pays at once (inside T) or after D (inside L).
- When other exits have spent the window's room, the exit waits for a later window. Each window it waits through takes
  at least L - v of new value out of the pool, net of entries, so it waits through at most floor(B / (L - v)) windows.
- So an exit to a plain address waits at most 72 h + 24 h x (1 + floor(B / (L - v))) + D. With room in the window it is
  72 h + D at most.
- An exit to a recipient with code uses T in place of L in the same formula, with no D.

The queue delay is a fixed, published rate rule, like the hatch meter: it sits outside the closure budget, and no
closure, upgrade or role holds a queued payout. The longest wait any power can add stays 72 hours per episode.

## 6. Who holds what

| power                          | holder                | effect                                      | how it ends                               |
| ------------------------------ | --------------------- | ------------------------------------------- | ----------------------------------------- |
| cap step up, `liftCaps`        | governance (timelock) | loosens entry                               | public for the whole timelock delay first |
| cap step down, deny an asset   | guardian              | restricts entry                             | lifted by governance                      |
| outflow limits, the exit queue | governance (timelock) | sets the rule                               | public for the whole timelock delay first |
| queue release                  | anyone                | pays a due payout to its recorded recipient | none needed                               |

Role holders: `[[JAY: role holders]]`. Timelock and admin-transfer delays: `[[JAY: testnet delays]]`.

## 7. Where the code lives

- **`OutflowLedger`**, a linked library on the pool's own namespace `hisoka.darkpool.outflow`: `pay` for every payout,
  `credit` for every entry (from the entry path in `DarkPoolAdmin.pullEntry`), the hatch meter, and `dispatch`.
- **DarkPool's fallback** hands every selector DarkPool does not define to `OutflowLedger.dispatch`, which serves the
  calls of `IPoolGuards` (the ledger's settings and views, and the exit views `exitState` and `hatchRemaining`) and
  refuses everything else with `UnknownSelector`. It is a plain library call on typed storage pointers, so the pool's
  upgrade-safety gate stays as strict as before.
- **`ExitQueue`** is its own contract, one per pool.
- **`AssetEntryPolicy`** holds the deposit caps, consulted only on entry.
- `ExitStorage` keeps its layout.
