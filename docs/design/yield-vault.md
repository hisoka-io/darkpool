# Yield share vault and the plain/yield switch

Status: experimental prototype, measured on a local Hardhat chain with real proofs against a mock venue. Statements
marked [inference] are argued from source and not built; [estimate] marks a number not measured here.
Code: `packages/evm-contracts/contracts/experimental/share-vault/`.
Tests: `packages/evm-contracts/test/experimental/share-vault/`.

## 1. Recommendation in one page

- **One share vault per curated asset, yield on by default.** `HowlShareVault` is a non-rebasing ERC-4626 over one
  ERC-4626 venue (the Aave v3 static aToken, Sky sUSDS and Morpho vaults each expose an ERC-4626 interface; confirmed
  per venue at listing), with an idle buffer.
- **A share note is an ordinary note.** Its asset is the vault's share token, an ERC-20 like any other. The pool
  contract, every circuit and the note format stay exactly as they are. Verified: the full switch runs on today's
  withdraw, deposit and public_claim proofs, verified on chain by today's verifiers.
- **Entry straight into yield.** `depositToYield` mints an exact share count and shields it in one transaction.
- **Two switch paths between plain and yield; the built one is free and shows the amount.** The switch adaptor
  (built and measured) is free of protocol fees and keeps who switched private; it shows the amount and the pair, its
  output amount can link later spends unless the wallet exits in round amounts (section 3), and it depends on vault
  liquidity (section 2.4). A Kage swap with a maker [inference, not built] keeps amount and pair private from the
  public, but the maker learns both, it needs an active staked solver, and the maker is paid by spread or a fill fee.
  Today no path is both free and amount-private.
- **The fee is a share of yield, taken inside the vault only.** It is a performance fee above a per-share
  high-water mark, minted as vault shares, capped in code at 15%, with a 7-day delay on any increase and a 7-day
  window to apply it. Shield, unshield, transfers and the switch carry no protocol fee.
- **Pool exits stay open in a vault mass exit.** A share note leaves the pool as share tokens through the ordinary
  withdraw, which never touches venue liquidity. The vault redeems in cash up to what it holds idle plus what the venue
  releases, and in kind (idle underlying plus venue shares, pro rata) beyond it, as long as the venue share stays
  transferable. Only vault deposits can pause.

## 2. Mechanisms and the property each gives

### 2.1 One vault per asset, default on

Property: the yield crowd is the main crowd for each asset, so the plain crowd is the exception users opt into.

Mechanism: one `HowlShareVault` per curated asset (for example hUSDC over a USDC venue). The wallet's default path
for a curated asset is `depositToYield`; plain stays one toggle away. The vault is immutable (no proxy) and its
owner cannot move backing. Owner powers, all bounded: propose a fee up to the code cap (increases wait 7 days),
set the fee recipient, pause deposits, set the buffer target (up to 100% idle, which is also the de-risking lever:
set 100% and rebalance to pull everything out of the venue).

### 2.2 A share note is an ordinary note

Property: inside the pool a share note and a plain note are indistinguishable, and no circuit or format change is
needed.

Mechanism: the note's `asset_id` is the vault share token address. The leaf commits the plaintext fields as for any
note; the asset sits inside the encrypted ciphertext. Transfers, splits, joins and Kage swaps treat share notes like
any asset. Yield accrues as the share price rises; the note value (a share count) never changes, so a share note
compounds with no reward notes, no claims and no epoch table.

A note-type flag on the underlying's asset id was considered and not used: a share is backed by a different token,
so the pool's per-asset backing needs a different asset id anyway, and `note_type` already means the ownership kind
(single key or group), which every spend circuit asserts.

### 2.3 Entry into shares

`depositToYield(vault, shares, maxAssets, proof, publicInputs)`: the user proves an ordinary deposit of `shares` of
the vault token; the adaptor checks the proof's value and asset words equal `shares` and the vault, pulls exactly
`previewMint(shares)` underlying from the caller (bounded by `maxAssets`), mints the shares and deposits them. The
amount in equals the amount the vault charges; nothing remains in the adaptor (checked on every call).

### 2.4 The plain/yield switch

Property sought: a free private in-pool move between plain and yield, with no unshield to the user. What is built
gives "free and in-pool, amount public"; the amount-private form is argued below and not built.

**Path A: the switch adaptor (built; amount public, identity private, free).** `YieldSwitchAdaptor`:

1. The user proves an ordinary withdraw whose recipient is the adaptor and whose intent hash (withdraw public input 2) is `intentHashOf(terms, deadline)`: keccak256 of the version, chain id, adaptor, vault, direction, minimum
   output, a one-time owner key, a salt and the deadline, reduced into the BN254 scalar field. A relayer that changes
   any term makes the proof fail (tested).
2. The pool spends the note, inserts the change note, asks the adaptor to affirm this exact pull, then pays it. The
   adaptor affirms only a pull it started itself with the same intent, so the same proof sent straight to the pool
   reverts and spends nothing (tested, with the proof still usable through the adaptor afterwards).
3. The adaptor deposits into the vault (to yield) or redeems from it (to plain) and measures the output as a
   balance delta.
4. The measured output returns through `publicTransfer` as a public memo to the one-time key; the user claims it
   into a fresh note with a `public_claim` proof.

The memo carries exactly what the vault paid out, so the adaptor keeps nothing and charges nothing, even though the
vault rate moves between proving and execution. The only conversion loss is the vault's own floor rounding, at most
one unit of the output asset. The adaptor holds nothing between calls (checked). A generic bundle executor cannot do
this, because its calls are fixed when the proof is made and the vault output is known only at execution; that is
the same reason the swap adaptor measures its output. A switch proof expires within `MAX_INTENT_LIFETIME = 1 hour`,
because `minOut` is priced at the rate when it was made; a wallet re-proves rather than relaying a stale switch.

Path A availability follows the vault, not the pool:

- **To plain** calls `vault.redeem`, which is bounded by the vault's cash: idle underlying plus what the venue
  releases now. Above that the switch reverts as a whole and the note stays unspent; within it, it goes through
  (tested at zero venue liquidity). At 100% venue utilisation with the buffer drained, the switch to plain is closed
  until liquidity returns, with no time bound.
- **To yield** calls `vault.deposit`, closed while vault deposits are paused.

In that stress case a share-note holder still has the pool exit: hold the share note privately, or withdraw the
share token and call `redeemInKind` from a public address. The private in-pool route to plain is then a Kage swap
with a maker willing to take illiquid shares, if one quotes. An in-kind switch to plain (memo the idle slice and the
venue shares) is possible, but it makes the venue share a third pool asset per underlying, so it is not built.

**Path K: a Kage swap (amount private from the public) [inference, not built].** The Kage settlement circuit
already swaps any two distinct assets and its public outputs are nullifiers, a root and four encrypted output
notes, so a USDC note to hUSDC note swap with a maker shows the public a settlement and nothing about amount, pair
or parties. No token moves, so the pool's backing per asset is unchanged and solvency needs nothing new. Limits:

- The maker learns the amount and the pair of every swap it fills (the taker's intent names them). With one
  protocol-run maker, that maker sees every private switch.
- Settlement today needs a signature from an active staked solver, and the solver registry can freeze a solver.
  This conflicts with the rule that anyone may submit, which is an open decision for Kage itself. A frozen or absent
  maker removes Path K; Path A stays, with the limits above.
- The maker needs inventory on both sides and is paid by spread or a fill fee, so Path K is not free of cost to the
  user. When its inventory skews it rebalances through Path A in bulk, so the public flow is the maker's net, not
  each user's amount. This is the "rebalance net flows from a buffer" shape, with the maker's inventory as the
  buffer.
- No measurement exists beyond the repository's settlement gas ceiling (section 4); prototyping it is the next step.

**Why the pool cannot hide the switch amount on its own.** The pool must keep plain notes backed by idle
underlying and share notes backed by vault shares, so it has to know how much crossed between the two. With
hash-committed notes the contract learns an amount only when a proof states it. Hiding each amount leaves three
options: back plain notes with vault shares too (plain holders then carry venue risk they chose to avoid), let an
aggregator open a sum of hidden amounts (an extra service, outside the transaction and its proof), or keep the
amount inside a two-party trade where no backing moves (Path K).

### 2.5 The fee, and exactly where it is taken

Property: Hisoka's cut is a share of real yield, capped in code, never charged on entry, exit or switch.

Mechanism, all in `HowlShareVault`:

- `_accrueFee` runs first in `deposit`, `mint`, `withdraw`, `redeem`, `redeemInKind`, `proposeFee`, `acceptFee` and
  `setFeeRecipient`. It computes the gain above `highWaterMark` (assets per share over virtual totals), takes
  `feeBps` of it, and mints the fee recipient shares worth exactly that after minting. Every step rounds toward the
  holders.
- The mark only rises. After a venue loss nothing is charged until the price is back above the old mark, so a
  recovery is never charged as yield (tested).
- Previews price in the pending fee, so `previewRedeem`, `previewWithdraw`, `previewDeposit` and `previewMint` equal
  the call that follows in the same block (tested).
- `MAX_FEE_BPS = 1500` is a constant. A lower fee applies at once. A higher fee waits `FEE_INCREASE_DELAY = 7 days`,
  longer than the 72-hour hard-pause bound, so holders can leave before it applies; yield earned before the change
  is charged at the old rate (tested). It must then be applied within `FEE_ACCEPT_WINDOW = 7 days` or it lapses and
  needs a fresh proposal with fresh notice, so an old announcement cannot be used against later holders (tested).
- The fee dilutes every share pro rata, so it needs no per-note action and nothing about it shows per user.

Where it is not taken: `DarkPool.deposit` and `DarkPool.withdraw` move exactly the proven amount; `depositToYield`
pulls exactly what the vault mints for; the switch passes the full measured output to the user. The idle buffer
earns nothing, which is a yield drag on the buffer share, not a fee.

The mark follows the venue's own valuation (`convertToAssets`). A venue whose rate can be pushed up within one block
would let an accrual charge a fee on a gain that then disappears and lift the mark past the true price; a venue with
a withdrawal fee would put that fee on the remaining holders, because cash exits withdraw at real cost. Both are
listing criteria (section 2.7).

### 2.6 Mass-exit protection

Property: no vault or venue state can hold a share note inside the pool. At the vault level a holder can leave in
cash up to the vault's liquidity, and in kind beyond it while the venue share stays transferable.

Mechanism:

- **Pool level.** A share note exits by withdrawing the share token itself: one ERC-20 transfer the pool makes, with
  no call to the vault or the venue. It works at 100% venue utilisation and with vault deposits paused (tested with
  a real withdraw proof). The escape hatch therefore covers share notes with no special case, provided it pays the
  note's own asset and never tries to redeem underlying.
- **Vault level.** Cash redemption (`redeem`, `withdraw`) is bounded by `maxRedeem`: idle underlying plus what the
  venue releases now. Beyond that, `redeemInKind` pays the holder's pro-rata slice of idle underlying and venue
  shares, needs no venue liquidity, and never pauses (tested). Venue shares stay a claim on the venue, redeemable
  later. `redeemInKind` pays both legs in one call, so a venue that blocks share transfers (a reserve or token pause)
  blocks the in-kind exit, idle slice included, for as long as the venue keeps it blocked. Transfer behaviour under
  pause is a listing criterion.
- **Cash is first come, first served.** Any single holder may take the whole idle balance in cash; a later holder's
  in-kind exit then pays venue shares only. The late holder receives full value at the venue rate, so what moves to
  early holders is liquidity, not value, unless venue shares trade at a discount or the venue later takes a loss.
  A pro-rata cash rule needs a queue or an epoch, which delays exits, so the prototype accepts first come, first
  served; a per-holder cash cap while idle is below target is the bounded alternative.
- **Buffer.** `bufferBps` of assets stay idle so small exits never touch the venue. `rebalance` is permissionless;
  while deposits are paused it only pulls from the venue, and a venue at its supply cap takes only what it can (tested).
- **Pause scope.** `setDepositsPaused` closes `maxDeposit` and `maxMint` only. Share transfers, `redeem`,
  `withdraw` and `redeemInKind` stay open (tested).

### 2.7 Curated assets and risk profiles

Property: yield only on assets and venues governance has reviewed, with no split of the crowd by profile.

Mechanism: the adaptor keeps a listing per vault (`Unknown`, `Listed`, `Delisted`). Entry (`depositToYield`, switch
to yield) needs `Listed`. Switching out works for `Listed` and `Delisted` vaults forever, so delisting can only stop
new entries (tested). The pool's own asset policy must list each vault share token like any asset.

Listing criteria for a venue, each verified on a mainnet fork before listing:

- the venue share stays transferable at full utilisation and while the venue or its reserve is paused;
- no withdrawal fee: `previewRedeem` equals `convertToAssets` for the vault's position;
- the venue rate cannot be pushed up within one block (no donation-sensitive or spot-priced valuation);
- deposit and withdraw follow ERC-4626, including `maxDeposit` and `maxWithdraw` under caps and utilisation.

Risk profiles: one vault per asset with one governance-chosen profile (Core at launch: the largest lending market
first, a satellite only behind a cap). Offering users a choice of profile means one share asset per profile, which
splits each asset's crowd by profile; that form is set aside (section 6).

### 2.8 Revenue hooks

Shared rule for every fee: a code cap constant, a delay on increases, charged only on value an action adds, and
never on shield, unshield, transfer or the plain/yield switch.

- **Yield cut:** built here (section 2.5).
- **Kage fill fee:** a fee on fills belongs inside the settlement proof as an extra output to a fee owner, or as
  maker spread. The settlement event documents that the solver id must not feed slashing, rebates or reputation, so
  a fill fee keys on the proof, never on the solver id. It is the next design step for the Kage settlement shape.
- **Flat adaptor fee** (for example about $0.30 per swap): taken by an adaptor from its own output, in the output
  asset, before the memo, with a code cap. The switch adaptor charges none.
- **Partner share (0 to 100 bps):** a split of an adaptor fee to a wallet partner address, set per adaptor call and
  capped in code.

### 2.9 Asset identity for shares under the next note format

Recommendation: a share token is an ordinary ERC-20 asset with no share-specific field. The next note format packs
the asset id rather than hashing it: `asset_id = token + chain_id * 2^160 + asset_kind * 2^224`, `asset_kind` 0 for
ERC-20. A share is `asset_kind` 0 with `token` = the vault address. That form has no sub-id, and none is needed: no
circuit needs to know an asset is a share (both switch paths work on plain asset ids); an epoch in the asset id would
change the id the contract matches at withdraw and split notes by deposit time; ERC-4626 shares already carry time
in their price. A hashed, typed asset preimage cannot sit below 2^160, so it is incompatible with the packed
ciphertext word; the packed form avoids that conflict.

What the adaptor changes under the next format:

- Withdraw no longer carries `recipient` and `intent_hash` as public inputs; both move into the action parameters
  of the bound-params hash, next to `submitter`, `expiry` and `rule_table_root`. The adaptor recomputes the
  bound-params hash with the switch intent inside it instead of overwriting public input 2, and sets
  `submitter` = the adaptor, so only the adaptor can submit the proof.
- The switch deadline becomes the bound-params `expiry`, replacing the adaptor's own `MAX_INTENT_LIFETIME` check.
- The asset check compares the packed `asset_id` (vault or underlying plus the chain id) instead of a bare address,
  and the deposit value and asset indexes follow the new deposit layout.

## 3. What each actor learns or can do

| Actor                 | Learns                                                                                | Can do                                                                                                                                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User                  | own share balance and its value at the vault rate                                     | enter into shares, switch either way (bounded by vault liquidity), exit in kind or in cash                                                                                                                      |
| Payee of a share note | the share amount and the vault (as for any asset)                                     | hold it, switch it, exit it; the payer can pay in shares at the current rate                                                                                                                                    |
| Relayer               | for Path A: the amount, the pair, the vault, the one-time memo key (fresh per switch) | submit or drop; any change to the terms fails the proof; sending the proof straight to the pool spends nothing                                                                                                  |
| Kage maker            | the amount and pair of every swap it fills                                            | quote the vault rate, refuse to quote, rebalance its own inventory through Path A                                                                                                                               |
| Raven / indexers      | ordinary `NewNote`, `NewPublicMemo` and `Deposited` events                            | nothing new to index                                                                                                                                                                                            |
| Compliance key holder | decrypts share notes like any note                                                    | the same as for any note; no new power                                                                                                                                                                          |
| Vault owner           | public vault state                                                                    | fee up to the cap with a 7-day delay and a 7-day window on increases, pause deposits, set the buffer; cannot move backing or block exits                                                                        |
| Attacker              | public flows                                                                          | donation or first-depositor inflation is unprofitable and bounds the victim's loss to about 8e-7 of the deposit (tested); sandwiching a switch is bounded by `minOut`; altering a relayed switch fails (tested) |

What is public, by path: entry into shares shows the depositor, the underlying amount and the share amount (as any
deposit shows its amount). A Path A switch shows the amount, the pair and the time, and hides the owner. A Path K
switch [inference] shows the public a Kage settlement and nothing about amount or pair; the maker sees both. An exit
shows the asset (share token or underlying) and amount, as for any asset.

**Path A output amounts fingerprint later spends.** The switch output is set by the vault rate, so it is a value
nobody else holds (after yield, 40 tokens become about 39.87e24 shares with some 26 significant digits). The memo
publishes it, and `publicClaim` links the memo to the new leaf. A later public spend of exactly that amount, or of an
amount derived from it, links back to the switch and its time; a switch back to plain of the whole note produces a
new high-entropy amount, so the chain can run to the final unshield. Rounding the input does not help, because the
rate sets the output. Wallet rule: never spend a switch output whole in a public action; switch back or unshield
round amounts and keep the remainder as a private change note (or join it with other notes first). Today's circuits
support this with no change; the round-amount exit from a high-entropy switch output is tested, and the proof
publishes only the round amount. An adaptor mode that mints a round output and returns the remainder as a second memo
would also work, but it costs a second claim proof per switch, so it is set aside (section 6).

## 4. Cost (measured, local Hardhat chain, real UltraHonk proofs, bb optimized verifiers)

| Action                                                                                    | Gas                    | Compared with                                                       |
| ----------------------------------------------------------------------------------------- | ---------------------- | ------------------------------------------------------------------- |
| plain deposit                                                                             | 974,207 to 974,375     | baseline                                                            |
| `depositToYield` (deposit proof + vault mint)                                             | 1,074,597 to 1,080,552 | +100k to +106k over a plain deposit                                 |
| plain withdraw                                                                            | 1,010,371              | baseline                                                            |
| withdraw of a share note in kind (venue frozen, deposits paused)                          | 1,033,128              | +22.8k, mostly the receiver's first share-balance write [inference] |
| Path A to yield, vault idle only: `executeSwitch` (withdraw proof + vault deposit + memo) | 1,210,195              | +200k over a plain withdraw                                         |
| Path A to yield, vault with a venue position and pending fee                              | 1,240,625              | +30k: venue reads and the fee mint inside the vault [inference]     |
| Path A: claim the share memo (`publicClaim`)                                              | 968,512                | second proof of the switch                                          |
| Path A to plain: `executeSwitch` (withdraw proof + vault redeem + memo)                   | 1,240,823              | the redeem pulls from the venue                                     |
| Path A to plain from the buffer, venue frozen                                             | 1,222,028              | no venue call                                                       |
| Path A: claim the underlying memo                                                         | 973,717                |                                                                     |
| vault `deposit` (idle) / `redeem` (idle)                                                  | 102,882 / 96,255       | mock venue                                                          |
| vault `rebalance` push / fee-accrual mint                                                 | 135,071 / 107,860      | mock venue                                                          |
| vault `redeem` from buffer with venue frozen / `redeemInKind`                             | 103,374 / 103,982      | mock venue                                                          |

- Path A total: about 2.18M to 2.21M gas to yield and 2.20M to 2.23M to plain, two proofs. With a same-transaction
  partial-note completion the claim proof folds into the switch, saving about 0.95M [estimate].
- The 6k spread across `depositToYield` runs reproduces from run to run: the higher figure is the call made after
  two earlier leaves were inserted in the same test, so it follows the tree position of the new leaf [inference, not
  isolated]. Proof-byte calldata accounts for only 100 to 200 gas.
- Path K: one Kage settlement; the repository gas bench pins `settleSwap` at a ceiling of 1,487,000 [ceiling].
- Calldata: `executeSwitch` adds 224 bytes over the withdraw it wraps (a 6-word static terms tuple and the deadline).
- Donation attack, worst case (1-wei seed, attacker deposits 1 wei and donates 1,000 tokens before a 100-token
  deposit): the victim loses 81,818,196,694,218 wei (about 0.00008%) and the attacker loses about 700 tokens.
- Circuits: none touched, so gate counts and LOG_N are unchanged for every circuit.
- Bytecode: `DarkPool` unchanged at 19,788 B. New: `HowlShareVault` 9,704 B, `YieldSwitchAdaptor` 6,876 B, both well
  inside EIP-170 (24,576 B).
- Venue gas on mainnet (Aave supply and withdraw) is not measured here; the fork run measures it.

## 5. Fixed rules

| Rule                                                    | Holds                                               | How                                                                                                                                        |
| ------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| One shared crowd                                        | yes inside the pool; accepted split at the boundary | plain and yield are two boundary crowds per asset, accepted with yield on by default; default-on and the in-pool switch are the mitigation |
| Compliance only inside the transaction and its proof    | yes                                                 | no screening, registry or waiting room in the vault or adaptor; curation stops entry only                                                  |
| Exits never blocked beyond 72 h                         | yes at pool level                                   | share-note withdraw needs no vault or venue; vault exits never pause; vault cash and in-kind exits depend on the venue (section 2.6)       |
| Every historical root stays valid                       | yes                                                 | untouched                                                                                                                                  |
| No fees on shield or unshield                           | yes                                                 | the fee lives in the vault, on yield only; the switch is free                                                                              |
| Withdraw stays its own circuit; `parents` stays         | yes                                                 | untouched; the switch rides the existing withdraw                                                                                          |
| No live service that can freeze funds in the spend path | yes                                                 | the pool spend path never calls the vault or venue; in kind works while the venue share stays transferable (a listing criterion)           |

## 6. Mechanisms set aside, and why

- **A pool-level convert proof that hides the switch amount.** It needs either plain notes backed by venue shares
  (plain holders silently take venue risk) or an aggregator to open hidden sums (an extra service). Path K gives the
  private form through a two-party trade instead.
- **The shared rule table (a public transition `out = floor(in * num / den)` proven by membership) for the switch.**
  The table is same-token, while the switch crosses tokens (underlying and share), and a hidden-amount conversion
  between two tokens breaks per-asset backing for the reason above. Ripening and migration can share the table; the
  yield switch does not use it, and the table needs no yield-specific entry.
- **A settlement-module switch.** The pool's settlement hook moves no tokens, and a switch must move underlying into
  or out of a vault.
- **A note-type flag for yield.** See section 2.2.
- **An exact-output adaptor mode** (mint a round share count or withdraw a round asset amount, return the remainder
  as a second memo). It removes the output fingerprint but costs a second claim proof per switch; the wallet rule in
  section 3 gives the same cover for free.
- **Per-user risk profiles as separate vaults.** Each profile is another share asset and another exit crowd.
- **Vault or epoch identity in the asset id.** No circuit needs it, and an epoch changes the withdraw match.
- **Epoch-batched deposits to hide deposit time.** Deposits are public transactions, so batching adds no cover.
- **A fee the owner can raise at once.** Replaced by the code cap, the 7-day delay and the 7-day acceptance window.

## 7. Limits and the next milestones

- **Path A shows the switch amount, and its output fingerprints later spends.** Wallet rule in section 3; prefer
  Path K when a maker quotes; default-on keeps most users from switching at all.
- **Path A depends on vault liquidity.** The switch to plain is closed while the vault lacks cash and the switch to
  yield while deposits are paused; the pool exit of a share note stays open (section 2.4).
- **Path K is argued, not built.** Next: a Kage swap of a USDC note for a share note on the native-bb gate, with its
  gas, and the open decision on solver signatures against open submission.
- **Cash in a mass exit is first come, first served** (section 2.6).
- **Two proofs per Path A switch.** Partial-note completion would make it one.
- **A switch proof expires within an hour.** That is one more expiry that pulls against long-offline wallets; the
  wallet proves the switch when it is about to submit. Under the next format it becomes the bound-params `expiry`.
- **One venue per vault.** Moving venues means a new vault and a switch; a timelocked multi-venue allocator is the
  next design if one venue is not enough.
- **In kind depends on the venue share staying transferable.** Static aToken wrappers, sUSDS and Morpho vault shares
  are plain ERC-20 shares; behaviour under a venue or reserve pause is a listing criterion verified on a fork.
- **Share decimals.** The offset adds 6 decimals (hUSDC has 12, a WETH vault 24); note values stay far inside u128
  for the curated assets.
- **The one-time memo key must come from the wallet seed** (a counter-derived incoming key), so a crash between the
  switch and the claim never strands the memo.
- **Measured against a mock venue.** The next run measures the same flows against real venues on a mainnet fork and
  checks each listing criterion of section 2.7.

## 8. Interactions with other work

- **Per-version value ledger:** a share token is one more asset per version; nothing special.
- **Asset policy and caps:** each share token must be on the entry list; a cap on a share asset can be valued with
  the vault's own `convertToAssets`, with no oracle.
- **Escape hatch and pauses:** the hatch pays the note's own asset, so share notes need nothing extra; a soft pause
  that stops adaptors stops Path A switches, while the hatch keeps share notes exitable.
- **Partial notes:** fold the Path A claim into the switch transaction.
- **Typed asset id, chain id in the asset id, packed ciphertext:** section 2.9; a share token is an ordinary ERC-20
  with `asset_kind` 0.
- **Bound parameters:** section 2.9 lists the adaptor changes.
- **Rule table:** section 6; the yield switch does not use it.
- **Payment requests:** a request in underlying units is paid in shares at the current rate; the wallet converts.
- **Lazy roots:** the claimed note becomes spendable once a root covers it, as for any new note.
- **Kage submission rules:** Path K inherits today's settlement rules, including the staked-solver signature, which
  conflicts with open submission; that decision belongs to Kage and decides whether Path K is open to everyone.
