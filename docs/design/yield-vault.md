# Yield share vault and the plain/yield switch

Status: experimental prototype, measured on a local Hardhat chain with real proofs.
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
- **Two switch paths between plain and yield.** A Kage swap with a maker keeps amount, pair and identity private
  and moves no tokens. The switch adaptor is always available, exact, and free of protocol fees; it shows the
  amount and the pair and keeps who switched private.
- **The fee is a share of yield, taken inside the vault only.** It is a performance fee above a per-share
  high-water mark, minted as vault shares, capped in code at 15%, with a 7-day delay on any increase. Shield,
  unshield, transfers and the switch carry no protocol fee.
- **Exits stay open in a vault mass exit.** A share note leaves the pool as share tokens through the ordinary
  withdraw, which never touches venue liquidity. The vault redeems in cash up to what the venue releases and in kind
  (idle underlying plus venue shares, pro rata) beyond it. Only vault deposits can pause.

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

### 2.3 Entry into shares

`depositToYield(vault, shares, maxAssets, proof, publicInputs)`: the user proves an ordinary deposit of `shares` of
the vault token; the adaptor checks the proof's value and asset words equal `shares` and the vault, pulls exactly
`previewMint(shares)` underlying from the caller (bounded by `maxAssets`), mints the shares and deposits them. The
amount in equals the amount the vault charges; nothing remains in the adaptor (checked on every call).

### 2.4 The plain/yield switch

Property: a free private in-pool move between plain and yield, with no unshield to the user.

**Path K: a Kage swap (amount private).** The Kage settlement circuit already swaps any two distinct assets and its
public outputs are nullifiers, a root and four encrypted output notes, so a USDC note to hUSDC note swap with a
maker hides the amount, the pair and both parties. No token moves, so the pool's backing per asset is unchanged and
solvency needs nothing new. A maker that holds both sides quotes the vault rate; when its inventory skews it
rebalances through Path A in bulk, so the public flow is the maker's net, not each user's amount. This is the
"rebalance net flows from a buffer" shape, with the maker's inventory as the buffer.

**Path A: the switch adaptor (amount public, identity private, always available).** `YieldSwitchAdaptor`:

1. The user proves an ordinary withdraw whose recipient is the adaptor and whose intent hash (withdraw public input 2) is `intentHashOf(terms, deadline)`: keccak256 of the version, chain id, adaptor, vault, direction, minimum
   output, a one-time owner key and a salt, reduced into the BN254 scalar field. A relayer that changes any term
   makes the proof fail.
2. The pool spends the note, inserts the change note, asks the adaptor to affirm this exact pull, then pays it.
3. The adaptor deposits into the vault (to yield) or redeems from it (to plain) and measures the output as a
   balance delta.
4. The measured output returns through `publicTransfer` as a public memo to the one-time key; the user claims it
   into a fresh note with a `public_claim` proof.

The memo carries the measured amount, so the output is exact with no dust and no rounding loss to the user, even
though the vault rate moves between proving and execution. The adaptor holds nothing between calls (checked). A
generic bundle executor cannot do this, because its calls are fixed when the proof is made and the vault output is
known only at execution; that is the same reason the swap adaptor measures its output.

**Why the pool cannot hide the switch amount on its own.** The pool must keep plain notes backed by idle
underlying and share notes backed by vault shares, so it has to know how much crossed between the two. With
hash-committed notes the contract learns an amount only when a proof states it. Hiding each amount leaves three
options: back plain notes with vault shares too (plain holders then carry venue risk they chose to avoid), let an
aggregator open a sum of hidden amounts (an extra service, outside the transaction and its proof), or keep the
amount inside a two-party trade where no backing moves (Path K). Path K is the private form; Path A is the
always-on public-amount form.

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
  is charged at the old rate (tested).
- The fee dilutes every share pro rata, so it needs no per-note action and nothing about it shows per user.

Where it is not taken: `DarkPool.deposit` and `DarkPool.withdraw` move exactly the proven amount; `depositToYield`
pulls exactly what the vault mints for; the switch passes the full measured output to the user. The idle buffer
earns nothing, which is a yield drag on the buffer share, not a fee.

### 2.6 Mass-exit protection

Property: no vault or venue state can hold a share note inside the pool, and a holder can always leave the vault.

Mechanism:

- **Pool level.** A share note exits by withdrawing the share token itself: one ERC-20 transfer the pool makes, with
  no call to the vault or the venue. It works at 100% venue utilisation and with vault deposits paused (tested with
  a real withdraw proof). The escape hatch therefore covers share notes with no special case, provided it pays the
  note's own asset and never tries to redeem underlying.
- **Vault level.** Cash redemption (`redeem`, `withdraw`) is bounded by `maxRedeem`: idle underlying plus what the
  venue releases now. Beyond that, `redeemInKind` pays the holder's pro-rata slice of idle underlying and venue
  shares, needs no venue liquidity, and never pauses (tested). Venue shares stay a claim on the venue, transferable
  and redeemable later.
- **Buffer.** `bufferBps` of assets stay idle so small exits never touch the venue. `rebalance` is permissionless;
  while deposits are paused it only pulls from the venue, and a venue at its supply cap takes only what it can (tested).
- **Pause scope.** `setDepositsPaused` closes `maxDeposit` and `maxMint` only. Share transfers, `redeem`,
  `withdraw` and `redeemInKind` stay open (tested).

### 2.7 Curated assets and risk profiles

Property: yield only on assets and venues governance has reviewed, with no split of the crowd by profile.

Mechanism: the adaptor keeps a listing per vault (`Unknown`, `Listed`, `Delisted`). Entry (`depositToYield`, switch
to yield) needs `Listed`. Switching out works for `Listed` and `Delisted` vaults forever, so delisting can only stop
new entries (tested). The pool's own asset policy must list each vault share token like any asset.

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

Recommendation: a share token is an ordinary ERC-20 asset. Under a typed asset preimage it is
`P2(ASSET_DOM, chain_id, ERC20_TYPE, vault_address, 0)` like any token; no vault or epoch field in `sub_id`. Reasons:
no circuit needs to know an asset is a share (both switch paths work on plain asset ids); an epoch in the asset id
changes the id the contract matches at withdraw and splits notes by deposit time; ERC-4626 shares already carry time
in their price. A vault address is 160 bits, so the packed first ciphertext word (`asset + type * 2^160`) holds it.

## 3. What each actor learns or can do

| Actor                 | Learns                                                                                | Can do                                                                                                                                                                                    |
| --------------------- | ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User                  | own share balance and its value at the vault rate                                     | enter into shares, switch either way, exit in kind or in cash                                                                                                                             |
| Payee of a share note | the share amount and the vault (as for any asset)                                     | hold it, switch it, exit it; the payer can pay in shares at the current rate                                                                                                              |
| Relayer               | for Path A: the amount, the pair, the vault, the one-time memo key (fresh per switch) | submit or drop; any change to the terms fails the proof                                                                                                                                   |
| Kage maker            | the swap terms it quotes, as for any Kage swap                                        | quote the vault rate, rebalance its own inventory through Path A                                                                                                                          |
| Raven / indexers      | ordinary `NewNote`, `NewPublicMemo` and `Deposited` events                            | nothing new to index                                                                                                                                                                      |
| Compliance key holder | decrypts share notes like any note                                                    | the same as for any note; no new power                                                                                                                                                    |
| Vault owner           | public vault state                                                                    | fee up to the cap with a 7-day delay on increases, pause deposits, set the buffer; cannot move backing or block exits                                                                     |
| Attacker              | public flows                                                                          | donation or first-depositor inflation is unprofitable and leaves a victim whole (tested); sandwiching a switch is bounded by `minOut`; altering a relayed switch fails the proof (tested) |

What is public, by path: entry into shares shows the depositor, the underlying amount and the share amount (as any
deposit shows its amount). A Path A switch shows the amount, the pair and the time, and hides the owner. A Path K
switch shows a Kage settlement and nothing about amount or pair. An exit shows the asset (share token or
underlying) and amount, as for any asset. A full exit in shares matches its entry share count exactly, the same
amount-matching any pool has; yield neither adds nor removes cover there.

## 4. Cost (measured, local Hardhat chain, real UltraHonk proofs, bb optimized verifiers)

| Action                                                                   | Gas                    | Compared with                                                       |
| ------------------------------------------------------------------------ | ---------------------- | ------------------------------------------------------------------- |
| plain deposit                                                            | 974,123 to 974,315     | baseline                                                            |
| `depositToYield` (deposit proof + vault mint)                            | 1,074,481 to 1,080,496 | +100k to +106k over a plain deposit                                 |
| plain withdraw                                                           | 1,010,299              | baseline                                                            |
| withdraw of a share note in kind (venue frozen, deposits paused)         | 1,033,178              | +22.9k, mostly the receiver's first share-balance write [inference] |
| Path A to yield: `executeSwitch` (withdraw proof + vault deposit + memo) | 1,210,099 to 1,210,281 | +200k over a plain withdraw                                         |
| Path A: claim the share memo (`publicClaim`)                             | 968,488 to 968,584     | second proof of the switch                                          |
| Path A to plain: `executeSwitch` (withdraw proof + vault redeem + memo)  | 1,257,765 to 1,257,923 | the redeem pulls from the venue                                     |
| Path A: claim the underlying memo                                        | 973,561 to 973,777     |                                                                     |
| vault `deposit` (idle) / `redeem` (idle)                                 | 102,882 / 96,233       | mock venue                                                          |
| vault `rebalance` push / fee-accrual mint                                | 135,049 / 107,860      | mock venue                                                          |
| vault `redeem` from buffer with venue frozen / `redeemInKind`            | 103,352 / 103,960      | mock venue                                                          |

- Path A total: about 2.18M gas to yield and 2.23M to plain, two proofs. With a same-transaction partial-note
  completion the claim proof folds into the switch, saving about 0.95M [estimate].
- Path K: one Kage settlement; the repository gas bench pins `settleSwap` at a ceiling of 1,487,000 [ceiling].
- Calldata: `executeSwitch` adds 224 bytes over the withdraw it wraps (a 6-word static terms tuple and the deadline).
- Donation attack, worst case (1-wei seed, attacker deposits 1 wei and donates 1,000 tokens before a 100-token
  deposit): the victim loses 81,818,196,694,218 wei (about 0.00008%) and the attacker loses about 700 tokens.
- Circuits: none touched, so gate counts and LOG_N are unchanged for every circuit.
- Bytecode: `DarkPool` unchanged at 19,788 B. New: `HowlShareVault` 9,704 B, `YieldSwitchAdaptor` 6,876 B, both well
  inside EIP-170 (24,576 B).
- Venue gas on mainnet (Aave supply and withdraw) is larger than the mock's; the vault's own overhead per call is the
  venue reads behind the fee accrual and the buffer logic.

## 5. Fixed rules

| Rule                                                    | Holds                                                                | How                                                                                                         |
| ------------------------------------------------------- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| One shared crowd                                        | yes in the pool; at the boundary the asset shows, as for every asset | share notes are ordinary notes; one vault per asset; per-user profiles set aside                            |
| Compliance only inside the transaction and its proof    | yes                                                                  | no screening, registry or waiting room in the vault or adaptor; curation stops entry only                   |
| Exits never blocked beyond 72 h                         | yes                                                                  | share-note withdraw needs no vault or venue; vault exits never pause; in-kind redemption needs no liquidity |
| Every historical root stays valid                       | yes                                                                  | untouched                                                                                                   |
| No fees on shield or unshield                           | yes                                                                  | the fee lives in the vault, on yield only; the switch is free                                               |
| Withdraw stays its own circuit; `parents` stays         | yes                                                                  | untouched; the switch rides the existing withdraw                                                           |
| No live service that can freeze funds in the spend path | yes                                                                  | the venue matters only for cash redemption; in kind always works                                            |

## 6. Mechanisms set aside, and why

- **A pool-level convert proof that hides the switch amount.** It needs either plain notes backed by venue shares
  (plain holders silently take venue risk) or an aggregator to open hidden sums (an extra service). Path K gives the
  private form through a two-party trade instead.
- **Per-user risk profiles as separate vaults.** Each profile is another share asset and another exit crowd.
- **Vault or epoch identity in the asset id.** No circuit needs it, and an epoch changes the withdraw match.
- **Epoch-batched deposits to hide deposit time.** Deposits are public transactions, so batching adds no cover.
- **A fee the owner can raise at once.** Replaced by the code cap and the 7-day delay.

## 7. Limits and the next milestones

- **Path A shows the switch amount.** Wallet mitigations: prefer Path K when a maker quotes; split large switches
  into round amounts at spread times; default-on keeps most users from switching at all.
- **Two proofs per Path A switch.** Partial-note completion would make it one.
- **One venue per vault.** Moving venues means a new vault and a switch; a timelocked multi-venue allocator is the
  next design if one venue is not enough.
- **In kind depends on the venue share staying transferable.** Static aToken wrappers, sUSDS and Morpho vault shares
  are plain ERC-20 shares; each venue's transfer rules are a listing check.
- **Share decimals.** The offset adds 6 decimals (hUSDC has 12, a WETH vault 24); note values stay far inside u128
  for the curated assets.
- **The one-time memo key must come from the wallet seed** (a counter-derived incoming key), so a crash between the
  switch and the claim never strands the memo.
- **Measured against a mock venue.** The next run measures the same flows against real venues on a mainnet fork.

## 8. Interactions with other work

- **Per-version value ledger:** a share token is one more asset per version; nothing special.
- **Asset policy and caps:** each share token must be on the entry list; a cap on a share asset can be valued with
  the vault's own `convertToAssets`, with no oracle.
- **Escape hatch and pauses:** the hatch pays the note's own asset, so share notes need nothing extra; a soft pause
  that stops adaptors stops Path A switches, while the hatch keeps share notes exitable.
- **Partial notes:** fold the Path A claim into the switch transaction.
- **Typed asset id, chain id in the asset id, packed ciphertext:** section 2.9; a share token is an ordinary 160-bit
  ERC-20 address.
- **Payment requests:** a request in underlying units is paid in shares at the current rate; the wallet converts.
- **Lazy roots:** the claimed note becomes spendable once a root covers it, as for any new note.
- **Kage submission rules:** Path K inherits today's settlement rules, including the staked-solver signature.
