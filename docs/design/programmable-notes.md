# Programmable notes: conditions, partial notes, payment requests, claim links

Status: experimental design note. It covers conditional spend rules behind `conditions_hash`, partial notes,
payment requests, private claim links, one-step deposits to a private address, and ephemeral, inheritance and
operator notes. Two prototypes back it:

- `packages/circuits-experimental/htlc_spend`: an HTLC conditional spend circuit (39 Noir tests).
- `packages/wallets/src/experimental/`: the payment request object and the TS twin of the rule hash (40 vitest tests).

Neither is reachable from a shipped barrel, verifier or contract. All numbers were measured on nargo 1.0.0 and
bb 5.3.0, unless marked [estimate] (arithmetic from measured parts) or [source] (a figure quoted from the design
sources, not re-measured here). Section 14 lists every measurement and how to repeat it.

The design is written against today's note format. Section 12 lists what changes under the note version 2 bump.

## 1. What the kernel already guarantees (read in code)

- A note is `{note_version, asset_id, note_type, conditions_hash, value, owner, psi, parents}` and the leaf is
  Poseidon2 over all eight fields (`shared/src/common/note.nr`). Type 2 (`NOTE_TYPE_CONDITIONAL`) is defined.
- Every mint forces `conditions_hash == 0` and refuses type 2 (`shared/src/mint.nr`, `assert_valid_note_type`),
  because no circuit can spend a conditional note yet: minting one would burn it.
- Every spend path checks the input's type: `verify_spend` requires STANDARD and `open_multisig_note` requires
  MULTISIG. Transfer, split, join, withdraw, both Kage paths and the four multisig circuits all go through one
  of the two. No spend circuit reads an input's `conditions_hash`. Today the TYPE is the only spend-side guard that
  keeps a conditional note out of the standard circuits.
- The nullifier is `Poseidon2(psi, leaf_index)`: a function of the note alone, not of who spends it or how.
- The public memo path already carries a timelock: `publicTransfer` commits `_timelock` into the memo id,
  `public_claim` proves `current_timestamp >= timelock`, and `DarkPool._verifyProofTimestamp` ceilings the
  prover's timestamp at `block.timestamp + 5 minutes`. That ceiling gives a sound "not before T" clock. There is
  no floor, so "not after T" cannot be enforced today.

## 2. The rule slot (ADR-018, row 219): the part every programmable note rests on

### 2.1 Format

```
conditions_hash = 0                                         a plain note, no rule
conditions_hash = Poseidon2([COND_DOMAIN, kind, w0, w1, w2, w3, w4, w5], 8)   a rule
COND_DOMAIN     = keccak256("hisoka.cond.v1") mod BN254_Fr
```

One fixed arity for every kind, so a single circuit can open any rule and dispatch on `kind`. Six words fit
every kind in this note (wider kinds hash their extra parameters into one word). Eight inputs cost three Poseidon2
permutations. The kind is a small integer under the domain tag. Unused words are pinned to zero, so one rule has
exactly one hash. The prototype implements this in `rule.nr` and the TS twin in `experimental/conditions.ts`; the
golden values match in both languages (section 14).

### 2.2 Three invariants that must hold before any conditional note is minted

1. **Type and rule move together.** A mint accepts `note_type == CONDITIONAL` if and only if
   `conditions_hash != 0`. STANDARD and MULTISIG notes keep `conditions_hash == 0`.
2. **Standard spends refuse a rule.** `verify_spend` and `open_multisig_note` add `conditions_hash == 0` on the
   input. Today the type check already keeps conditional notes out; this second check is defence in depth and
   costs about one gate [estimate]. It moves 9 of the 11 verifiers, so it rides the format bump.
3. **Every exit path honours the rule.** An emergency exit, hatch or break-glass path that spends notes either
   proves the rule (the conditional circuit is withdraw-shaped and can serve as that note's exit) or refuses type 2. A path that skipped the rule would let an HTLC payee leave without the preimage.

### 2.3 Time

- "Not before T" (timelock, HTLC refund, vesting, inheritance, a vault's release after initiation) uses the
  existing pattern: the circuit proves `current_timestamp >= T`, range-checked to 64 bits in circuit, and the
  contract ceilings it at `block.timestamp + 5 minutes`. A rule can open at most 5 minutes early. Proofs never
  expire, so this keeps C1 (offline wallets) intact.
- "Not after T" (operator `until`, a claim deadline) needs a floor, `current_timestamp >= block.timestamp - W`,
  which makes every proof through that circuit expire after W. That is C1's tension. Keep it out of the general
  kinds; give it only to a circuit whose users are online (operator notes, section 10).
- "At least X old" (ripening, cooling-off) needs the note's age, which only root timestamps (row 302) give
  without a prover clock. No kind in this note needs it.

### 2.4 Where the rule preimage lives

The ciphertext carries `conditions_hash`, not the rule. A wallet restored from seed finds the note through Raven
and decrypts it, but without the rule's words it cannot build the spend, and that includes the refund branch.
So **every conditional note must carry its rule preimage encrypted on chain**, under the note's CEK. The
proof-bound memo (row 218 form E5: memo ciphertext in calldata, its hash one public input) is the natural carrier:
seed recovery reads it from events, and PSS mirrors it for speed. Rules negotiated off chain (an HTLC swap, an
escrow) still travel this way, so neither party depends on the other to recover. Row 219 already notes that
Raven's incoming row fits a two-word memo or the conditions preimage, not both; the memo-outside-the-leaf form
removes that conflict because the rule rides calldata, not the Raven cell.

### 2.5 One crowd

Conditional notes stay in the one shared tree and crowd if they are minted through the ordinary mint paths (a
transfer's memo output, a self note), so a conditional leaf looks like any other leaf. Spending one through its own
circuit shows only that "a conditional note was spent". It does not narrow which leaf, because nobody can tell
which leaves are conditional. Multisig spends show their action class the same way today.

Folding the rule into the standard transfer (one universal spend circuit) would hide even the action class. The
measured HTLC rule costs +402 gates (section 3). Row 222 estimates the version 2 transfer at about 16,110 gates
with 270 to spare under the LOG_N 14 edge [source], so the universal form would tip transfer to LOG_N 15
[estimate]. Recommendation: separate conditional circuits under version 2, and revisit the universal form once
row 222's combined circuit is measured.

### 2.6 The rule slot is not the reserved hook

`conditions_hash` holds a rule the note's own parties chose: it binds one note and is opened only by that note's
spend. The reserved kernel hook (rows 220 and 318: ripening, exclusion, the rule table) applies pool-wide rules to
every note. The two must stay separate. A pool-wide rule carried in `conditions_hash` would apply only to notes
whose minter opted in, and a user rule carried in the hook would become pool state. A conditional spend circuit
calls the hook like every other spend circuit does once the hook exists, so adding ripening later still needs no
note migration.

## 3. HTLC: the built prototype (row 360)

**Property.** A note pays its owner who shows a secret preimage, or pays a refund owner back after a timeout. The
owner's claim reveals the preimage to the counterparty and to nobody else, so an atomic swap on another chain can
settle.

**Mechanism.** The rule's words are `[hashlock, refund_owner, timeout, 0, 0, 0]`. The owner branch is the note's
own `owner`. The spend circuit has withdraw's public shape plus `current_timestamp` (in) and `reveal` (out):

- it opens the rule: `conditions_hash == Rule.hash()`, kind HTLC, padding zero, timeout below 2^64;
- it proves the spender's BabyJubJub scalar, then by a private `refund` bit either
  owner branch: spender owns `owner`, `Poseidon2(HTLC_LOCK_DOMAIN, preimage) == hashlock`, and
  `reveal == preimage + Poseidon2(HTLC_REVEAL_DOMAIN, psi)`; or
  refund branch: spender owns `refund_owner` and `current_timestamp >= timeout`;
- it proves membership and posts `Poseidon2(psi, leaf_index)`, the same nullifier on either branch, so a note pays
  out once whichever branch wins;
- it conserves value into a STANDARD change note bound to the consumed index, like withdraw.

The branch bit is private and both branches post the same public shape. That hides the branch from the proof's
outputs only when the wallet fills a refund's `reveal` with a fresh uniform field element (`htlcRefundFiller` in
TS; a constant filler marks every refund) and sets `current_timestamp` to the block time on both branches. Timing
still leaks: a claim usually lands before the timeout and a refund after it, the HTLC circuit is a rare action
class, and the other chain publishes the secret at a known time, so an observer who watches both chains can guess
the branch and link the two legs.

After the timeout both branches are open, as in Bitcoin HTLCs. The refund opens up to 5 minutes before `timeout`,
because the contract only ceilings the prover's timestamp (2.3). The claimer's deadline is therefore
`timeout - PROOF_TIMESTAMP_TOLERANCE`, and a swap protocol must state it that way. It gives the side that holds the
secret the shorter lock on the other chain, as usual.

**Why the reveal is masked.** An HTLC is useless for swaps unless the claim hands the preimage to the counterparty.
A plain preimage on chain would also let anyone link the Howl claim to the other chain's HTLC that carries the same
hash. The pad `Poseidon2(HTLC_REVEAL_DOMAIN, psi)` is known to payer and payee (both derive psi from the CEK), is
unique per note, and is unknown to observers. The counterparty unmasks it, `recoverHtlcPreimage` in TS, and checks
it against the hashlock. A refund publishes a fresh uniform filler word, which unmasks to garbage and is refused.

**Who learns what.**

| actor                  | learns or can do                                                                                                                                                                        |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| owner (claimer)        | spends with the preimage at any time; sees the note like any incoming note                                                                                                              |
| refund owner (payer)   | spends after the timeout; learns the preimage from the claim's reveal; can compute the nullifier (today's one-hop leak, inherent here since it is a party)                              |
| observer, relayer, Nox | sees a withdraw-shaped spend from the HTLC circuit, a nullifier and a random-looking reveal; the outputs do not show the branch, but timing against the timeout and the other chain can |
| Raven                  | a tag lookup, as for any memo note                                                                                                                                                      |
| compliance             | decrypts the note as always, and the rule preimage when it rides the memo; can unmask the reveal                                                                                        |
| attacker               | cannot claim without the preimage, refund more than 5 minutes early, lower the timeout, swap the refund owner, change the kind, or post a branch-dependent nullifier (section 14)       |

**Cost (measured).** 17,484 gates against withdraw's 17,082 on the same toolchain: **+402 gates** for the whole
rule (rule hash, lock, pad, branch logic, two range checks). LOG_N stays **15**, read from the real verification
key. Two extra public inputs, about +600 verify gas [estimate, about 300 gas per public input, row 218].

**SHA-256 lock (measured).** Bitcoin and Lightning HTLCs lock with SHA-256. The same circuit with a SHA-256 lock
(one compression block, the digest in two 128-bit words, a two-word reveal) is **38,056 gates, LOG_N 16**:
+20,572 over the Poseidon2 lock, a full LOG_N step. EVM chains can check a Poseidon2 lock with the repo's Solidity
library (23,361 gas per hash_3, section 6), so Howl-to-EVM and Howl-to-Howl swaps work with the cheap lock.
Recommendation: Poseidon2 lock in the general circuit; a SHA-256 variant only as a separate opt-in circuit if
Bitcoin or Lightning swaps become a target.

**What it needs before it ships.** The mint relaxations of 2.2 (a CONDITIONAL memo output), the rule preimage in the
memo (2.4), a verifier and a contract entrypoint mirroring `withdraw` with the `_verifyProofTimestamp` ceiling, and
the exit-path decision (2.2 item 3).

## 4. One circuit for four kinds: the two-branch family

The HTLC circuit is one instance of a general shape: branch A (the note's `owner`) and branch B (a second owner in
the rule), each gated by an optional preimage and an optional "not before" time, with one nullifier either way.

| kind                     | branch A (note owner) | branch B (rule owner)                                  | rows |
| ------------------------ | --------------------- | ------------------------------------------------------ | ---- |
| HTLC (built)             | preimage, any time    | after timeout                                          | 360  |
| timelock                 | after T               | none (B owner 0 is unspendable)                        | 360  |
| inheritance              | any time              | heir, after T (rolling T forward is a covenant, s. 10) | 429  |
| claim link with clawback | link key, any time    | sender, any time                                       | 374  |

Each kind keeps its own kind id, so wallets and auditors can name it, while the circuit maps kinds to fixed gate
patterns. A scratch generalisation (words `[a_lock, a_not_before, b_owner, b_lock, b_not_before, 0]`, both gates
optional on both branches) measured **17,545 gates, LOG_N 15**: +463 over withdraw and +61 over the dedicated HTLC.
That is a lower bound: the scratch circuit accepts one kind id and has no per-kind dispatch. One verifier then
covers these four kinds.

**The vault delay is outside this family.** A vault exists to survive a stolen hot key, and the two-branch shape
gives it neither half of that. An absolute "not before T" stops delaying once T passes, so a thief who reaches the
key after T spends at once. A guardian branch with a free destination lets whoever holds the guardian key drain the
vault at any time, since that branch, like withdraw, leaves `withdraw_value`, the recipient and the change owner
free. A vault needs two covenants: a delay relative to an initiation (the owner's first spend re-mints the note as
CONDITIONAL with `release_at = now + delay`, and only a later spend after `release_at` pays out), and a destination
covenant on the guardian branch (the rule commits `cold_owner`; that branch forces `withdraw_value == 0` and
`change.owner == cold_owner`). A 72-hour cap is then a mint-side check on `delay` in the rule. Both need the
CONDITIONAL change mint of 2.2, like vesting (section 5). Not built or measured; parked with vesting.

## 5. Other conditional kinds (row 360)

- **Escrow with an arbiter.** The cooperative path is already built: a 2-of-3 FROST multisig note (buyer, seller,
  arbiter) spends through the existing multisig circuits, and no party ever hands its key to another. A refund to
  the buyer after a timeout is the two-branch shape with a group key on branch A, a multisig variant that adds the
  FROST check [estimate: about +5k gates, from the multisig circuit sizes].
- **Vesting and streaming pay.** A covenant: spend up to `vested(now)` and re-mint the rest with the same rule and
  owner, `change.value >= total - vested(now)`. Only "not before" clocks are needed. Costs a u128 by u64 product
  with range checks [estimate: +400 to +900 gates]. A payer who can cancel a stream must mint the vested part to the
  beneficiary inside its own proof, so the rule carries the beneficiary's address keys.
- **Policy accounts (ADR-003).** Per-spend caps and destination allowlists are stateless and fit a rule. Rolling
  limits need state, so they need an allowance note carried by covenant, or the keystore (row 240). A policy that
  needs a live registry in the spend path is out (ADR-020).
- **Adaptor-bound notes.** The rule names one target. The spend proves the bound-params hash (row 209) names that
  target, a word comparison against a public input [estimate: tens of gates].
- **Circles** are their own design (rows 361 to 363); they plug in as one more kind.

## 6. Partial notes (row 301) and cores in payment requests (row 349)

**Property.** A note whose asset and amount are filled in by the contract from the balance change it measured,
so a DeFi round trip or a public payer can mint a private note with one proof and no owner in the clear.

**Mechanism.** Every note's leaf becomes two-level: `core = Poseidon2(version, type, conditions, owner, psi,
parents)` and `leaf = Poseidon2(core, asset, value)`, with domain tags folded into the sponge IV or capacity
(row 210). A spend into an adaptor outputs a `core`; the pool measures its balance change and inserts
`leaf = Poseidon2(core, token, delta)` in the same transaction. The balance read and the insert run under a
pool-wide EIP-1153 transient lock that every value-moving entrypoint (deposit, every spend, every completion)
checks, and deltas are measured per token. A lock scoped to the completion alone is not enough: a token or adaptor
callback that re-enters `deposit` inside the window makes the delta count funds already credited, which mints
value. Any prototype needs an invariant test for this. A completed note
is indistinguishable from a minted one, because every note uses the same form. Asset and value stay outside the core
so the circuit can never claim an asset the pool did not receive (the "WETH against USDC" fault in the ideation).

**Cost (measured).**

| leaf form                                               | gates | Poseidon2 permutations |
| ------------------------------------------------------- | ----: | ---------------------: |
| today: one 8-input hash                                 |   244 |                      3 |
| two-level, tags in the IV (6-field core, 3-input outer) |   243 |                      3 |
| two-level, tags as inputs (the ideation form)           |   393 |                      5 |

The two-level leaf is free in circuit when the tags ride the IV; tags as inputs cost +149 gates per note, which
confirms the ideation's +150 inference. On chain, one completion with the linked Yul library that `MerkleTreeLib`
already uses costs **23,361 gas** for the 3-input outer hash. That is the added hashing only; a completion also
pays the leaf insert and the lock. A tagged form with a fourth input takes two permutations: 66,788 gas through the
inlined library (4 inputs, measured) and about 45,666 gas through the linked one [estimate: measured on a 6-input
array as a proxy; a linked 4-input call was not measured].
Against about 710k gas and one proof saved per adaptor action [source: ideation, harness], a completion pays for
itself many times over.

**Cores in payment requests (349).** The payee builds a single-use core (it picks the ephemeral, so it alone
keeps psi and the payer cannot compute the nullifier), and a public payer calls `payInto(core, asset, amount)`. That
is what lets a contract pay a private address, since a contract cannot prove.

The core must be proven. Every leaf today is made through the mint checks (`shared/src/mint.nr`): owner non-zero, a
valid type, `conditions_hash` zero, `psi` derived from a CEK to the compliance key, and the compliance ciphertext.
The spend circuits never re-check psi against a CEK. A `payInto` that inserted a payee-chosen core with no proof
would give a spendable note that compliance cannot decrypt, with any type or rule. That breaks "compliance only
inside the transaction and its proof" and invariant 1 of 2.2, so the unproven form is stopped. The form that holds:
when it issues the request, the payee proves the core with a core-mint proof that runs the same mint checks over the
six core fields and outputs the core and its compliance ciphertext; `payInto` verifies that proof, inserts
`Poseidon2(core, asset, amount)` and emits the ciphertext. Asset and amount are public in the `payInto` call, so
compliance reads them there. The cost is one more proof verification per `payInto` [estimate: about a deposit's
verify], which spends most of the gas saving; the gain that remains is a payer that never proves. Not built or
measured. Three more findings:

- A pre-posted batch of cores links every later payment to the address that posted it. Do not pre-post; the core
  travels inside the signed request.
- A "consumed core" set is griefable: a mempool watcher sees the core in calldata and front-runs `payInto(core,
1 wei)`, which burns the core and makes the real payment revert. Key the single-use set by the resulting leaf
  instead: a dust completion then makes a different leaf and blocks nothing, and the payee's matcher (section 7)
  files dust below the signed terms as a rejected receipt.
- Leaf-keyed single use relies on the nullifier keeping `leaf_index`. A dust completion and the real payment share
  the core and so psi; today `Poseidon2(psi, leaf_index)` tells their nullifiers apart. A version 2 nullifier that
  dropped the index would let spending one freeze the other forever (section 12).

**What breaks.** Every commitment changes form, in Noir, TS and Solidity. Every circuit that computes a leaf moves
its verifier. Asynchronous completion needs expiry and refund paths, which is the Aztec Connect claim-bug class.
So 301 makes the format bump or misses it; it cannot land on today's notes.

## 7. Payment requests (row 348): the built prototype

**Property.** A payee asks for a payment with an id, an expiry and terms; the payer can verify that the request
really comes from the payee; a note below the terms, a zero, wrong-asset or late note, and any note the payee cannot
spend alone (a conditional or multisig note, a note to another owner) can never mark it paid; and the chain never
learns the payee.

**Mechanism** (`packages/wallets/src/experimental/paymentRequest.ts`).

- The body: version, chain id, pool, a random 248-bit request id, a FRESH receive address, asset, amount terms,
  expiry and an optional memo hash. Terms are `fixed` (one amount) or `open`, the dynamic mode, where the payer
  picks an amount inside signed `[min, max]` bounds. Every lower bound is at least 1.
- The payee signs `Poseidon2(PAYREQ_DOMAIN, every field)` with a long-lived identity key the payer already trusts
  (a published key, an ENS record, a pinned contact). The signature is FROST 1-of-1 on the production
  BabyJubJub ciphersuite (RFC 9591), the same path row 207 picks for single signers. A rewritten link fails as
  `UNTRUSTED_ISSUER`, any edited field as `BAD_SIGNATURE`, and a non-canonical `z` or an off-curve `R` is refused
  before the equation.
- Verification also checks chain, pool and expiry. Expiry is enforced off chain only, so no proof ever expires.
- The receive address is fresh per request, so its discovery tag is single use (the direction C7 leans) and no
  request id has to travel inside the note under today's format: the address IS the request.
- Payer side: a paid-request ledger keyed by issuer and id, so a request authorises one payment per wallet and a
  hostile issuer reusing someone else's id cannot burn the real request.
- Payee side: `matchPayments` sorts the notes found on the request's address by leaf index and puts every one in
  exactly one bucket. Only a STANDARD note with `conditions_hash == 0` owned by the receive key can settle a
  request: a conditional note may hold a branch the payer keeps (a clawback, an HTLC refund, a far timelock), so a
  payer could pay, see the goods ship and take the funds back. The matcher checks this itself rather than trusting
  the scanner's filter. Fixed terms: the earliest note with the exact amount is the payment and later ones are
  duplicates. Open terms: anyone may pay inside the bounds and the matcher cannot tell which in-bounds note came
  from the intended payer, so every in-bounds note is a payment and the report carries their sum; a front-run at
  the minimum adds money and displaces nothing. The rest are rejected with a reason (not a plain note, foreign
  owner, zero value, wrong asset, out of terms, late). A note below the terms can neither mark the request paid
  nor hide the real payment, which is the Privacy Pools v2 issue #600 failure.

**Who learns what.**

| actor                        | learns or can do                                                                                                                                                      |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| payee                        | the payment's arrival, amount and asset through its fresh address; not the payer                                                                                      |
| payer                        | the payee's identity key (by design) and a one-time address; today it can compute the payment note's nullifier (the one-hop leak that ADR-021 closes under version 2) |
| chain observer, relayer, Nox | an ordinary private transfer to a one-time tag; the request never touches the chain                                                                                   |
| Raven                        | a query for one more tag                                                                                                                                              |
| compliance                   | the note, as for every note; the invoice text only if it rides the memo                                                                                               |
| attacker                     | rewritten link, replay, reused id, dust, zero, late, conditional or foreign-owner payment: each refused; an open-mode front-run is counted, not taken for the payment |

**What breaks or remains.** The payer's ledger has to sync across devices (PSS), or two devices can pay one request
twice; the prototype marks a request paid at authorisation and `releasePayment` undoes the mark when the
transaction fails. The payee's wallet must remember every address index it handed out (a request book in PSS) and
ask Raven for each, because an index nobody remembers is a note nobody finds. The book must also refuse to reuse an
index: the prototype states the one-address-per-request rule, and two requests on one address would both see one
payment. Row 321 (payment output value above zero in
the circuit) becomes defence in depth: the matcher already refuses zero, which also lets the uniform envelope's
dummy outputs (C11) stay zero.

## 8. One-step deposit to a private address (row 431)

**Property.** A public account pays a private address in one transaction, with no claim proof by the recipient
(today's `public_claim`). It keeps the recipient's key as visible as `publicTransfer` does: the memo's discovery
tag is the address point's x in the clear, even-y fixes y, and a STANDARD note's owner is the hash of that point
(`mint_incoming_note`). So the depositor's account, the asset and the amount sit next to the recipient's owner key.
Privacy rests on a fresh address per payment, which is the payment-request pattern; a reused address (a donation or
merchant address) is linked to every public payer.

**Mechanism.** The deposit circuit with the transfer's incoming-memo mint in place of the self mint: the depositor
proves a memo note to the recipient's address (tag, `cek_wrap`, key checks), the contract pulls the tokens as
`deposit` does and emits `NewPrivateMemo`. The recipient finds it through Raven under its address tag.

**Cost (measured).** 15,764 gates against deposit's 10,851 (+4,913), under 16,384: **LOG_N 14**, the same verifier
size class as deposit. Gas is about a deposit plus the memo's extra words [estimate].

**Finding.** Row 431 does not need partial notes. A wallet that can prove pays a private address today, with no
format change. Cores (section 6) are still the path for payers that cannot prove, such as contracts. Together
with payment requests, this pays a request from a public account, and it can retire `publicTransfer` plus
`public_claim` later, once the opt-in point below is settled. It adds one verifier and one entrypoint, so it counts
against the bytecode budget (C15).

**Opt-in.** `publicTransfer` waits for the recipient's `public_claim`; a deposit-to note lands without one, so any
public account, a flagged one included, can push funds into a private balance. The wallet must hold deposit-to
notes apart until the user accepts them, so they never join the user's other notes (and their `parents`) unasked.
How compliance attributes the depositor, the public account in the deposit, must be settled before this ships.

## 9. Private claim links (row 374)

**Property.** Pay anyone by sending a link; amount and asset stay hidden; the sender can take the money back
until the link is used; once claimed, a leaked link is worth nothing.

**Mechanism, no kernel change.** The sender mints an ordinary STANDARD memo note to a fresh one-time key (owner and
tag from `link_pub`), puts `link_sk` in the link's URL fragment, and keeps `link_sk` in PSS for clawback. The
recipient finds the note through Raven under `link_pub.x` and sweeps it with an ordinary spend into its own key.
After the sweep the note is nullified, so the link is dead. With section 8, a public sender can fund a link in one
step.

**Who learns what.** The link holder sees amount and asset. The sender sees when it is claimed (it knows psi). The
chain sees a normal mint and a normal spend; the recipient's address never appears.

**Risk.** Possession of the link is possession of the funds: whoever opens it first can sweep it. A PIN mixed into
the link key does not change that. The tag is `link_pub.x` in the clear, so whoever intercepts the URL tries every
PIN offline against the public tags (about 10^6 scalar multiplications for six digits, a few seconds) and sweeps the
note. A second factor must have full entropy and travel on a separate channel: a two-branch claim rule (section 4)
whose link branch also needs a hashlock preimage sent separately. A short wallet-side clawback window narrows the
exposure, and the two-branch kind gives clawback with the sender's own key instead of a kept link key.

## 10. Ephemeral, inheritance and operator notes (rows 428, 429, 430)

- **Ephemeral notes (428).** An intermediate note that lives only inside one proof is a wider circuit (N in, M out),
  not a kernel change. The saving is the skipped insert, about 132k gas today and about 36.6k under lazy roots
  [source: build list 428]. Parked: it is subsumed by the circuit-shape work (rows 307 and 384). Outputs must still
  bind `parents` to real inserted inputs.
- **Inheritance (429).** The two-branch shape: owner at any time, heir after T. Rolling T forward is not an ordinary
  self-spend: `verify_spend` refuses type 2 and the conditional circuit forces its change to STANDARD. It needs a
  conditional-change covenant in the two-branch circuit (branch A may re-mint the change as CONDITIONAL with the same
  heir and a later T), or a spend to a plain note followed by a CONDITIONAL re-mint, which needs the mint relaxation
  of 2.2 and a second proof [estimate: the covenant adds one rule hash and a conditional change mint, a few hundred
  gates; not measured]. The note is minted to the heir's view key (a memo with the owner as
  branch A), so the heir discovers it through Raven and reads the rule from the memo. The heir then sees the
  inheritance notes and their roll cadence, which suits a chosen heir. Heir material lives in PSS. Cost as section 4.
- **Operator notes (430).** `OPERATOR{op_key, until, allowed_targets_root, cap}`: an operator may spend up to `cap`
  into listed targets until `until`; the owner revokes at any time by sweeping. `until` is "not after", so this
  circuit needs the timestamp floor of 2.3 and its proofs expire after W. That suits online operators and is why
  this kind gets its own circuit. Target membership costs about 73 gates per tree level [estimate]; the
  build list quotes 247 gates for the condition opening plus one Schnorr check [source]. Parked behind the first
  kind.

## 11. Conflicts with the fixed rules and other rows

- **One crowd:** kept. Conditional notes, partial notes and deposit-to notes share the one tree and are minted so
  that their leaves look like any other (2.5).
- **Compliance only inside the transaction (ADR-020):** kept. No kind adds a registry, service or waiting room to
  the spend path, and policies that need a live registry are out (section 5). An unproven `payInto` core would break
  this rule, so section 6 stops that form and keeps only the proven one.
- **Exits within 72 hours:** kept for every protocol path. User-chosen rules (an HTLC, a vesting grant) lock what
  their parties agreed, and every conditional note keeps a spendable branch for its rule. A vault delay (section 4)
  would cap its delay at 72 hours in its rule. The exit hatch and break-glass paths must honour or refuse rules (2.2 item 3); break-glass
  cannot evaluate a rule without a proof, so a conditional note leaves through its circuit (C18).
- **Roots valid forever, no shield or unshield fees, withdraw its own circuit, parents kept:** untouched. The HTLC
  circuit is withdraw-shaped and binds `parents`.
- **C1 proof lifetime:** every kind except operator notes uses "not before" clocks only, so no proof expires.
  Payment-request expiry stays off chain.
- **C4 headroom:** +402 gates exceeds the 270 spare row 222 estimates for the version 2 transfer, hence separate
  conditional circuits (2.5).
- **C11 envelope dummies vs nonzero payments:** resolved by the matcher. Zero outputs never satisfy a request, so
  the circuit rule 321 is optional and dummies can stay zero.
- **Row 219's Raven cell:** the rule preimage rides the proof-bound memo, not the Raven row (2.4).
- **Row 212 nullifier under version 2:** a two-branch note needs ONE nullifier whoever spends. If `nf` uses the
  owner's `nk`, branch B cannot compute it and can never spend. Conditional notes need a rule-level nullifier
  key both branches hold (the payer is a party anyway) (section 12).

## 12. What changes under the version 2 bump

| item                       | today                                            | under version 2                                                                                                                                                                                                      |
| -------------------------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| spend authority per branch | scalar behind the owner hash                     | Schnorr signature by the branch key (row 207); the BabyJubJub derive leaves the HTLC circuit                                                                                                                         |
| nullifier                  | `Poseidon2(psi, leaf_index)`, branch-independent | rows 212 and 213 bind `nk` of one owner; conditional notes need a nullifier key held by both branches, carried in the rule preimage; the nullifier must keep `leaf_index` for leaf-keyed core single use (section 6) |
| mint                       | refuses type 2                                   | accepts CONDITIONAL iff `conditions_hash != 0`, including as a memo output (2.2)                                                                                                                                     |
| standard spends            | type check only                                  | also `conditions_hash == 0`                                                                                                                                                                                          |
| rule preimage              | nowhere on chain                                 | proof-bound memo under the CEK (2.4)                                                                                                                                                                                 |
| reveal pad                 | from psi                                         | from version 2 psi (row 316 mixes `nf_in` and the output index), still known to payer and payee                                                                                                                      |
| leaf                       | flat 8 fields                                    | two-level if 301 is taken; tags in the IV (row 210)                                                                                                                                                                  |
| curve                      | BabyJubJub                                       | Grumpkin (row 202): identity keys and request signatures move to the Grumpkin ciphersuite (row 203)                                                                                                                  |
| payment request id         | fresh address per request                        | the same, or the id inside the memo (218) or a per-payment tag (319)                                                                                                                                                 |

## 13. Recommendation, in order

1. **Deposit to a private address (431): proposed to move earlier.** The build list records it as later (it joins
   payment requests later); this note's measurement is the case for revisiting that order: it is format-preserving
   and measured at LOG_N 14, and it closes the public-payer leg of payment requests and claim links. It needs a
   fresh address per payment and a wallet opt-in (section 8). Mind the bytecode budget.
2. **Payment requests (348): adopt the prototype's shape in the wallet.** Identity-signed, a fresh address per
   request, open mode as the dynamic mode, off-chain expiry, payer ledger with release and payee request book in
   PSS, and the partition matcher that settles only plain notes to the receive key and sums open-mode payments. No
   kernel change.
3. **Rule slot (219) at the version 2 bump:** the format of 2.1, the invariants of 2.2, the kind registry, and the
   rule preimage in the proof-bound memo.
4. **First conditional kind at the bump: the two-branch circuit** (HTLC, timelock, inheritance, clawback link)
   as one separate circuit with the Poseidon2 lock. Measured +463 gates over withdraw, LOG_N 15, a lower bound
   until kind dispatch is in.
5. **Partial notes (301): take the two-level leaf at the bump only if adaptor round trips or contract payers are
   wanted before the freeze.** It costs no gates with IV tags and about 23.4k gas of added hashing per completion,
   plus the insert. Key single use by the leaf. Contract payers need the proven core of section 6.
6. **Claim links (374): wallet work now**, on plain notes, with the link treated as the funds (no PIN).
7. **Park** ephemeral notes (428, into the shape work), operator notes (430, need a timestamp floor), vesting,
   streaming and the vault delay (covenants), and the SHA-256 HTLC (LOG_N 16) until a Bitcoin swap is a target.

## 14. Measurements and how to repeat them

All commands run under nargo 1.0.0 and bb 5.3.0. `bb gates -b target/<c>.json -t evm` gives the gate counts; LOG_N
comes from `bb write_vk -t evm` plus `bb write_solidity_verifier` (`LOG_N` and `N` in the verifier).

| what                                                                  | result                                                                      |
| --------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| withdraw (base)                                                       | 17,082 gates, LOG_N 15                                                      |
| transfer (base)                                                       | 27,484 gates, LOG_N 15                                                      |
| HTLC spend (`htlc_spend`)                                             | 17,484 gates (+402 over withdraw), LOG_N 15, 19 public inputs (withdraw 17) |
| HTLC with a SHA-256 lock                                              | 38,056 gates, LOG_N 16                                                      |
| two-branch generalisation (scratch, no kind dispatch)                 | 17,545 gates (+463 over withdraw, a lower bound), LOG_N 15                  |
| deposit (base)                                                        | 10,851 gates, LOG_N 14                                                      |
| deposit to a private address                                          | 15,764 gates, LOG_N 14                                                      |
| leaf: flat / two-level IV tags / two-level input tags                 | 244 / 243 / 393 gates                                                       |
| on chain: linked `Poseidon2.hash_3` / 4-input inline / 6-input linked | 23,361 / 66,788 / 45,666 gas (the last a proxy for a linked 4-input)        |

Tests: `nargo test` in `packages/circuits-experimental/htlc_spend` (39) and `vitest run
src/__tests__/experimentalConditions.test.ts src/__tests__/experimentalPaymentRequest.test.ts` in
`packages/wallets` (14 and 26). Every test was shown to fail under a planted mutation of the code it guards. The
HTLC goldens (rule hash, lock, reveal, conditional leaf, owner keys, and a spend at leaf index 3 with non-zero
siblings: root, nullifier, change leaf) are pinned in both the Noir and the TS tests, and the HTLC's change outputs
equal the withdraw KAT's byte for byte. The negative tests cover each rule check, the leaf-index binding and the
compliance-key check; they are per-check tests, not a proof that no constraint is missing.
