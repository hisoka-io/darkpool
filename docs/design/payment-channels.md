# Private payment channels

Status: experimental prototype. Code: `packages/wallets/src/experimental/channels/channel.ts` (off-chain state
machine, tests in `packages/wallets/src/__tests__/channel-state.test.ts`) and
`packages/circuits/experimental/channel_close/` (Noir close circuit and the open-side terms check,
`run.sh fmt test gates`). Nothing here is wired into the pool contract.

## 1. The property

A payer makes many small payments to one payee (a Nox gateway's relay fees, a Raven server's paid queries, private
x402) with two on-chain transactions in total: one open and one close. Between them every payment is an off-chain
signed message, instant and free. The payee can claim no more than the highest balance the payer signed, and the
payer gets back everything above it. The payer's exit (the refund) opens at `expiry`, at most 72 h after the open,
and nobody can stop it. The payee keeps its earnings only if its close lands before `expiry`: a close that misses
`expiry` (the payee went offline, a relayer withheld it, the chain censored it) hands the whole capacity back to the
payer. Every note involved lives in the one shared tree.

The construction is the unidirectional channel of Spilman (bitcoin-dev, April 2013) in its CLTV refund form
(BIP 65), carried over to shielded notes.

## 2. Mechanism: a unidirectional channel over a channel note

**Terms**, fixed at open: asset, capacity `V`, the payer's per-channel signing key `payer_pub`, the payee key
`payee_pub`, the payer's per-channel refund key `refund_pub`, and `expiry` (unix seconds).

**Channel note**: a note of today's 8-field format with `note_type = 2` (the reserved CONDITIONAL slot),
`owner = Poseidon2(payee_pub)`, `value = V`, and
`conditions_hash = Poseidon2([CHANNEL_TERMS_DOMAIN, payer_pub.x, payer_pub.y, payee_pub.x, payee_pub.y, Poseidon2(refund_pub), expiry], 7)`.
Its leaf is the channel id: unique per note, so a signed update never replays across channels.

**Open** (one proof, payer): spends the payer's notes into the channel note and asserts on the terms it commits to
(`assert_closable_terms` in the sketch):

- `payer_pub` and `refund_pub` are non-identity points of the prime-order subgroup, and `refund_pub` has even y. The
  close verifies the payer's signature under `payer_pub` and mints the refund as an incoming note to `refund_pub`,
  and `mint_incoming_note` accepts only such keys. Without this check a payer could pick a refund key no close can
  mint to, take the service, and refund everything at expiry.
- `open_time < expiry <= open_time + 72 h`, where `open_time` is a public input the contract bounds by
  `open_time <= block.timestamp`. So the payer's capacity is never locked longer than the fixed exit bound.

The payer then sends the payee the terms (including `refund_pub` itself), the note's `psi`, its leaf index and its
Merkle path over Nox. The payee recomputes the channel leaf from the terms and `psi`, folds the path, and requires a
root it read from the pool's root history (`PayeeChannel.open`). It serves nothing before that, and it repeats the key
and lifetime checks, so even a channel opened by a faulty circuit is refused off-chain.

**Pay**: the payer signs `m = Poseidon2([CHANNEL_UPDATE_DOMAIN, channel_leaf, cumulative], 3)` with a BabyJubJub
Schnorr signature under the FROST-BABYJUBJUB-POSEIDON2-v1 challenge (a FROST signature with one signer, RFC 9591
shape), so the in-circuit `verify_frost_spend` accepts it unchanged. Amounts only grow; the cumulative amount is the
sequence number. One update is in flight at a time: the payer signs `acknowledged + price`, the payee accepts it only
if it raises its balance by exactly the request's price, serves, and returns its balance as the acknowledgement. A
lost update or a lost acknowledgement is resynced by the next exchange, so the payer never pays for a request that was
not served; a payee that keeps a rejected update can over-claim by at most one request's price. An update is 144 bytes
(R, z, the leaf and a 16-byte amount).

**Close** (payee): one proof that the channel note is in the tree, that the closer holds the payee scalar, that the
terms match, that the payer signed `cumulative`, that a public `close_time` is before the private `expiry`, and that
the outputs are a payee self note of `cumulative` and an incoming note to `refund_pub` of `V - cumulative`. The
contract checks the root, spends the nullifier `Poseidon2(psi, channel_index)`, and requires
`block.timestamp <= close_time <= block.timestamp + W` for a short fixed window `W`.

**Refund** (payer): one proof that returns the whole capacity to `refund_pub`, with a public `refund_time` and the
circuit proving `expiry <= refund_time`; the contract requires `refund_time <= block.timestamp`. The refund consumes
the same nullifier `Poseidon2(psi, channel_index)` as the close, through the same `_spendNullifier`, with
`channel_index` bound by the inclusion path in both circuits. That shared nullifier, not the disjoint time windows, is
what makes close and refund mutually exclusive: a refund after a close (or a close after a refund) reverts on the spent
nullifier. A refund circuit that derived any other nullifier would let the pool pay `V + cumulative` from a `V`
deposit, so the refund circuit's acceptance test must include a close-then-refund revert.

Why this shape: the payee only ever gains by closing with the latest update, and the payer cannot close at all, so
there is no dispute path, no watcher and no penalty logic. The payee's one duty is to close before `expiry`; the TS
state machine stops accepting updates at `expiry - closeMargin` and flags `mustClose`. `closeMargin` must cover
proving time plus inclusion risk; the payee should submit the close itself, or through several relayers at once,
rather than trust one relayer.

## 3. What each actor learns or can do

| actor                          | learns                                                                                                                                                                                               | can do                                                                                                                                                                                                                        |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| payer                          | the payee key it was given                                                                                                                                                                           | sign higher balances; refund at or after expiry; cannot close                                                                                                                                                                 |
| payee                          | the capacity, the channel leaf and its index (so the open output), every cumulative amount, the per-channel payer key and the refund key `refund_pub` itself                                         | close once, before expiry, with any update it holds; links all payments in this channel to each other                                                                                                                         |
| relayer (submitting the close) | what the chain sees                                                                                                                                                                                  | delay or withhold the close; past expiry that forfeits the payee's earnings to the payer, so the payee should self-submit or multi-submit                                                                                     |
| chain observer                 | open, close and refund verifier ids; a coarse `open_time`, `close_time` or `refund_time`; the output leaves; one nullifier; the refund tag `refund_pub.x`, the refund's ephemeral x and its CEK wrap | count opens, closes and refunds; never amounts, the expiry or the updates                                                                                                                                                     |
| Raven                          | a lookup of the channel leaf if the payee fetches the path through it                                                                                                                                | link that payee to that leaf unless the lookup is private (PIR or a full path from PSS)                                                                                                                                       |
| compliance                     | the channel note and both close outputs (every note's CEK is derived to the compliance key)                                                                                                          | read the final split; never the off-chain updates                                                                                                                                                                             |
| attacker                       | the chain                                                                                                                                                                                            | cannot replay an update on another channel (leaf binding), cannot close or refund twice (one shared nullifier), cannot close without the payee scalar, cannot refund early (time bound), cannot raise the balance (signature) |

Privacy limits, plainly:

- The payee links every payment inside one channel (a session) and learns `refund_pub`.
- The refund output publishes `refund_pub.x` as its discovery tag, the static-tag model the design review weighs
  against per-payment tags. Two channels sharing a refund key link on chain. The payer must use a fresh signing key
  and a fresh refund key per channel, never its everyday key; the prototype's fixtures use three distinct keys.
- The time inputs are coarse on purpose. A public unix-seconds `expiry` would be near unique per channel and, read
  next to the open's time, would link the open to its close or refund and reveal each channel's duration. With the
  expiry private, the observer sees only that an open and a later close or refund happened within 72 h of each other,
  which every channel shares. The wallet rounds `open_time` down and `close_time`/`refund_time` to a coarse grid (one
  hour); the 72 h bound then holds to within one grid step, and the TS state machine enforces it exactly.
- Per-payment unlinkability needs a different tool (blinded vouchers), see section 7.

## 4. Cost (measured unless marked)

| item                             | value                                                                                                                                                                                                                                      | how                                  |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------ |
| close circuit                    | 33,109 gates, 22,127 ACIR opcodes, **LOG_N 16** (2^15 = 32,768)                                                                                                                                                                            | `bb gates`, nargo 1.0.0, bb 5.3.0    |
| today's transfer, same toolchain | 27,484 gates, 17,472 ACIR opcodes, LOG_N 15                                                                                                                                                                                                | `bb gates` on `target/transfer.json` |
| close vs transfer                | +5,625 gates (+20.5%), one LOG_N step; the private expiry and public close time cost +12 gates over the earlier public-expiry sketch                                                                                                       |                                      |
| open-side terms check            | 7,548 gates, 4,453 ACIR opcodes on its own (two subgroup checks, one parity check, two 64-bit comparisons) [measured as a standalone wrapper circuit, not inside an open circuit]                                                          | `bb gates` on a wrapper              |
| on-chain close                   | about one transfer plus a timestamp check [estimate]; the transfer bench ceiling is 1,104,000 gas (`Gas.bench.ts:61`, a ceiling with headroom, not a measurement); one LOG_N step adds about 24k gas to verify [estimate, not re-measured] | no contract built                    |
| per channel                      | open + close, about two transfers [estimate], against one transfer per payment                                                                                                                                                             |                                      |
| off-chain update                 | 144 bytes, one Poseidon2 and one Schnorr sign, one verify                                                                                                                                                                                  | TS prototype                         |

The close is 341 gates over the LOG_N 15 edge. The likely way back under it [estimate, not measured]: the open
now asserts that `payer_pub` and `refund_pub` are valid, so the close could skip its own subgroup checks on those two
keys inside `verify_frost_spend` and `mint_incoming_note`, which saves at least one variable-base subgroup check. That
needs a close-specific mint helper, since the shared one always checks.

## 5. Tests and planted failures

- TS (13 tests): golden vectors; increments credited once; capacity; replay and lower balances; an increment that
  does not match the price; tampered, foreign-key and cross-channel signatures; signatures the circuit would reject;
  deadlines and the refund window; refusal of refund keys the close cannot mint to (odd y, identity, a low-order
  point) on both sides; the 72 h lifetime cap on both sides; the payee's leaf, root, index and path checks; input
  checks; and a seeded property where updates and acknowledgements are dropped at random and the payee's balance
  always equals the served requests. Planted: removing the even-y check, the root check, the lifetime cap or the price
  check, or signing on top of the highest signed balance instead of the acknowledged one, each turns its test red; the
  restored file is byte-identical.
- Noir (26 tests): owner, nullifier and even-y formulas match the shared code; terms hash, channel leaf and
  update message match the TS literals; the close accepts the TS-signed balance; it rejects a close time at expiry, a
  raised balance, an inflated refund, the payee taking more, a stranger, a later expiry, a redirected refund, a
  standard note, another note version, a payee or refund asset mismatch, a shared ephemeral, a payee note to another
  owner, unbound payee parents and revealed refund parents; it cannot mint to an odd-y refund key even with valid
  terms, leaf and signature (the reason the open checks it); and the open-side check rejects odd-y, identity and
  low-order refund keys, a low-order payer key, a lifetime past 72 h and an expiry before the open. Planted: dropping
  each close assert and each open-side assert turns its test red.
- Cross-language parity: the same literals (payer, payee and refund keys, owners, terms hash, channel leaf, update
  message, `R`, `z`, the odd-y key's terms and signature) are pinned in `channel-state.test.ts` and
  `channel_close/src/main.nr`.

## 6. Fixed rules, conflicts and what breaks

- One shared pool: holds. The channel note is a leaf in the same tree with the same nullifier set; the outputs are
  standard notes indistinguishable from transfer outputs.
- Compliance inside the transaction only: holds. No registry, service or waiting room; compliance reads notes as today.
- Roots valid forever, no fees on shield or unshield: hold.
- Exits never blocked beyond 72 h: holds by construction once the open circuit asserts
  `expiry <= open_time + 72 h` against a contract-bounded `open_time` (prototyped as `assert_closable_terms`, and
  enforced off-chain by both TS parties). The payee is never locked by the payer.
- Format: today's mint refuses `conditions_hash != 0` and `note_type = 2`, and `verify_spend` opens only STANDARD
  notes, so the open needs a channel-open circuit and the close and refund are new circuits. Under the v2 note format
  (the note-format v2 design, typed rules) this is one new rule kind, `CHANNEL`, in
  `conditions_hash = H_RULE([kind, params])`; the close deadline maps to the bound `expiry`, but the refund needs a
  not-before bound that the v2 bound parameters do not carry yet. v2 also moves keys to Grumpkin, which re-derives
  every literal here.
- Shape: distinct open, close and refund verifiers tell observers a channel opened, closed or refunded. A uniform
  padded transaction envelope would hide it.
- Proof lifetime versus expiries: a channel adds an expiry, but only for the two parties who chose it, and the close
  must land inside it.
- Scope: the v1 requirements list AI agent payments as out of scope. Nox relay fees and Raven paid queries are the
  v1 consumers; agent payments are a later consumer of the same mechanism.

## 7. Mechanisms considered and stopped

| mechanism                                                 | verdict                                          | reason                                                                                                                                                            |
| --------------------------------------------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2-of-2 FROST note on today's format                       | stopped                                          | no timeout path: the payee can freeze the payer's capacity forever by not signing, against the 72 h exit rule; every update also needs an interactive nonce round |
| bidirectional revocable channel (Lightning style)         | stopped                                          | a stale close must be contestable, so exits wait out a dispute window and a missed watch loses funds; fees flow one way, so the complexity buys nothing           |
| one channel per Nox hop                                   | stopped for privacy                              | each relay would link every packet the user paid it for; pay the gateway (which already sees the client) or the reward pool                                       |
| payee-only close without the payee scalar (to save gates) | stopped                                          | the payer holds every older update and could close with a low one, which breaks the one guarantee the payee relies on                                             |
| public unix-seconds expiry on close and refund            | replaced                                         | links open to close and fingerprints the channel's duration; replaced by a private expiry and coarse public times                                                 |
| blinded per-payment vouchers                              | not built, preferred for per-query unlinkability | needs the payee to run an issuer; worth a separate design for Raven queries                                                                                       |

## 8. Recommendation

Adopt the Spilman channel as the private payment path for Raven paid queries and Nox gateway fees, shipped with the
v2 note format as rule kind `CHANNEL` (open, close and refund circuits), and do not ship it on the v1 format. The
recommendation holds only with all three of these in the circuits: the open asserts the key checks and the 72 h
lifetime bound (`assert_closable_terms`), the expiry stays private behind coarse public times, and close and refund
share one nullifier. Before that: build and measure the open and refund circuits, add the close-then-refund revert
test, try the key-check move to bring the close back to LOG_N 15, add the refund not-before bound to the v2 bound
parameters, and give the payee's best update a PSS backup, since losing it loses the payee's earnings.

For other repos: nox (pay the gateway or the reward pool through a channel, never per hop), raven (private
channel-path lookup; a paid-query session is one channel), pss (store the payee's best update and the payer's
acknowledged balance), docs site (the channel as a v2 rule kind).
