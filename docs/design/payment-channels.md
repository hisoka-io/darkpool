# Private payment channels

Status: experimental prototype. Code: `packages/wallets/src/experimental/channels/channel.ts` (off-chain state
machine, tests in `packages/wallets/src/__tests__/channel-state.test.ts`) and
`packages/circuits/experimental/channel_close/` (Noir close circuit, `run.sh fmt test gates`). Nothing here is
wired into the pool contract.

## 1. The property

A payer makes many small payments to one payee (a Nox gateway's relay fees, a Raven server's paid queries, an agent
paying a service per call, private x402) with two on-chain transactions in total: one open and one close. Between
them every payment is an off-chain signed message, instant and free. Neither party can take more than the latest
signed balance gives it, no third party can stop either side's exit, and every note involved lives in the one shared
tree.

## 2. Mechanism: a unidirectional (Spilman) channel over a channel note

**Terms**, fixed at open: asset, capacity `V`, the payer's per-channel signing key `payer_pub`, the payee key
`payee_pub`, the payer's refund owner `refund_owner = Poseidon2(refund_pub)`, and `expiry` (unix seconds).

**Channel note**: a note of today's 8-field format with `note_type = 2` (the reserved CONDITIONAL slot),
`owner = Poseidon2(payee_pub)`, `value = V`, and
`conditions_hash = Poseidon2([CHANNEL_TERMS_DOMAIN, payer_pub.x, payer_pub.y, payee_pub.x, payee_pub.y, refund_owner, expiry], 7)`.
Its leaf is the channel id: unique per note, so a signed update never replays across channels.

**Open**: the payer spends its own notes into the channel note (one proof), then sends the payee the note opening
(8 fields, leaf index, terms) over Nox. The payee checks the leaf is in the tree and recomputes the leaf and
`conditions_hash` from the opening.

**Pay**: the payer signs `m = Poseidon2([CHANNEL_UPDATE_DOMAIN, channel_leaf, cumulative], 3)` with a BabyJubJub
Schnorr signature under the FROST-BABYJUBJUB-POSEIDON2-v1 challenge (a FROST signature with one signer), so the
in-circuit `verify_frost_spend` accepts it unchanged. Amounts only grow; the cumulative amount is the sequence number.
The payee serves only after accepting the update. An update is 144 bytes (R, z, the leaf and a 16-byte amount).

**Close** (payee, `block.timestamp < expiry`): one proof that the channel note is in the tree, that the closer holds
the payee scalar, that the terms match, that the payer signed `cumulative`, and that the outputs are a payee self note
of `cumulative` and an incoming note to `refund_pub` of `V - cumulative`. The contract checks the root, the nullifier
and the time.

**Refund** (payer, `block.timestamp >= expiry`): one proof that returns the whole capacity to `refund_owner`.

Why this shape: the payee only ever gains by closing with the latest update, and the payer cannot close at all, so
there is no dispute path, no watcher and no penalty logic. The payee's one duty is to close before `expiry`; the TS
state machine stops accepting updates at `expiry - closeMargin` and flags `mustClose`.

## 3. What each actor learns or can do

| actor                          | learns                                                                                                                            | can do                                                                                                                                                                                                            |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| payer                          | the payee key it was given                                                                                                        | sign higher balances; refund after expiry; cannot close                                                                                                                                                           |
| payee                          | the capacity, the channel leaf (so the open output), every cumulative amount, the per-channel payer key and the refund owner hash | close once, before expiry, with any update it holds; links all payments in this channel to each other                                                                                                             |
| relayer (submitting the close) | what the chain sees                                                                                                               | nothing: outputs and owners are fixed by the proof                                                                                                                                                                |
| chain observer                 | a channel-open and a channel-close verifier id, the close's `expiry`, two output leaves, one nullifier                            | count opens and closes; never amounts, parties or updates                                                                                                                                                         |
| Raven                          | a lookup of the channel leaf if the payee checks membership through it                                                            | link that payee to that leaf unless the lookup is private (PIR or a full path from PSS)                                                                                                                           |
| compliance                     | the channel note and both close outputs (every note's CEK is derived to the compliance key)                                       | read the final split; never the off-chain updates                                                                                                                                                                 |
| attacker                       | the chain                                                                                                                         | cannot replay an update on another channel (leaf binding), cannot close twice (nullifier), cannot close without the payee scalar, cannot refund early (contract time check), cannot raise the balance (signature) |

Privacy limits, plainly: the payee links every payment inside one channel (a session), and learns the refund owner.
The payer should use a fresh signing key and a fresh refund key per channel so two channels do not link. Per-payment
unlinkability needs a different tool (blinded vouchers), see section 7.

## 4. Cost (measured unless marked)

| item                             | value                                                                                                                                                                                                                                        | how                                  |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| close circuit                    | 33,097 gates, 22,121 ACIR opcodes, **LOG_N 16** (2^15 = 32,768)                                                                                                                                                                              | `bb gates`, nargo 1.0.0, bb 5.3.0    |
| today's transfer, same toolchain | 27,484 gates, 17,472 ACIR opcodes, LOG_N 15                                                                                                                                                                                                  | `bb gates` on `target/transfer.json` |
| close vs transfer                | +5,613 gates (+20.4%), one LOG_N step                                                                                                                                                                                                        |                                      |
| on-chain close                   | about one transfer plus a timestamp check [estimate]; the transfer bench ceiling is 1,104,000 gas (`Gas.bench.ts:61`, a ceiling with headroom, not a measurement); one LOG_N step adds about 24k gas to verify [build list, not re-measured] | no contract built                    |
| per channel                      | open + close, about two transfers [estimate], against one transfer per payment                                                                                                                                                               |                                      |
| off-chain update                 | 144 bytes, one Poseidon2 and one Schnorr sign, one verify                                                                                                                                                                                    | TS prototype                         |

The close is 329 gates over the LOG_N 15 edge. The likely way back under it [estimate, not measured]: check
`payer_pub` and `refund_pub` once at open, where they enter `conditions_hash`, instead of again inside
`verify_frost_spend` and `mint_incoming_note` at close, which saves at least one variable-base subgroup check.

## 5. Tests and planted failures

- TS (9 tests): golden vectors, increments credited once, capacity, replay and lower balances, tampered and foreign
  and cross-channel signatures, signatures the circuit would reject, deadlines and the refund window, input checks, and
  a seeded random-session lockstep property. Planted: relaxing the monotone check, the capacity check, the `z` range
  check, or one digit of the update domain each turns exactly one test red; the restored file is byte-identical.
- Noir (10 tests): owner and nullifier formulas match the shared KATs; terms hash, channel leaf and update message
  match the TS literals; the close accepts the TS-signed balance; it rejects a raised balance, an inflated refund, the
  payee taking more, a stranger, a later expiry, a redirected refund and a standard note. Planted: dropping the
  signed-balance check or the terms check turns the matching tests red.
- Cross-language parity: the same literals (payer and payee keys, owners, terms hash, channel leaf, update message,
  `R`, `z`) are pinned in `channel-state.test.ts` and `channel_close/src/main.nr`.

## 6. Fixed rules, conflicts and what breaks

- One shared pool: holds. The channel note is a leaf in the same tree with the same nullifier set; the outputs are
  standard notes indistinguishable from transfer outputs.
- Compliance inside the transaction only: holds. No registry, service or waiting room; compliance reads notes as today.
- Roots valid forever, no fees on shield or unshield: hold.
- Exits never blocked beyond 72 h: the payer's capacity is locked until `expiry`, by the payer's own choice. To keep
  the rule literal, the wallet must cap `expiry` at 72 h after open (the prototype does not enforce this yet); with
  root timestamps (row 302) the open circuit can prove `expiry <= root_time + 72 h`. The payee is never locked by the
  payer.
- Format: today's mint refuses `conditions_hash != 0` and `note_type = 2`, and `verify_spend` opens only STANDARD
  notes, so the open needs a channel-open circuit and the close and refund are new circuits. Under note format v2
  (wt09 design, section 11) this is one new typed rule kind, `CHANNEL`, in `conditions_hash = H_RULE([kind, params])`;
  the close deadline maps to `bound_params_hash.expiry`, but the refund needs a not-before bound that v2's bound
  parameters do not carry yet. v2 also moves keys to Grumpkin, which re-derives every literal here.
- Shape: distinct open, close and refund verifiers tell observers a channel opened or closed. A uniform envelope
  (row 308) would hide it.
- Conflict C1 (proof lifetime vs expiries): a channel adds an expiry, but only for the two parties who chose it.

## 7. Mechanisms considered and stopped

| mechanism                                                 | verdict                                          | reason                                                                                                                                                            |
| --------------------------------------------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2-of-2 FROST note on today's format                       | stopped                                          | no timeout path: the payee can freeze the payer's capacity forever by not signing, against the 72 h exit rule; every update also needs an interactive nonce round |
| bidirectional revocable channel (Lightning style)         | stopped                                          | a stale close must be contestable, so exits wait out a dispute window and a missed watch loses funds; fees flow one way, so the complexity buys nothing           |
| one channel per Nox hop                                   | stopped for privacy                              | each relay would link every packet the user paid it for; pay the gateway (which already sees the client) or the reward pool                                       |
| payee-only close without the payee scalar (to save gates) | stopped                                          | the payer holds every older update and could close with a low one, which breaks the one guarantee the payee relies on                                             |
| blinded per-payment vouchers                              | not built, preferred for per-query unlinkability | needs the payee to run an issuer; worth a separate design for Raven queries                                                                                       |

## 8. Recommendation

Adopt the Spilman channel as the private payment path for Raven paid queries, Nox gateway fees and per-task agent
payments, shipped with note format v2 as rule kind `CHANNEL` (open, close and refund circuits), and do not ship it on
the v1 format. Before that: measure the open and refund circuits, try the key-check move to bring the close back to
LOG_N 15, add the refund not-before bound to the v2 bound parameters, and give the payee's best update a PSS backup,
since losing it loses the payee's earnings.

For other repos: nox (pay the gateway or the reward pool through a channel, never per hop), raven (private channel-leaf
lookup; a paid-query session is one channel), pss (store the payee's best update and the payer's cumulative), docs
site (the channel as a v2 rule kind).
