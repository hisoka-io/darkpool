# Key tree for note format v2

This note designs the keys a Howl wallet holds once note format v2 lands. It covers which key spends, which reads,
which finds notes and which sees spends; how addresses are made; how a payer tags a payment; how a sender re-reads
what it sent; how a group view key survives a member leaving; and how a hardware wallet signs. It is written against
the version 2 note format (`docs/design/note-format-v2.md`): Grumpkin keys, `owner = H_OWNER([AK.x, AK.y, NK.x])`,
`nf = H_NF([(nk * C_mint).x, psi, leaf_index])`, tagged Poseidon2 sponges. Each place where this design asks that
format for something is listed in section 11.

A prototype sits beside this note:

- `packages/wallets/src/experimental/keytree/`: the tree in TypeScript (Grumpkin through noble-curves, checked
  against barretenberg), the label registry, golden vectors and 20 tests.
- `packages/circuits/experimental/keytree_parity/`: the in-circuit half in Noir. It pins the same golden vectors.
  CI runs the TypeScript side only; run the Noir side with `run-isolated.sh keytree_parity nargo test`.
- `packages/circuits/experimental/keytree_cost/` and `secp256k1_spend/`: gate measurements (section 13).

Experimental crates build with `packages/circuits/experimental/run-isolated.sh`. nargo resolves the shallowest
`Nargo.toml` under the git root, so the script stages a nested crate outside the repository to build it on its own.
`scripts/circuit-guards.sh` leaves these crates out of its counted surface and fails if any of them becomes a
workspace member or a dependency of one.

Every gate number is `bb gates -t evm` on nargo 1.0.0 and bb 5.3.0, and every LOG_N is read from the generated
Solidity verifier. Numbers marked [estimate] are arithmetic, shown where they appear.

## 1. Symbols

`G` is the Grumpkin generator, and `k * G` is the public key of scalar `k`. `P` is the BN254 scalar field modulus
(Grumpkin's coordinate field) and `Q` is Grumpkin's prime group order, with `P < Q` and `Q - P < 2^127`. `H_X([...])`
is the v2 tagged sponge: Poseidon2 with `IV = len * 2^64 + tag` in the capacity word (SAFE sponge API, eprint
2023/522), where `tag` is the top 8 bytes of `keccak256(label)`. `KDF_X([parent, ...])` is the same sponge under a key
label, used as a PRF keyed by the parent secret.

A key can carry four powers:

- **spend:** authorise moving a note.
- **view:** decrypt the note.
- **find:** compute the note's tag and fetch it through Raven.
- **nullify:** compute the note's nullifier, and so see when it is spent.

## 2. The tree

```
sk_root                                   from the seed, as in v1 (BIP-39, KDF "hisoka.mnemonic")
 |- k_state                               PSS storage, as in v1, outside every viewing key
 '- account_k = KDF_ACCOUNT(sk_root, k)   one hardened account per k; the auditor unit
     |- ask  = KDF_ASK(account_k)         AK = ask * G        spend authority (device, FROST group)
     |- nk   = KDF_NK(account_k)          NK = nk * G         nullifier key
     |- v    = KDF_IVK(account_k)         V  = v * G          incoming view base
     |- dk   = KDF_DK(account_k)                              address tweaks (section 3)
     |- int  = KDF_INT(account_k)                             own notes: change and deposits
     '- ovk  = KDF_OVK(account_k)                             sent payments
```

Each branch is a keyed hash of its parent under its own label, and nothing below a node can recover the node. Group
viewing keys live outside this tree (section 8). The labels sit in one registry (`labels.ts`). A derivation takes a
registry entry, never a string. The registry test checks that every label, name and 64-bit tag is distinct and
non-zero, clear of the 13 tags the note format owns and clear of the 13 v1 labels. The tagged sponge puts the input
length in the IV, so the v1 rule "index 0 collapses to no index" has no v2 counterpart: `KDF_ACCOUNT(sk_root, 0)` can
never equal a one-word hash.

### Key tiers

| key handed out             | contents                                     | spend | view                                     | find            | nullify | sent history     |
| -------------------------- | -------------------------------------------- | ----- | ---------------------------------------- | --------------- | ------- | ---------------- |
| spending key               | `sk_root` or `ask` plus the full viewing key | yes   | all                                      | all             | all     | yes              |
| full viewing key           | `AK, nk, v, dk, int, ovk`                    | no    | all                                      | all             | all     | yes              |
| incoming viewing key       | `AK, NK, V, v, dk`                           | no    | payments to every address of the account | yes             | no      | no               |
| address viewing key        | `v_d` and address `d`                        | no    | payments to address `d` only             | yes (its lanes) | no      | no               |
| address generation key     | `AK, NK, V, dk`                              | no    | no                                       | no              | no      | no               |
| per-transaction disclosure | `tau_out, tau_int` of one transaction        | no    | that transaction's outputs               | no              | no      | that transaction |
| per-note disclosure        | the note's CEK and leaf index                | no    | that note                                | no              | no      | no               |

- The full viewing key matches Orchard's full viewing key and Monero Carrot's View-All tier. It reads everything and
  sees spent status (it holds `nk`), but it cannot sign. This tier costs zero bytes on chain.
- The incoming viewing key is the auditor unit: one account's receipts from a birthday leaf. To revoke it, the user
  moves to a fresh account `k + 1`. The old key keeps what it already covered, as in every viewing-key system. For an
  exact scope, use the per-note disclosure (the ZIP 311 shape) or the per-transaction one.
- The address generation key matches Carrot's Generate-Address tier. A merchant server makes fresh addresses with it
  and cannot read, nullify or spend.
- Change and deposits use `int`, which only the full viewing key carries, so an incoming-viewing auditor never sees
  change (Orchard's internal keys).
- The test `each key tier carries exactly its listed secrets` checks that no tier object carries a secret that is not
  in its row.

## 3. Diversified addresses

Anyone holding the address generation key can make address `d` of account `k`:

```
ra_d = KDF_DIV_AK(dk, d)          AK_d = AK + ra_d * G
rn_d = KDF_DIV_NK(dk, d)          NK_d = NK + rn_d * G
rv_d = KDF_DIV_V(dk, d)           V_d  = V  + rv_d * G
owner_d = H_OWNER([AK_d.x, AK_d.y, NK_d.x])                   the v2 owner formula, unchanged
```

The address string carries `AK_d, NK_d, V_d`. The v2 format already says an address carries AK, NK and V; this design
makes all three per address. The owner computes `v_d = v + rv_d mod Q` and the nullifier witness of section 4. The
spend circuit sees the witness and `AK_d` exactly as it sees an undiversified key, so **diversification costs zero
gates**.

**Why three independent tweaks.** With one shared tweak `r_d`, `AK_d - NK_d = AK - NK` for every address, so two payers
comparing addresses could link them with one subtraction. The test `addresses use independent tweaks` checks that no
two addresses share a point, an owner or an `AK_d - NK_d` gap, and that the per-address differences of AK, NK and V
never coincide.

Why this beats the alternatives:

| option                                              |              gates per spend | signer                         | what links addresses           |
| --------------------------------------------------- | ---------------------------: | ------------------------------ | ------------------------------ |
| A: tweak AK, NK, V (this design)                    |                            0 | derives `ask_d` itself (below) | nothing without `dk`           |
| B: constant AK hidden as `H(AK, ra_d)` in the owner | about +75 [estimate: 1 hash] | unchanged                      | nothing without `dk`           |
| v2 as written: one AK, NK, V per account            |                            0 | unchanged                      | every address shares AK and NK |

The +75 for option B is inferred from the measured cost of one tagged hash of the same size (section 13), not measured
on an owner change.

**Signing under a tweaked key.** The v2 spend rule checks `z * G - e * AK_d == R` with
`e = Poseidon2([SCHNORR_DOMAIN, R.x, R.y, AK_d.x, AK_d.y, m])`. Two signers exist, and each needs its own rule:

- **A single-key signer (a hardware device) signs for an address index, never for a public key.** The host sends `d`
  and `m`. The device holds the seed, so it derives `ra_d` from `dk`, computes `ask_d = ask + ra_d mod Q` and
  `AK_d = ask_d * G` itself, and returns `(AK_d, R, z)`. Its nonce is
  `KDF_SIGN_NONCE([ask_d, AK_d.x, AK_d.y, m, aux_rand, attempt])`: hedged in the BIP 340 sense, since it absorbs the
  secret, every challenge input and fresh randomness. This closes a real attack. If a device accepted a host-supplied
  `AK_d` and derived its nonce from `(ask, m)` alone, two requests for one `m` under two `AK_d` values would give
  `z1 - z2 = (e1 - e2) * ask`, and the host would learn `ask`. This is the Ed25519 double-public-key oracle class
  (2022, catalogued in `MystenLabs/ed25519-unsafe-libs`). The test
  `device nonces never repeat across addresses, messages or randomness` runs that attack against the old composition
  (it recovers `ask`). It then checks that the device's responses for two addresses never yield `ask`, even to a
  party holding `dk`.
- **A FROST quorum** answers for the group key `gpk` with the challenge computed over `AK_d`, and the aggregator adds
  the public tweak: `z_d = z + e * ra_d mod Q` (the taproot tweak of BIP 341 applied to RFC 9591 FROST). This is
  safe because RFC 9591 round-one nonces are random, committed before the challenge exists and deleted after one
  response, so no nonce ever meets two challenge keys.

If `z_d` lands in `[P, Q)` (probability about 2^-127), the signer signs again with the next attempt, which is the rule
v2 already has.

**What each party sees of addresses.** A payer holding two of your addresses sees six unrelated points. The address
server (holding the generation key) sees every address and nothing else. Compliance decrypts a note and sees `owner_d`
and `NK_d.x`, which differ per address. Deposits made to fresh self addresses therefore do not cluster, which gives
the effect of a per-note owner blinder at zero cost. Change stays at its input's address (section 6).

**Known limit of additive tweaks** (the BIP-32 non-hardened derivation caveat). Whoever holds `dk` and one address
viewing key `v_d` recovers `v = v_d - rv_d`, the account's incoming viewing key. Keep `dk` on infrastructure the user
controls, and never give an auditor scoped to one address `dk` as well.

**Janus check.** A note found under address `d`'s tag counts as a payment to `d` only if its decrypted owner equals
`owner_d` (`assertNoteMatchesAddress`). This stops a payer from crossing one address's tag with another address's
owner to learn that both belong to one wallet (Monero Carrot's Janus defence). The wallet holds a mismatched note
apart: it stays spendable on the user's explicit action, and the wallet never acknowledges it, so the payer learns
nothing. In form A the mint does not bind the owner to `V_d` in circuit, so this check is wallet-side only.

**Address index.** The v2 address carries no index. The wallet records issued `d` values in PSS and restores the rest
with a gap-limit scan over `d`.

## 4. The nullifier witness

The spend circuit takes the nullifier scalar as one field element `w`. It derives `NK_d = w * G` and computes
`(w * C_mint).x`. Owner and nullifier read only `NK_d.x` and `(w * C_mint).x`. The address server's point is
`NK + rn_d * G = (nk + rn_d mod Q) * G`. The wallet therefore computes `s = nk + rn_d mod Q` and proves:

- `w = s` when `s < P`;
- `w = Q - s` when `s` lies in `[P, Q)`. That value is below P, and `(Q - s) * G = -(s * G)` has the same x, so the
  owner and the nullifier are the same.

The v2 format already treats `q - nk` this way: it yields `-NK` with the same x and the same nullifier, so no second
nullifier exists. `nk`, `rn_d` and every other secret are full-width field elements, and nothing needs a bound or
rejection sampling. The one trap is reducing `nk + rn_d` mod P instead of mod Q. For about half of all addresses that
gives a different point, and those notes could not be spent. The tests `the per-address nullifier witness is below P
and opens the address server's NK_d.x` (24 addresses, several of which wrap past Q) and
`a scalar in [P, Q) is proven by its negation` pin both cases. The Noir crate recomputes the wrapped case and the
negation and gets the same points.

## 5. Per-payment tags in lanes

In the v2 format as written, a payment is tagged with `V.x` of the address. Anyone holding the address string, and
any observer at all, sees N payments land under one repeated tag. This design tags payment `k` in lane `lane` of
address `d` as

```
tag = H_PAY_TAG([V_d.x, lane, k])     computed in the mint circuit: +75 gates (measured, section 13)
```

A lane is a random value that exactly one payer and the recipient share:

- **Private address** (given to one payer through a payment request): the request carries the lane, so even the first
  payment sits in a private lane. Observers without the address string see unrelated tags, and the one payer who
  holds the string already knows the payments are its own.
- **Published address** (a tip jar, an invoice footer, an ERC-6538 entry): payers are unknown in advance. A new payer's
  first payment goes to the **first-contact lane** `lane = 0, k = 0` and carries a lane it has drawn at random. Every
  later payment from that payer uses its own lane. Observers can therefore count how many first contacts a published
  address received, because those share one tag, but they cannot link any later payment. Anyone holding the published
  string can compute the first-contact tag, as today.

Without lanes, per-payment tags would repeat across payers who share one address: every payer's k-th payment would
carry the same tag, and the repeated-tag leak would come back. The test
`two payers on one published address share only the first-contact tag` checks that the lanes of two payers never
collide.

The recipient's query per active address (`tagWindow`) is the first-contact tag, read with a since-leaf cursor, plus
`next .. next + W - 1` for each known lane. W = 4 is a starting value [estimate]. A new payer is always found, however
far other lanes have moved, because the first-contact tag is in every window. The cost is one read plus W reads per
known lane per sync.

The payer and the recipient each keep a counter per lane (PSS). Two payer devices that pick the same `k` in one lane
put two payments under one tag. That links the two payments to each other and reveals nothing of their contents.

Computing the tag in circuit from the same `V_d` the wrap uses binds tag and wrap to one address: the payer cannot tag
one address and wrap to another. The wallet's Janus check covers the owner.

The first contact must carry its lane. The design asks the note format to register a memo type "reply lane" (the
memo type byte already reserves values for this). Until that is decided, the lane takes memo word 1.

## 6. Ephemerals, change and sent history

Every transaction other than a deposit spends at least one note, and its first input nullifier `nf_0` is public and
unique among landed transactions. The tree keys each transaction's ephemerals off it:

```
tau_out = KDF_TX_OUT(ovk, nf_0)        payment output j: eph = KDF_OUT_EPH(tau_out, j, V_d.x of its payee)
tau_int = KDF_TX_INT(int, nf_0)        change output j:  eph = KDF_INT_EPH(tau_int, j)
deposit (no input):                    eph = KDF_DEPOSIT_EPH(int, device_lane, counter)
```

- **The payee is bound into the payment ephemeral.** A transaction can fail and still be seen: dropped by a relayer,
  reverted, or read from a public mempool by its payee. If the wallet then rebuilds it from the same first input to a
  different payee, an ephemeral keyed by `nf_0` alone would repeat. The CEK `(eph * C_mint).x` would repeat with it,
  and the first payee, who unwrapped that CEK from the failed attempt, could open the landed payment to the second
  payee. Absorbing `V_d.x` gives every payee its own ephemeral and its own CEK. A retry to the same payee repeats the
  ephemeral, and that payee is the recipient of both attempts. The test `a payment rebuilt from the same first input
to another payee gets another CEK` checks both cases.
- **Sent history.** A wallet restored from the seed finds its own notes, computes their nullifiers with `nk`, and for
  each spent note recomputes `tau_out` and `tau_int`. Raven serves the outputs of the transaction that spent `nf_0`
  through a public index keyed by the nullifier, so a phone fetches them privately like any other row. Change outputs
  open from the seed alone. Payment outputs open by trial over the PSS contact book (`recoverPaymentEphemeral`): for
  each contact address, derive the ephemeral and compare `eph * G` with the published `eph_pub.x`. That costs one
  base multiplication per contact per payment output, and no decryption. A payee missing from the contact book stays
  unrecovered unless the outgoing record below is used.
- **Per-transaction disclosure.** Handing over `tau_out`, `tau_int` and the payees' addresses opens every output of
  that one transaction and nothing else.
- **Two devices on one seed.** Two devices derive the same payment ephemeral only if they spend the same `nf_0` to the
  same payee, and only one of those transactions can land. Change ephemerals repeat only across attempts that spend
  the same input, and only the wallet itself unwraps those.
- **Deposits.** A deposit spends nothing, so its ephemeral comes from a counter in a per-device lane. Each device enrols
  a small lane index once through PSS. It then deposits on its own lane offline, and a restore scans lanes and counters
  up to a gap limit. Two devices that share a lane and reuse a counter publish the same self tag (`eph_pub.x`) on two
  deposits, which links those two deposits for every observer. Lane enrolment is what prevents it.
- **Retries and the keystream.** A retry that repeats an ephemeral repeats the CEK. In that case v2's keystream
  `perm([cek, 0, 0, ENC])` repeats too, and an observer of both ciphertexts gets the difference of the plaintexts.
  Keying the keystream by the note's leaf commitment as well, `perm([cek, leaf, 0, ENC])`, means two notes that share
  a CEK share a keystream only if they share every field the leaf commits to. In that case those ciphertext words are
  equal and reveal nothing. Cost: **0 gates** (252 against 252, section 13). The leaf commitment is already public, so
  the decryptor has it before decrypting. The two memo words of a payment are outside the leaf commitment, so a retry
  that changes only the memo leaks the memo difference. The wallet rule is that the memo is part of the persisted
  payment: a different memo means a different first input. The alternative is for the note format to commit a memo
  hash in the leaf (section 11). The decryptor cannot absorb the memo itself, because it learns the memo only by
  decrypting.
- **An outgoing record** is the fallback for sent history without the nullifier index or the contact book: an
  event-only 64-byte record `[H_OUT_TAG(ovk, nf_0, j), V_d.x + pad]`, present on every payment output (random when
  unused) so that it never marks a tier. It costs about 1.5k gas per payment output [estimate: 64 bytes at 16 gas per
  calldata byte plus 8 gas per log byte].

The full viewing key holds both `ovk` and `nk`, so the sent-history tier is the full viewing key. An `ovk`-only tier
would need a counter, or trial decryption of the whole pool. This design does not offer one.

## 7. Nullifier-key silos

Each layer that nullifies gets its own label under the account: `KDF_NK` for Howl notes, and separate labels for Kage
orders and for each later pool version. One key therefore never links nullifiers across layers. Done in the wallet,
this costs zero gates, and the full viewing key carries one `nk` per layer it covers. The in-circuit form
`P2(NK_DOM, nk_m, layer)` costs one hash per spend and adds nothing the wallet derivation lacks.

## 8. Group view key and member removal

A group (FROST key `gpk`) is an account whose `ask` is the quorum:

```
s_g        = a fresh uniform secret below P, drawn by the member who creates the group
account_g  = KDF_GROUP_ACCOUNT(s_g, gpk.x, gpk.y)
nk_g, v_g, dk_g, int_g, ovk_g derive from account_g as for a personal account; AK = gpk; AK_d = gpk + ra_d * G
```

- The group secret derives from no one's seed. Handing out a personal viewing key never opens a group (v1 derived the
  group key from `sk_view`). A group's secrets also never depend only on public data plus one member's seed, which
  would let that member read the group for ever.
- Each member stores `s_g` encrypted in its own PSS, so any member can restore it from its own seed.
- **Removal:** the remaining members run a new DKG for a new `gpk'`, and a member who stays draws a fresh `s_g'` and
  sends it to the remaining members only. The old quorum then sweeps the notes to the new group owner. The departing
  member keeps reading history up to the sweep and sees the sweep's nullifiers, as in any shared-key system. It holds
  neither `s_g'` nor any secret that derives the new account, even if it created the group. The test
  `after a re-key the removed creator derives none of the new group's secrets` checks this. Resharing that keeps `gpk`
  is a later milestone.
- One FROST key serves every multisig address through the AK tweak (section 3).

## 9. Hardware-wallet signing

Ledger and Trezor sign neither Grumpkin nor BabyJubJub natively. Measured on today's circuits (section 13):

| circuit                                                           | bb gates | LOG_N |
| ----------------------------------------------------------------- | -------: | ----: |
| ECDSA secp256k1 check, marginal                                   |   37,456 |       |
| transfer today                                                    |   27,484 |    15 |
| transfer with its spend proof replaced by a secp256k1 ECDSA check |   64,648 |    16 |

On today's transfer the ECDSA path is one LOG_N step (measured) and lands 888 gates under the 2^16 edge, so any
further rule pushes it to LOG_N 17. The v2 transfer measures 13,625 gates at LOG_N 14, and its Grumpkin Schnorr spend
check costs about 1,026 gates (an earlier measurement on the older toolchain). Replacing that check with ECDSA gives
about 13,625 - 1,026 + 37,456 = 50,055 gates at LOG_N 16 [estimate], which is two LOG_N steps on v2. Each LOG_N step
costs the verifier about 24k more gas [estimate, from earlier verifier measurements] and roughly doubles proving
time.

Three ways the hardware-signing question can fall:

1. **A device app that signs Grumpkin Schnorr** over the action message, following Penumbra's plan, sign, prove and
   assemble flow, with the bound-params hash as the effect hash. Zero extra gates, and spends stay identical for every
   user. Device apps already exist for curves the device does not support natively: the official Ledger Starknet app
   (`LedgerHQ/app-starknet`, Stark curve), the Penumbra Ledger app (`penumbra-zone/ledger-app`, decaf377) and the
   Zcash Ledger app (`Zondax/ledger-zcash`). The app follows the signing rule of section 3: it takes an address index
   and a message, derives `ask_d` and `AK_d` itself, and draws hedged nonces.
2. **An in-circuit secp256k1 check**, so the stock Ethereum app can sign: +37,456 gates per spend. As an optional
   circuit it shows on every spend and splits the crowd by key type, which breaks a fixed rule. As a universal circuit
   it charges every user one LOG_N step on today's transfer (measured) or two on v2 [estimate]. This design stops that
   mechanism.
3. **An on-chain ecrecover of the stock app's signature** (a 3,000 gas precompile plus 65 bytes). It is cheap, but the
   recovered address is public on every spend, so spends of one key link. To stay private it needs a fresh device key
   per note, and the same tier split as option 2 applies.

**Recommendation: keep Grumpkin for every user key, as the v2 format already does, and ship hardware signing as a
device app (option 1).** The host side is ready in this design. The device needs the seed, an address index and the
message, and it returns `(AK_d, R, z)`. The device app is the next milestone, and Ledger's app review is its external
gate.

## 10. Addresses, registries and inboxes

**hiso v2 address.** The string is a version byte, a chain id and a checksum, then typed items `(type, length, value)`.
The items are `AK_d, NK_d, V_d` (required), optional items for expiry, a reply address, the spend-rule kind and a
published-address flag, and a must-understand range (the ZIP 316 shape) so that an old wallet refuses an address it
cannot honour. A multisig address is the same string with `AK_d` taken from `gpk`. `hisopub_` stays a separate prefix.
Three compressed points come to 96 bytes plus a few bytes of framing.

**ERC-6538 registry (parked).** A Howl scheme id in the ERC-6538 stealth meta-address registry would let an ENS name
resolve to a hiso v2 address. A registered address is a published address, so its payers start in the first-contact
lane (section 5). The recommended use is to register a first-contact address and answer each new payer with a payment
request carrying a fresh private address and lane. This stays parked until payment requests ship.

**Receive inboxes and ghost deposit addresses (parked).** A ghost deposit address is a per-user EVM address that anyone
can fund, swept into the pool for its owner. It derives naturally from an address generation key, so this tree leaves
room for it. It stays parked behind the nullifier review. Receive inboxes add nothing once multi-input spends land.

## 11. Fixed rules, what changes elsewhere

The fixed rules hold:

- One shared crowd: no key type, tier or address kind shows on chain. Options 2 and 3 of section 9 are stopped for
  that reason, and lanes and first-contact tags look like every other tag.
- Compliance stays inside the proof. Compliance computes `(c * NK_d).x` from ciphertext word 4, as v2 specifies.
- No new service can stop a spend: the address server, PSS and Raven's nullifier index only help find notes.
- Roots, exits and fees are untouched.

Per-address `NK_d` carried in the ciphertext is not a nullifier-key escrow. No `nk` or `nk_d` leaves the wallet, and
compliance sees `NK_d.x` exactly as v2 lets it see `NK.x`.

| item                    | what it asks                                                                                       | of whom                       |
| ----------------------- | -------------------------------------------------------------------------------------------------- | ----------------------------- |
| per-address points      | the address carries `AK_d, NK_d, V_d`; no circuit change                                           | v2 note format (address)      |
| nullifier witness       | the wallet reduces `nk + rn_d` mod Q and negates in `[P, Q)`; no circuit change                    | v2 note format (spend wallet) |
| per-payment tag         | mint computes `H_PAY_TAG([V_d.x, lane, k])` instead of `V.x` (+75 gates)                           | v2 note format (mint)         |
| reply-lane memo type    | register a memo type that carries a payer's lane in its first contact                              | v2 note format (memo types)   |
| leaf-keyed keystream    | `perm([cek, leaf, 0, ENC])` (0 gates); optionally commit a memo hash in the leaf                   | v2 note format (cipher, leaf) |
| nullifier index         | serve outputs of the transaction that spent `nf`                                                   | Raven                         |
| tag window              | the first-contact tag with a since-leaf cursor plus `W` tags per known lane                        | Raven                         |
| lanes, contacts, groups | per-lane counters, contact book, issued `d` set, device lanes, group secrets per member            | PSS                           |
| owner pin               | change keeps its input's `owner_d`, so the pin `owner_out == owner_in` holds in its hash form      | version turnstile             |
| keystore owners         | the typed owner slot takes an account id; the tree's `nk` per account is the keystore's fixed `nk` | keystore accounts             |

A reserved keys hash in the owner is not needed: v2 gives a later construction a new tag, and outgoing or tagging keys
never enter the owner.

## 12. Recommendation

Adopt the tree of section 2 with:

- diversified addresses in form A;
- the mod-Q nullifier witness;
- per-payment tags in lanes;
- payee-bound, nullifier-keyed ephemerals with the leaf-keyed keystream;
- randomly rooted group accounts;
- a Grumpkin device app with address-index signing and hedged nonces for hardware signing.

The in-circuit cost over v2 as written is **+75 gates per payment output** (the tag) and nothing else. Before freeze,
an outside cryptographer should review the additive tweaks and the device signing rule (section 3), the nullifier
witness (section 4) and the leaf-keyed keystream (section 6), together with the v2 nullifier review.

## 13. Measurements

ECDSA spend path, `packages/circuits/experimental/secp256k1_spend/measure.sh <out_dir>`:

| circuit                                                                                                                        | bb gates | LOG_N |
| ------------------------------------------------------------------------------------------------------------------------------ | -------: | ----: |
| `ecdsa_k1_x1` (one `std::ecdsa_secp256k1::verify_signature`)                                                                   |   42,891 |    16 |
| `ecdsa_k1_x2` (two)                                                                                                            |   80,347 |    17 |
| marginal ECDSA secp256k1 check                                                                                                 |   37,456 |       |
| `transfer` (today)                                                                                                             |   27,484 |    15 |
| `transfer_ecdsa` (spend proof replaced by ECDSA over a public 2-limb digest, key bound into the owner by Poseidon2 of 4 limbs) |   64,648 |    16 |

The `transfer_ecdsa` circuit keeps every other transfer constraint: membership, nullifier, version and asset checks.

Key tree pieces, `packages/circuits/experimental/keytree_cost/measure.sh <out_dir>`:

| circuit                                                        | bb gates |
| -------------------------------------------------------------- | -------: |
| `tag_x1` (one tag `H_PAY_TAG([V_d.x, lane, k])`)               |       93 |
| `tag_x2` (two)                                                 |      168 |
| marginal per-payment tag                                       |       75 |
| `stream_plain` (7-word v2 keystream, `perm([cek, 0, 0, ENC])`) |      252 |
| `stream_leaf_keyed` (`perm([cek, leaf, 0, ENC])`)              |      252 |
| marginal leaf-keyed keystream                                  |        0 |
