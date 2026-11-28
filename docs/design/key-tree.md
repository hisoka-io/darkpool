# Key tree for note format v2

This note designs the keys a Howl wallet holds once note format v2 lands: which key spends, which reads, which finds
notes, which sees spends, how addresses are made, how a payer tags a payment, how a sender re-reads what it sent, how a
group view key survives a member leaving, and how a hardware wallet signs. It is written against the v2 note format
(Grumpkin keys, `owner = H_OWNER([AK.x, AK.y, NK.x])`, `nf = H_NF([(nk * C_mint).x, psi, leaf_index])`, tagged
Poseidon2 sponges). Where that format is still moving, the dependency is named.

A prototype sits beside this note:

- `packages/wallets/src/experimental/keytree/`: the tree in TypeScript (Grumpkin through noble-curves, checked
  against barretenberg), the label registry, golden vectors, 12 tests.
- `packages/circuits/experimental/keytree_parity/`: the in-circuit half in Noir, pinning the same golden vectors.
- `packages/circuits/experimental/keytree_cost/` and `secp256k1_spend/`: gate measurements.

Experimental crates build with `packages/circuits/experimental/run-isolated.sh` (nargo resolves the shallowest
`Nargo.toml` under the git root, so a nested crate is staged outside the repository to build on its own).

Measured on nargo 1.0.0 and bb 5.3.0; every gate number is `bb gates -t evm`, every LOG_N is read from the generated
Solidity verifier. Numbers marked [estimate] are arithmetic, shown where they appear.

## 1. Symbols

`G` is the Grumpkin generator, `k * G` the public key of scalar `k`, `P` the BN254 scalar field modulus (Grumpkin's
coordinate field), `Q` Grumpkin's prime group order, `P < Q`. `H_X([...])` is the v2 tagged sponge: Poseidon2 with
`IV = len * 2^64 + tag` in the capacity word (SAFE sponge API, eprint 2023/522), `tag` the top 8 bytes of
`keccak256(label)`. `KDF_X([parent, ...])` is the same sponge under a key label: a PRF keyed by the parent secret.

Four powers a key can carry: **spend** (authorise moving a note), **view** (decrypt it), **find** (compute its tag and
fetch it through Raven), **nullify** (compute its nullifier, so see when it is spent).

## 2. The tree

```
sk_root                                   from the seed, unchanged from v1 (BIP-39, KDF "hisoka.mnemonic")
 |- k_state                               PSS storage, unchanged from v1, outside every viewing key
 |- group_root = KDF_GROUP_ROOT(sk_root)  group viewing keys (section 8)
 '- account_k = KDF_ACCOUNT(sk_root, k)   one hardened account per k; the auditor unit
     |- ask  = KDF_ASK(account_k)               AK = ask * G        spend authority (device, FROST group)
     |- nk   = KDF_NK(account_k, attempt)       NK = nk * G         nullifier key, below 2^252 (section 4)
     |- v    = KDF_IVK(account_k)               V  = v * G          incoming view base
     |- dk   = KDF_DK(account_k)                                    address tweaks (section 3)
     |- int  = KDF_INT(account_k)                                   own notes: change and deposits
     '- ovk  = KDF_OVK(account_k)                                   sent payments
```

Every branch is a keyed hash of its parent with its own label; nothing below a node can recover the node. Labels live
in one registry (`labels.ts`); a derivation takes a registry entry, never a string, and the registry test checks that
every label, name and 64-bit tag is distinct, non-zero, clear of the 13 tags the note format owns and of the 13 v1
labels. The tagged sponge puts the input length in the IV, so the v1 rule "index 0 collapses to no index" has no v2
counterpart: `KDF_ACCOUNT(sk_root, 0)` and a one-word hash can never meet.

### Key tiers

| key handed out             | contents                                     | spend | view                                     | find             | nullify | sent history     |
| -------------------------- | -------------------------------------------- | ----- | ---------------------------------------- | ---------------- | ------- | ---------------- |
| spending key               | `sk_root` or `ask` plus the full viewing key | yes   | all                                      | all              | all     | yes              |
| full viewing key           | `AK, nk, v, dk, int, ovk`                    | no    | all                                      | all              | all     | yes              |
| incoming viewing key       | `AK, NK, V, v, dk`                           | no    | payments to every address of the account | yes              | no      | no               |
| address viewing key        | `v_d` and address `d`                        | no    | payments to address `d` only             | yes (static tag) | no      | no               |
| address generation key     | `AK, NK, V, dk`                              | no    | no                                       | no               | no      | no               |
| per-transaction disclosure | `tau_out, tau_int` of one transaction        | no    | that transaction's outputs               | no               | no      | that transaction |
| per-note disclosure        | the note's CEK and leaf index                | no    | that note                                | no               | no      | no               |

- The full viewing key is Orchard's FVK and Monero Carrot's View-All tier: it reads everything, sees spent status
  (it holds `nk`), and cannot sign (row 227, spend-status tier, at zero bytes on chain).
- The incoming viewing key is the auditor unit (row 226): one account's receipts from a birthday leaf. "Revoke" means
  the user moves to a fresh account `k + 1`; the old key keeps what it already covered, as in every viewing-key
  system. Exact scope is the per-note disclosure (ZIP 311 shape) or the per-transaction one (row 233).
- The address generation key is Carrot's Generate-Address tier: a merchant server makes fresh addresses and can
  neither read, nullify nor spend.
- Change and deposits use `int`, which only the full viewing key carries, so an incoming-viewing auditor never sees
  change (Orchard's internal keys).

## 3. Diversified addresses (row 234)

Address `d` of account `k`, made by anyone holding the address generation key:

```
ra_d = KDF_DIV_AK(dk, d)          AK_d = AK + ra_d * G
rn_d = KDF_DIV_NK(dk, d, attempt) NK_d = NK + rn_d * G        (below 2^252, section 4)
rv_d = KDF_DIV_V(dk, d)           V_d  = V  + rv_d * G
owner_d = H_OWNER([AK_d.x, AK_d.y, NK_d.x])                   the v2 owner formula, unchanged
```

The address string carries `AK_d, NK_d, V_d` (the v2 format already says an address carries AK, NK and V; this design
makes all three per address). The owner computes `nk_d = nk + rn_d` and `v_d = v + rv_d`; the spend circuit sees
`nk_d` and `AK_d` exactly as it sees an undiversified key, so **diversification costs zero gates**.

Why three independent tweaks: with one shared tweak `r_d`, `AK_d - NK_d = AK - NK` for every address, and two payers
comparing addresses link them in one subtraction. The test `addresses use independent tweaks` checks that no two
addresses share a point, an owner, or an `AK_d - NK_d` gap, and that the per-address differences of AK, NK and V never
coincide; its planted failure (V reusing the AK tweak) goes red.

Why this beats the alternatives:

| option                                              |                  gates per spend | signer                  | what links addresses           |
| --------------------------------------------------- | -------------------------------: | ----------------------- | ------------------------------ |
| A: tweak AK, NK, V (this design)                    |                                0 | adds `e * ra_d` (below) | nothing without `dk`           |
| B: constant AK hidden as `H(AK, ra_d)` in the owner | +75 (one more hash, measured E2) | unchanged               | nothing without `dk`           |
| v2 as written: one AK, NK, V per account            |                                0 | unchanged               | every address shares AK and NK |

**Signing under a tweaked key.** wt09's spend rule checks `z * G - e * AK_d == R` with
`e = Poseidon2([SCHNORR_DOMAIN, R.x, R.y, AK_d.x, AK_d.y, m])`. The signer (device or FROST quorum) holds `ask` and
answers `z = k + e * ask` with `e` computed over `AK_d`; the wallet adds `e * ra_d`: `z_d = z + e * ra_d mod Q`. The
signer never learns `ra_d`, `ask_d` never exists in memory, and a FROST aggregator applies the same public tweak (the
taproot-tweak pattern of BIP 341 applied to RFC 9591 FROST). If `z_d` lands in `[P, Q)` (probability about 2^-127)
the signer signs again, the rule wt09 already has. The test `a signature by ask under the address challenge verifies
for AK_d` proves the composition against wt09's equation; without the tweak it fails.

**Who can do what with addresses.** A payer holding two of your addresses sees six unrelated points. The address
server (generation key) sees every address and nothing else. Compliance decrypts a note and sees `owner_d` and
`NK_d.x`, which differ per address, so deposits made to fresh self addresses do not cluster (row 235's purpose, at
zero cost; change stays at its input's address, see section 6).

**Known limit of additive tweaks** (the BIP-32 caveat, 02-KEYS decision 3): whoever holds `dk` and one address viewing
key `v_d` recovers `v = v_d - rv_d`, the account's incoming viewing key. Keep `dk` on infrastructure the user controls;
an auditor scoped to one address never also receives `dk`.

**Janus check.** A note found under address `d`'s tag is shown only if its decrypted owner equals `owner_d`
(`assertNoteMatchesAddress`), so a payer cannot cross one address's tag with another address's owner to learn that both
belong to one wallet (Monero Carrot's Janus defence).

**Address index.** The v2 address carries no index (wt04 already dropped the plain `j`). The wallet records issued
`d` values in PSS and restores the rest with a gap-limit scan over `d`.

## 4. The 2^252 bound on tweakable scalars

The spend circuit takes `nk_d` as one field element and computes `NK_d = nk_d * G` and `(nk_d * C_mint).x`. The address
server computes `NK + rn_d * G = (nk + rn_d mod Q) * G`. The two agree only if `nk + rn_d < P`; with full-width scalars
the sum wraps mod P about half the time and the note becomes unspendable. So `nk` and every `rn_d` are drawn uniformly
below 2^252 (accept a KDF output below `3 * 2^252`, reduce mod 2^252; reject with probability 0.8% and take the next
attempt), and their sum stays below 2^253 < P. Interval discrete logarithm on 252 bits costs about 2^126 (Pollard
kangaroo), in line with the curve's 2^127. `ask` and `v` need no bound: AK's tweak lives in signing and `v_d` never
enters a circuit. The alternative is to pass `nk_d` to the circuit as two 128-bit limbs of a scalar below Q; that is a
witness-layout change for wt09 with the same gate count. The test `the owner's per-address nullifier key matches the
address server's point and stays below P` checks 24 addresses; its planted failure (254-bit draws) goes red. Noir
recomputes `fixed_base_scalar_mul(nk_0)` and `NK + rn_0 * G` and gets the same point (E4).

## 5. Per-payment tags (row 319, conflict C7)

Today a payment is tagged `V.x` of the address: anyone holding the address string, and any observer at all, sees N
payments land under one repeated tag. This design tags payment `k` to address `d` as

```
tag_k = H_PAY_TAG([V_d.x, k])         computed in the mint circuit: +75 gates (measured, E2)
```

- Observers without the address string see unrelated tags. The only party who can link payments to one address is the
  one payer who holds it, and with a fresh address per counterparty that party already knows.
- The payer keeps a counter per address it pays (PSS). Two payer devices that pick the same `k` put two payments under
  one tag: they link to each other, nothing leaks from their contents.
- The recipient asks Raven for `k = next .. next + W` per active address (W = 4 to start [estimate]); cost is W extra
  Raven reads per address per sync.
- Computing the tag in circuit from the same `V_d` the wrap uses binds tag and wrap to one address (the payer cannot
  tag one address and wrap to another); the wallet's Janus check covers the owner.
- A published tip-jar address keeps today's property: everyone holding the string can compute its tags.

Recommendation: adopt per-payment tags at the v2 bump (75 gates, one Raven change), closing C7 in favour of K-06.

## 6. Ephemerals, change and sent history (rows 229-233, conflict C16)

Every transaction spends at least one note, and its first input nullifier `nf_0` is public and unique among landed
transactions. The tree keys each transaction's ephemerals off it:

```
tau_out = KDF_TX_OUT(ovk, nf_0)        eph for payment output j = KDF_OUT_EPH(tau_out, j)
tau_int = KDF_TX_INT(int, nf_0)        eph for change output j  = KDF_INT_EPH(tau_int, j)
deposit (no input):                    eph = KDF_DEPOSIT_EPH(int, counter), counter leased through PSS
```

- **Sent history at zero bytes.** A wallet restored from the seed finds its own notes, computes their nullifiers with
  `nk`, and for each spent one recomputes `tau_out`, every payment ephemeral, the CEK `(eph * C_mint).x` and the
  payment plaintext. Raven serves the outputs of the transaction that spent `nf_0` through a public index keyed by the
  nullifier, so a phone fetches them privately like any other row. The payee's address is the one thing not recovered
  from the chain (Railgun catch c); the wallet's PSS contact book maps `owner_d` back to a contact.
- **Per-transaction disclosure (row 233).** Handing over `tau_out` and `tau_int` opens every output of that one
  transaction and nothing else.
- **Two devices on one seed (C16).** Two devices can only derive the same ephemeral if they spend the same `nf_0`, and
  only one of those transactions can land; the two already share a public nullifier, so the repeat links nothing new.
  No counter exists to collide, except for deposits.
- **The remaining hazard, and the fix.** A failed transaction can still be seen (a relayer, a public mempool). If its
  outputs reuse the landed transaction's ephemeral with different plaintext, v2's keystream
  `perm([cek, 0, 0, ENC])` repeats and the two ciphertexts form a two-time pad. Keying the keystream by the note's leaf
  as well, `perm([cek, leaf, 0, ENC])`, makes it deterministic encryption in the SIV sense (RFC 5297, Rogaway and
  Shrimpton 2006): two notes share a keystream only if they share every plaintext field, in which case their
  ciphertexts are equal and reveal nothing. Measured cost: **0 gates** (252 against 252, E2); the leaf is already a
  public output, so the decryptor has it before decrypting. This one-word change also makes a repeated deposit
  counter or a repeated v1-style self ephemeral harmless to confidentiality. It belongs to the v2 cipher, so it is a
  request to wt09 (section 11).
- **An outgoing record for phone sync without the nullifier index** (rows 230-232) is the fallback if Raven does not
  add the nullifier index: an event-only 64-byte record `[H_OUT_TAG(ovk, nf_0, j), V_d.x + pad]`, present on every
  payment output (random when unused) so it never marks a tier; about 1.5k gas per payment output [estimate: 64 B at
  16 gas per calldata byte plus 8 per log byte].

The full viewing key holds both `ovk` and `nk`, so the sent-history tier is the full viewing key. An `ovk`-only tier
would need a counter (C16 again) or trial decryption of the pool; this design does not offer one.

## 7. Nullifier-key silos (row 228)

Each layer that nullifies gets its own label under the account (`KDF_NK` for Howl notes; a separate label for Kage
orders and for each later pool version), so one key never links nullifiers across layers. Done in the wallet this costs
zero gates; the full viewing key carries one `nk` per layer it covers. The in-circuit form `P2(NK_DOM, nk_m, layer)`
costs one hash per spend and buys nothing the wallet derivation does not.

## 8. Group view key and member removal (rows 238, 239)

A group (FROST key `gpk`) is an account whose `ask` is the quorum:

```
group_root = KDF_GROUP_ROOT(sk_root)                    on the creator's seed, outside every personal viewing key
account_g  = KDF_GROUP_ACCOUNT(group_root, gpk.x, gpk.y)
nk_g, v_g, dk_g, int_g, ovk_g derive from account_g as for a personal account; AK = gpk; AK_d = gpk + ra_d * G
```

- Handing out a personal viewing key never opens a group (v1 derived the group key from `sk_view`).
- Every member stores the group's viewing secrets encrypted in its own PSS, so any member restores from its own seed.
- **Removal:** a new DKG gives a new `gpk`, hence an unrelated `account_g`; the old quorum sweeps the notes to the new
  group owner. The departing member keeps reading history up to the sweep and sees the sweep's nullifiers, as in any
  shared-key system. Resharing that keeps `gpk` is a later milestone.
- One FROST key serves every multisig address through the AK tweak (section 3).

## 9. Hardware-wallet signing (row 324, conflict C3)

Measured on the base (E1):

| circuit                                                           | bb gates | LOG_N |
| ----------------------------------------------------------------- | -------: | ----: |
| ECDSA secp256k1 check, marginal                                   |   37,456 |       |
| transfer today                                                    |   27,484 |    15 |
| transfer with its spend proof replaced by a secp256k1 ECDSA check |   64,648 |    16 |

The ECDSA path more than doubles transfer and lands 888 gates under the 2^16 edge, so any further rule (the v2 nullifier
key, the bound parameters) pushes it to LOG_N 17. On v2 the spend check is a Grumpkin Schnorr check (about 1,026 gates
per the spike); replacing it with ECDSA adds about 36,400 [estimate: 37,456 - 1,026] to a transfer of about 16,110
[spike estimate], landing near 52,500 at LOG_N 16, against LOG_N 14 without it. Per LOG_N step the verifier costs about
24k more gas (spike) and proving time roughly doubles.

Three ways C3 can fall:

1. **A device app that signs Grumpkin Schnorr** over the action message (Penumbra's plan, sign, prove, assemble flow,
   the bound-params hash as the effect hash). Zero extra gates; spends stay identical for every user. Precedents of
   device apps on curves the device has no native support for: the official Ledger Starknet app
   (`LedgerHQ/app-starknet`, Stark curve), the Penumbra Ledger app (`penumbra-zone/ledger-app`, decaf377) and the
   Zcash Ledger app (`Zondax/ledger-zcash`). The app also applies the address tweak of section 3 (the host adds
   `e * ra_d`).
2. **An in-circuit secp256k1 check** so the stock Ethereum app signs: +37,456 gates per spend. Made optional it is a
   second circuit whose use shows on every spend, which splits the crowd by key type (a fixed rule); made universal it
   charges every user two LOG_N steps. This design stops that mechanism.
3. **An on-chain ecrecover of the stock app's signature** (3,000 gas precompile plus 65 bytes): cheap, but the
   recovered address is public on every spend, so spends of one key link. It needs a fresh device key per note to stay
   private, and the same tier split as option 2 applies.

**Recommendation: keep Grumpkin for every user key (the v2 call stands) and ship hardware signing as a device app
(option 1).** The wallet side is ready in this design: the device holds `ask` (or the seed) and returns `z`; everything
else runs on the host. The device app is the next milestone, with Ledger's app review as its external gate.

## 10. Addresses, registries and inboxes (rows 238, 432, 435)

**hiso v2 address (row 238).** Version byte, chain id, a checksum, then typed items `(type, length, value)`:
`AK_d, NK_d, V_d` (required), optional items for expiry, a reply address and the spend-rule kind, and a must-understand
range (ZIP 316 shape) so an old wallet refuses an address it cannot honour. A multisig address is the same string with
`AK_d` taken from `gpk`. `hisopub_` stays a separate prefix. Three compressed points are 96 bytes plus a few bytes of
framing.

**ERC-6538 registry (row 432, parked).** A Howl scheme id in the ERC-6538 stealth meta-address registry lets an ENS
name resolve to a hiso v2 address. A registered address is a published address: anyone can compute its per-payment
tags. Recommended use: register a first-contact address and answer each new payer with a fresh address through a
payment request (ADR-022). Keep parked until payment requests ship.

**Receive inboxes and ghost deposit addresses (row 435, parked).** A ghost deposit address (a per-user EVM address that
anyone can fund, swept into the pool for its owner) derives naturally from an address generation key, so this tree
leaves room for it; it stays parked on the nullifier review as the row says. Receive inboxes add nothing once
multi-input spends land (row 307).

## 11. Conflicts, fixed rules and what changes elsewhere

Fixed rules: one shared crowd holds (no key type, tier or address kind shows on chain; option 2 and 3 of section 9 are
stopped for that reason); compliance stays inside the proof (compliance computes `(c * NK_d).x` from word 4 as v2
specifies); no new service can stop a spend (the address server and Raven's nullifier index only help find notes);
roots, exits and fees are untouched.

| item                 | what it asks                                                                                       | of whom                      |
| -------------------- | -------------------------------------------------------------------------------------------------- | ---------------------------- |
| per-address points   | the address carries `AK_d, NK_d, V_d`; no circuit change                                           | wt09 (format note section 2) |
| 2^252 bound          | `nk` and its tweak drawn below 2^252, or `nk_d` as two limbs                                       | wt09 (spend witness)         |
| per-payment tag      | mint computes `H_PAY_TAG([V_d.x, k])` instead of `V.x` (+75 gates)                                 | wt09 (mint, section 8)       |
| leaf-keyed keystream | `perm([cek, leaf, 0, ENC])` (0 gates)                                                              | wt09 (cipher, section 8)     |
| nullifier index      | serve outputs of the transaction that spent `nf`                                                   | Raven                        |
| tag window           | fetch `W` tags per active address                                                                  | Raven                        |
| owner pin (C17)      | change keeps its input's `owner_d`, so the pin `owner_out == owner_in` holds in its hash form      | wt08 / row 246               |
| keystore owners      | the typed owner slot takes an account id; the tree's `nk` per account is the keystore's fixed `nk` | wt10                         |

Other rows: 224 (view split from spend) and 225 (the Orchard-shaped tree) are this design; 235 (per-note owner
blinder) is covered at deposit granularity by fresh self addresses; 236 (reserved keys hash in the owner) is answered by
v2's rule that a later construction takes a new tag, and outgoing or tagging keys never enter the owner at all.

## 12. Recommendation

Adopt the tree of section 2 with diversified addresses in form A, the 2^252 bound, per-payment tags, nullifier-keyed
ephemerals with the leaf-keyed keystream, group accounts, and a Grumpkin device app for hardware signing. In-circuit
cost over v2 as written: **+75 gates per payment output** (the tag) and nothing else. Before freeze: an outside
cryptographer reviews the additive tweaks (section 3), the bound (section 4) and the leaf-keyed keystream (section 6)
together with the v2 nullifier review.
