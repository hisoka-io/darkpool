# Note format v2

Version 2 of the Howl note changes the key curve, the spend rule, the nullifier, the leaf preimage, the ciphertext
and the public statement of every spend circuit in one step. Version 1 circuits and verifiers keep running beside it
in the same pool and the same tree.

Status: the nullifier construction (section 5) is pending an outside cryptographer review, and so is the Grumpkin
FROST ciphersuite (section 6). Both are marked in the circuit sources.

## 1. What stays

- One pool, one append-only LeanIMT of depth 32, one nullifier set. v1 and v2 leaves sit in the same tree.
- Every historical Merkle root stays valid. The node hash is unchanged: `Poseidon2([left, right, level], 3)` with the
  lean rule (a zero child passes the other through). v2 circuits call the same inclusion proof as v1.
- Withdraw is its own circuit. `parents` stays in the leaf. No fee on deposit or withdraw.
- The leaf commits the plaintext fields; the ciphertext rides only in events and proof outputs, so the cipher can
  change later under a new payload version while the leaf stays frozen.
- Compliance can decrypt every note and compute every nullifier, and holds no spend power.

## 2. Curve and keys

All in-circuit keys move from BabyJubJub to Grumpkin, the curve embedded in BN254 that barretenberg's
`multi_scalar_mul` and `fixed_base_scalar_mul` black boxes implement: `y^2 = x^3 - 17` over the BN254 scalar field
`Fr`, prime order `q` = the BN254 base field modulus, cofactor 1, generator `G = (1, sqrt(-16))`.

- A point is valid exactly when it is on the curve. The identity has no affine encoding: the black boxes encode it
  as `(0, 0)`, which is off the curve. No subgroup check exists or is needed.
- A scalar is a non-zero element of `Fr`. Since `p < q`, every such scalar is a distinct, valid key.
- x-only use is sign-independent: `(k * (-P)).x == (k * P).x`, so ECDH outputs and transmitted ephemeral x
  coordinates need no even-y rule.
- For the same reason `eph` and `q - eph` give one CEK, so the outputs of one action are required to have distinct
  `psi` (hence distinct CEKs), not merely distinct ephemeral scalars.

| key   | holder                                     | public form    | used for                                          |
| ----- | ------------------------------------------ | -------------- | ------------------------------------------------- |
| `ask` | owner, a hardware signer, or a FROST group | `AK = ask * G` | Schnorr signature over the action                 |
| `nk`  | owner (and the full viewing key)           | `NK = nk * G`  | nullifier                                         |
| `v`   | owner's viewing key                        | `V = v * G`    | discovery tag and CEK unwrap                      |
| `c`   | compliance key (rotatable, threshold)      | `C = c * G`    | CEK derivation, per-note nullifier for compliance |

A v2 address carries `AK`, `NK` and `V`. A single signer is a 1-of-1 group, so standard and multisig notes spend
through the same circuit; `note_type` (0 single key, 1 group) is a wallet hint with no spend semantics.

## 3. Domain tags

Every v2 Poseidon2 hash is a sponge with a 64-bit tag in the capacity word, following the domain-separation
convention of the SAFE sponge API (eprint 2023/522): `IV = len * 2^64 + tag`, state `[0, 0, 0, IV]`, rate 3,
Poseidon2 t = 4 (eprint 2023/323). With `tag = 0` this is exactly the plain Poseidon2 hash used by v1, so distinct
`(len, tag)` pairs never share an IV, and the tag costs zero gates. A tag value is the top 8 bytes of
`keccak256(label)`.

| name          | label                     | value                | inputs                         |
| ------------- | ------------------------- | -------------------- | ------------------------------ |
| LEAF          | `hisoka.v2.leaf`          | `0xddaee50636190e9d` | 9                              |
| OWNER         | `hisoka.v2.owner`         | `0x4d3bcac56a0adbe2` | 3                              |
| NF            | `hisoka.v2.nf`            | `0x22c86df82a7a0cee` | 3                              |
| PSI           | `hisoka.v2.psi`           | `0xc7496539f1eda418` | 1                              |
| ENC           | `hisoka.v2.enc`           | `0x88d76369f45c8f3c` | keystream (section 8)          |
| WRAP          | `hisoka.v2.wrap`          | `0xdd0202ce10b5cce7` | 1                              |
| RULE          | `hisoka.v2.rule`          | `0x67f772f8047896c2` | typed rule struct (section 11) |
| MSG_WITHDRAW  | `hisoka.v2.msg.withdraw`  | `0x4cb1956973735754` | 5                              |
| MSG_TRANSFER  | `hisoka.v2.msg.transfer`  | `0x3e3b36879d5da013` | 7                              |
| MSG_JOIN      | `hisoka.v2.msg.join`      | `0xd8f9b548f113319b` | 4                              |
| MSG_SPLIT     | `hisoka.v2.msg.split`     | `0xb14cb2f2166af0ca` | 4                              |
| CLAIM         | `hisoka.v2.claim`         | `0xa7291477578bf31a` | 5                              |
| MSG_CLAIM     | `hisoka.v2.msg.claim`     | `0xa20459023e28d8fc` | 3                              |
| KEYSTORE      | `hisoka.v2.keystore`      | `0x03b7d6d6d31e9da1` | reserved                       |
| TREE_ROLLOVER | `hisoka.v2.tree.rollover` | `0x50f185f66f42c068` | reserved                       |

Two hashes keep their own conventions on purpose: the Merkle node hash (shared with v1, section 1) and the FROST
challenge, whose domain is an input word defined by the ciphersuite (section 6). A v2 leaf (9 inputs, tagged) can
never equal a node (3 inputs, untagged) because their IVs differ.

A tag versions its hash, so a later construction takes a new tag instead of a reserved zero input; each tagged hash
is terminal under its tag.

## 4. The leaf

```
leaf = H_LEAF([note_version, asset_id, note_type, conditions_hash, value, owner, psi, parents, c_mint_x])
```

| field             | v2 meaning                                                                                |
| ----------------- | ----------------------------------------------------------------------------------------- |
| `note_version`    | 2                                                                                         |
| `asset_id`        | `token + chain_id * 2^160 + asset_kind * 2^224`; `asset_kind` 0 = ERC-20                  |
| `note_type`       | 0 single key, 1 group                                                                     |
| `conditions_hash` | `H_RULE` of a typed rule struct; 0 = no rule (the only value v2 circuits accept today)    |
| `value`           | `u128`                                                                                    |
| `owner`           | `H_OWNER([AK.x, AK.y, NK.x])`                                                             |
| `psi`             | `H_PSI([cek])`                                                                            |
| `parents`         | two u32 leaf indexes packed `a + b * 2^32`, or `PARENTS_HIDDEN = 2^64` on payment outputs |
| `c_mint_x`        | x of the compliance key the note was minted under                                         |

Nine inputs fill three rate-3 absorptions, the same cost as v1's eight.

`asset_id` is packed, not hashed. The contract derives it from the token it moves with two shifts, the circuits
compare it by equality, and the chain id rides inside it, so a proof for one chain never matches another chain's
asset. The packed form also leaves the first ciphertext word room for the version and kind bytes (section 8).

## 5. Nullifier

```
nf = H_NF([(nk * C_mint).x, psi, leaf_index])
```

- The spender derives `NK = nk * G` inside the circuit and proves `H_OWNER([AK.x, AK.y, NK.x]) == owner`; `nk` is
  never a free witness beside a free `NK`.
- `C_mint` is a witness point, checked on the curve and equal in x to the leaf's `c_mint_x`, so a compliance key
  rotation never gives an old note a second nullifier. The twin `-C_mint` has the same x and gives
  `(nk * -C_mint).x == (nk * C_mint).x`: the same nullifier, so no second one exists. The tests cover even and odd
  `nk`, the twin, `q - nk` (which yields `-NK` with the same x and the same nullifier) and a stale `C_mint`.
- Compliance computes `(c * NK).x`, which equals `(nk * C).x`, from the `NK.x` word every ciphertext carries
  (section 8). A payer knows neither `nk` nor `c`, so a payer cannot compute the payee's nullifier.
- The nullifier formula is fixed by `note_version`; v2 circuits only open v2 leaves.

Review status: pending outside cryptographer review (soundness, one nullifier per note under rotation, what `NK`
reveals, prior art).

## 6. Spend authority

Every spend verifies one Schnorr signature over the action inside the circuit:
`z * G - e * AK == R` with `e = Poseidon2([SCHNORR_DOMAIN, R.x, R.y, AK.x, AK.y, m], 6)` and
`SCHNORR_DOMAIN = keccak256("hisoka.frost.grumpkin.v1") mod p`. This is the challenge `H2` of the ciphersuite
FROST-GRUMPKIN-POSEIDON2-v1, an RFC 9591 FROST instantiation on Grumpkin with Poseidon2 hashes. The full challenge is
below `p < q`, so it needs no truncation, and the check is one two-point MSM. `AK` and `R` are checked on the curve.
`z` is a field element; a signer whose `z` falls in `[p, q)` (probability about 2^-127) signs again with fresh
nonces. The message `m` is one field element; signers encode it as exactly 32 big-endian bytes below `p`.

Pending outside cryptographer review: the ciphersuite (domain tags, hash-to-scalar, the `z` encoding, the strict
message encoding) and the GJKR second-generator derivation.

The off-circuit hashes of the ciphersuite (wallets `frost/ciphersuites/grumpkin.ts`) use capacity-word tags
(section 3), with hash-to-scalar as a wide reduction `(H(x || 0) * 2^254 + H(x || 1)) mod q`:

| RFC 9591 hash           | form                                                                               | tag label               |
| ----------------------- | ---------------------------------------------------------------------------------- | ----------------------- |
| H1 binding factor       | `to_scalar(H_RHO([GPK.x, GPK.y, H4(m), H5(commitments), id]))`                     | `hisoka.v2.frost.rho`   |
| H3 nonce                | `to_scalar(H_NONCE([r_hi, r_lo, s_hi, s_lo]))` over 32 random bytes and the secret | `hisoka.v2.frost.nonce` |
| H4 message              | `H_MSG([m])`                                                                       | `hisoka.v2.frost.msg`   |
| H5 commitment list      | `H_COM([id, D.x, D.y, E.x, E.y, ...])`, sorted by id                               | `hisoka.v2.frost.com`   |
| DKG proof of possession | `H_POP([id, context, A_0.x, A_0.y, R.x, R.y]) mod q`                               | `hisoka.v2.frost.pop`   |

The secret is split around `p` (`s_hi = s / p`, `s_lo = s mod p`) because shares live mod `q > p`. The coordinator
rejects identity or off-curve commitments and repeated identifiers before hashing.

Group keys come from a GJKR DKG (Gennaro, Jarecki, Krawczyk, Rabin, J. Cryptology 2007, Fig. 2; wallets
`frost/gjkrGrumpkin.ts`). Phase 1 is Pedersen VSS with the second generator
`H = std::hash::derive_generators("hisoka.v2.gjkr.h", 0)` (barretenberg hash-to-curve, so `log_G H` is unknown);
a dealer with `t` or more distinct complaints, or one that cannot answer a complaint with a pair that verifies,
leaves QUAL. Phase 2 reveals `A_k = a_k * G` with a proof of possession bound to the group context. A phase-2
failure aborts the run and names the dealer, which the group restarts without: no secret is ever reconstructed.
The circuit sees only the group key, so a t-of-n group spends exactly like a single signer (the Noir fixture
`verifies_a_ts_frost_2_of_3_group_signature` checks a 2-of-3 signature made by the TS coordinator).

Signed messages:

| action   | `m`                                                                                                   |
| -------- | ----------------------------------------------------------------------------------------------------- |
| withdraw | `H_MSG_WITHDRAW([nf, change_leaf, withdraw_value, asset_id, bound_params_hash])`                      |
| transfer | `H_MSG_TRANSFER([nf, memo_leaf, memo_tag, memo_word_0, memo_word_1, change_leaf, bound_params_hash])` |
| join     | `H_MSG_JOIN([nf_a, nf_b, out_leaf, bound_params_hash])`                                               |
| split    | `H_MSG_SPLIT([nf, out_1_leaf, out_2_leaf, bound_params_hash])`                                        |
| claim    | `H_MSG_CLAIM([memo_id, out_leaf, bound_params_hash])`                                                 |

The leaves fix owner, value, asset, `psi` (hence the CEK and every ciphertext word) and `c_mint_x`; the payment tag
fixes the recipient's discovery key; the memo words are witnesses, so they are signed directly. A prover that is
handed the witness therefore cannot redirect an output. It does learn `nk`, so delegated proving stays opt-in.
The root is left out of `m`: authority does not depend on which valid root the proof uses.

A join spends two notes of one owner under one signature; wallets join per key. A deposit carries no signature:
it proves the owner hash matches the depositor's `AK` and on-curve `NK`, which binds the `NK.x` word.

## 7. Bound parameters

Every v2 circuit takes one public input `bound_params_hash`, carried into the signed message. The contract
recomputes it and compares:

```
bound_params_hash = uint256(keccak256(abi.encode(
    BOUND_DOMAIN, block.chainid, address(pool), circuit_id, submitter, expiry, rule_table_root, action_params
))) mod p
```

The types are `bytes32, uint256, address, uint256, address, uint64, bytes32, bytes32` (eight words) and
`BOUND_DOMAIN = keccak256("hisoka.v2.bound")`.

- `submitter` 0 means anyone may submit; otherwise `msg.sender` must equal it.
- `expiry` 0 means none; otherwise `block.timestamp <= expiry`. Optional so offline wallets keep working.
- `circuit_id` and `address(pool)` stop replay across circuits and pools.
- `rule_table_root` is 0 until a rule table exists (section 11).
- `action_params` is a `bytes32`: zero for an action without parameters; withdraw carries
  `keccak256(abi.encode(recipient, intent_hash))`, so neither is a separate public input.

## 8. Encryption

- `cek = (eph * C).x`; the note binds it through `psi = H_PSI([cek])`.
- Keystream: a Poseidon2 sponge keyed by `cek` in the rate, ENC in the capacity: `S_0 = perm([cek, 0, 0, ENC])`,
  `S_(i+1) = perm(S_i)`, words `k_(3i+j) = S_i[j]`. Three words per permutation. `ENC < 2^64` while every tagged
  hash IV is at least `2^64`, so no keystream block equals a hash output.
- `ct_k = pt_k + k_k`; decryption subtracts the same word. Integrity comes from the leaf check, which recomputes
  the leaf from the decrypted plaintext.

Plaintext words:

| word | self output (5)                                       | payment output (7) |
| ---- | ----------------------------------------------------- | ------------------ |
| 0    | `asset_id + note_type * 2^232 + note_version * 2^240` | same               |
| 1    | `value + parents * 2^128`                             | same               |
| 2    | `conditions_hash`                                     | same               |
| 3    | `owner`                                               | same               |
| 4    | `NK.x` of the owner                                   | same               |
| 5    |                                                       | memo word 0        |
| 6    |                                                       | memo word 1        |

The top bytes of word 0 are the payload version and kind: a decoder reads them before it parses the rest.
`asset_id < 2^232`, `value < 2^128` and `parents <= 2^64` hold for every note a v2 circuit mints (deposits take
`asset_id` from the contract; every other mint copies an input's), so the packing is injective.

Payment outputs always carry the two memo words, zero when unused, so memo use never shows. Each memo word holds 31
bytes; byte 0 of the 62 is the memo type (0 empty, 1 UTF-8 text, 2 payment request id, others reserved). A longer
memo uses a later payload version.

Discovery:

- Payment output: `tag = V.x` of the recipient; `cek_wrap = cek + H_WRAP([(eph * V).x])`; the recipient computes
  `(v * eph_pub).x` from the transmitted `eph_pub.x`.
- Self output: `tag = eph_pub.x` from the owner's own ephemeral sequence.
- `NK.x` (word 4) is what lets compliance compute the nullifier. In a self output the circuit binds it to the
  spender's derived `NK`; in a payment output it is bound to the payee's owner hash.

## 9. Public statement

| circuit  | public inputs                                 | public outputs                                                                                                  |
| -------- | --------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| withdraw | `bound_params_hash, C.x, C.y, withdraw_value` | `nf, root, asset_id, change_leaf, change_eph_x, change_ct[5]`                                                   |
| transfer | `bound_params_hash, C.x, C.y`                 | `nf, root, memo_leaf, memo_eph_x, memo_tag, memo_cek_wrap, memo_ct[7], change_leaf, change_eph_x, change_ct[5]` |
| join     | `bound_params_hash, C.x, C.y`                 | `nf_a, nf_b, root, out_leaf, out_eph_x, out_ct[5]`                                                              |
| split    | `bound_params_hash, C.x, C.y`                 | `nf, root, out_1_leaf, out_1_eph_x, out_1_ct[5], out_2_leaf, out_2_eph_x, out_2_ct[5]`                          |
| deposit  | `bound_params_hash, C.x, C.y`                 | `leaf, eph_x, value, asset_id, ct[5]`                                                                           |
| claim    | `memo_id, bound_params_hash, C.x, C.y, now`   | `leaf, eph_x, ct[5]`                                                                                            |

The contract checks the compliance key against its registry, decodes `asset_id` with `NoteV2Lib.localToken` at
withdraw (bits 232 and up zero, kind ERC-20, chain id equal to `block.chainid`, token non-zero), recomputes `bound_params_hash`, checks the root against root history and the nullifiers against the set,
then inserts the output leaves. A Grumpkin key check on chain is the on-curve equation.

### Public claim

A public memo moves public value to a v2 owner: the poster sends the token with `AK`, `NK` (both checked on the
curve on chain), `timelock` and `salt`, and the pool stores
`memo_id = H_CLAIM([value, asset_id, timelock, owner, salt])` with `owner = H_OWNER([AK.x, AK.y, NK.x])`. The pool
computes it with `NoteV2Lib.claimMemoId`, which derives `asset_id` from the token and `block.chainid` and accepts
only `0 < value < 2^128` and `timelock < 2^64`, the ranges `public_claim_v2` can open, so no escrow sits under a
memo that can never be claimed.
`public_claim_v2` opens the memo and mints one self note of the same value and asset to that owner, after
`now >= timelock` (both range-checked to 64 bits; the pool requires `now <= block.timestamp`, so a claim never lands before its
timelock). The owner's `AK`
signs `H_MSG_CLAIM([memo_id, out_leaf, bound_params_hash])`: the poster knows the memo preimage, and without the
signature it could claim the memo under an ephemeral the owner's wallet never derives, leaving the note
undiscoverable. Like a deposit, the claim needs no `nk`, so a hardware signer claims without handing `nk` to a
prover. The pool marks `memo_id` spent, so a memo is claimed once.

## 10. Who can compute what

| actor            | can                                                                            | cannot                                                                 |
| ---------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| payer            | the payment leaf, its ciphertext and tag                                       | the payee's nullifier (needs `nk` or `c`)                              |
| payee            | decrypt (via `v`), check the leaf, compute the nullifier (`nk`), spend (`ask`) |                                                                        |
| compliance       | decrypt every note (`c`), compute every nullifier (`c * NK`)                   | sign (no `ask`)                                                        |
| delegated prover | prove a spend the owner signed                                                 | change its outputs; it learns `nk`, so it can link that owner's spends |
| indexer          | serve rows by tag                                                              | read any field                                                         |

## 11. Reserved for later, with no note migration

- Typed rules: `conditions_hash = H_RULE([kind, params...])`. Kinds reserved: TIMELOCK, POLICY, CIRCLE, HTLC,
  ESCROW, VESTING, RIPEN, EXCLUDE. v2 circuits assert `conditions_hash == 0` at mint and at spend, so a note with a
  rule can only appear once a circuit that enforces that rule exists.
- Exclusion and ripening hook: `rule_table_root` sits in the bound-params preimage now (0). A later spend circuit
  proves membership of a public transition in that table; the leaf already carries what such rules read (its
  index, `parents`, `conditions_hash`).

## 12. Migration and coexistence

- A v2 circuit asserts `note_version == 2` on every input, so it never debits a v1 note. v1 value moves by a paired
  migration: a v1 withdraw proof and a v2 deposit proof in one transaction.
- While both versions are live, each leaf is attributable to the entrypoint that minted it, so a v2 spend hides
  among the v2 leaves and a v1 spend among the v1 leaves. The tree, roots and nullifier set stay shared; the
  anonymity set of each version grows to the whole pool as v1 value migrates and v1 retires. The paired-migration
  plan sets that pace.
- v1 leaves (8 untagged inputs) and v2 leaves (9 tagged inputs) cannot be opened as each other.
- The compliance key for v2 notes is a Grumpkin key, held beside the BabyJubJub key that v1 notes use.
- Nothing about a tag or a slot is exclusive: anyone may mint a note to any tag and no mint occupies a slot, so no
  slot can be squatted.
