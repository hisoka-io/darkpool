# Note format

This note specifies the Howl note: the key curve, the spend rule, the nullifier, the leaf preimage, the ciphertext
and the public statement of every spend circuit.

Status: the nullifier construction (section 5) is pending an outside cryptographer review, and so is the Grumpkin
FROST ciphersuite (section 6). Both are marked in the circuit sources.

## 1. What stays

- One pool, one append-only LeanIMT of depth 32, one nullifier set.
- Every historical Merkle root stays valid. The node hash is `Poseidon2([left, right, level], 3)` with the lean rule
  (a zero child passes the other through), and every spend circuit calls the shared inclusion proof.
- Withdraw is its own circuit. `parents` stays in the leaf. No fee on deposit or withdraw.
- The leaf commits the plaintext fields; the ciphertext rides only in events and proof outputs, so the cipher can
  change later under a new payload version while the leaf stays frozen.
- Compliance can decrypt every note and compute every nullifier, and holds no spend power.

## 2. Curve and keys

All in-circuit keys are on Grumpkin, the curve embedded in BN254 that barretenberg's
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

An address carries `AK`, `NK` and `V`. A single signer is a 1-of-1 group, so single-key and group notes spend
through the same circuit; `note_type` (0 single key, 1 group) is a wallet hint with no spend semantics.

## 3. Domain tags

Every Poseidon2 hash of the note format is a sponge with a 64-bit tag in the capacity word, following the domain-separation
convention of the SAFE sponge API (eprint 2023/522): `IV = len * 2^64 + tag`, state `[0, 0, 0, IV]`, rate 3,
Poseidon2 t = 4 (eprint 2023/323). With `tag = 0` this is exactly the plain Poseidon2 hash, so distinct
`(len, tag)` pairs never share an IV, and the tag costs zero gates. A tag value is the top 8 bytes of
`keccak256(label)`.

| name            | label                         | value                | inputs                                  |
| --------------- | ----------------------------- | -------------------- | --------------------------------------- |
| CORE            | `hisoka.howl.core`            | `0xa9d4f7b128b7a98a` | 7                                       |
| LEAF            | `hisoka.howl.leaf`            | `0x450c025ae6a1c343` | 3                                       |
| OWNER           | `hisoka.howl.owner`           | `0x665812e0bacdba9a` | 3                                       |
| HANDLE          | `hisoka.howl.owner.handle`    | `0x4577f17b553a6373` | 2                                       |
| OWNER_ACCOUNT   | `hisoka.howl.owner.account`   | `0x1872ffb67dc742d1` | 3                                       |
| RECOVERY        | `hisoka.howl.recovery`        | `0x5e73e7b8605f2c29` | 2 (owner tag, outside every circuit)    |
| OWNER_AUTHORITY | `hisoka.howl.owner.authority` | `0x321263f55cacb2d1` | 3 (owner tag, outside every circuit)    |
| NF              | `hisoka.howl.nf`              | `0xf70de79c250c01e8` | 3                                       |
| PSI             | `hisoka.howl.psi`             | `0x210fd2280b370d7e` | 1                                       |
| ENC             | `hisoka.howl.enc`             | `0x92ce6d9c6c1cfd4a` | keystream, leaf seed (s. 8)             |
| ENC_CORE        | `hisoka.howl.enc.core`        | `0xde4becf84a2bbd78` | keystream, core seed (s. 8)             |
| OUT             | `hisoka.howl.out`             | `0x72906650fa9146ed` | sender record stream (s. 8)             |
| WRAP            | `hisoka.howl.wrap`            | `0xca6ffa3c88fc3286` | 1                                       |
| RULE            | `hisoka.howl.rule`            | `0x615ec4df74acccdd` | typed rule struct (section 11)          |
| MSG_WITHDRAW    | `hisoka.howl.msg.withdraw`    | `0x313f6ed0970287c4` | 5                                       |
| MSG_TRANSFER    | `hisoka.howl.msg.transfer`    | `0x27393155388e0b0f` | 7                                       |
| MSG_JOIN        | `hisoka.howl.msg.join`        | `0x8743ab6d1ae821ba` | 4                                       |
| MSG_SPLIT       | `hisoka.howl.msg.split`       | `0xca3ae47ef40f9257` | 4                                       |
| MSG_SWAP_INTENT | `hisoka.howl.msg.swap.intent` | `0x8d0bbed9775fd80a` | 4 (Kage, `docs/design/kage.md`)         |
| MSG_SWAP_SETTLE | `hisoka.howl.msg.swap.settle` | `0xbaa610781018afda` | 4 (Kage)                                |
| SWAP_TERMS      | `hisoka.howl.swap.terms`      | `0xc06902ff971c45f0` | 5 (Kage)                                |
| KEYSTORE        | `hisoka.howl.keystore`        | `0x9fa29e27d12b83d3` | reserved                                |
| TREE_ROLLOVER   | `hisoka.howl.tree.rollover`   | `0xbfc2872d8c7a7a87` | reserved                                |
| KS_ACCOUNT      | `hisoka.keystore.account`     | `0xd926b887a7deee12` | 2 (keystore, `docs/design/keystore.md`) |
| KS_KEY          | `hisoka.keystore.key`         | `0xf84bee3bae687162` | 3 (keystore)                            |
| KS_RECOVERY     | `hisoka.keystore.recovery`    | `0x8661e8681e71af35` | 3 (keystore)                            |
| KS_LEAF         | `hisoka.keystore.leaf`        | `0x37b307f3a336d4d7` | 6 (keystore)                            |
| MSG_KEYSTORE    | `hisoka.keystore.msg`         | `0x1a54c96f63ad84e3` | 5 (keystore)                            |

Two hashes keep their own conventions on purpose: the Merkle node hash (untagged: tagging it would move the on-chain
tree hash, the lazy roots, the wallet tree and every indexer for no separation gain, since its 3-input IV already
differs from every tagged hash; section 1) and the FROST challenge, whose domain is an input word defined by the
ciphersuite (section 6). A leaf (`3 * 2^64 + LEAF`) can never equal a node (`3 * 2^64`, untagged) or a core
(`7 * 2^64 + CORE`) because their IVs differ; `call_sites_have_distinct_capacity_words` in `tags.nr` and its TS twin
list every call site and fail when two share a capacity word.

A tag versions its hash, so a later construction takes a new tag instead of a reserved zero input; each tagged hash
is terminal under its tag.

## 4. The leaf

```
core = H_CORE([note_version, note_type, conditions_hash, owner, psi, parents, c_mint_x])
leaf = H_LEAF([core, asset_id, value])
```

| field             | meaning                                                                                                                   |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `note_version`    | 1                                                                                                                         |
| `asset_id`        | `token + chain_id * 2^160 + asset_kind * 2^224`; `asset_kind` 0 = ERC-20, a vault share included                          |
| `note_type`       | 0 single key, 1 group                                                                                                     |
| `conditions_hash` | `H_RULE` of a typed rule struct; 0 = no rule (the only value the circuits accept)                                         |
| `value`           | `u128`                                                                                                                    |
| `owner`           | a key owner `H_OWNER([AK.x, NK.x, R])` or an account owner `H_OWNER_ACCOUNT([H_HANDLE([account_id, blind]), NK.x, W])`    |
| `psi`             | `H_PSI([cek])`                                                                                                            |
| `parents`         | two u32 leaf indexes packed `a + b * 2^32`, or `PARENTS_HIDDEN = 2^64` on payment outputs; values from `2^65` up reserved |
| `c_mint_x`        | x of the compliance key the note was minted under                                                                         |

The core is seven words (three absorptions) and the leaf three (one). Asset and value sit outside the core, so a
note's core can be fixed by a proof before the contract knows what it will hold: the pool then computes the leaf from
the core and the asset and value it measured (`NoteLib.noteLeaf`, which refuses a value of `2^128` or more and an
asset id of `2^232` or more, since no circuit could spend such a leaf). The widths are pinned by tests in all three
languages, so a field added to either preimage fails them.

`asset_id` is packed, not hashed. The contract derives it from the token it moves with two shifts, the circuits
compare it by equality, and the chain id rides inside it, so a proof for one chain never matches another chain's
asset. The packed form also leaves the first ciphertext word room for the version and kind bytes (section 8).

### The owner tag

The owner's third word is the owner tag, a property of the address, never of a note. A key address carries a
recovery word `R = H_RECOVERY([rk, payout])`, where `rk` is the address's hash-only recovery key (derived from the
seed by keyed hashes alone, `docs/design/key-tree.md`) and `payout` is 0 or a 160-bit address bound in advance. An
account address carries `W = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R])`, so its owner commits to its request key `AK_d`
as a key owner's does. Circuits take the tag as one witness word and never compute `R` or `W`.

- A key owner commits to `AK.x` only: `AK` and `-AK` name one owner, and a signature under `-AK` needs `-ask`, which
  only the holder of `ask` can produce. The freed slot carries `R`, so every owner stays one permutation.
- Every circuit recomputes every output's owner: from the payee's address for a payment and a solver fee, from the
  depositor's address for a deposit or posting, and from the spender's own tag for change, split, join, swap and
  settlement outputs, and binds a non-zero tag into it. A payer that uses any tag but the one in the payee's address
  computes a different owner, which the payee's wallet holds apart and never counts, and change keeps the tag its
  input was opened with. A completion completes a posted core, which already commits the owner.
- `address_owner` refuses a zero tag (one gate). An account owner's `W` is non-zero even when `R` is zero, so the
  wallet and `NoteLib.authorityWord` refuse `R = 0` before hashing `W`.
- That the tag is the owner's own is a wallet rule: a wallet counts and spends a note only when its owner equals the
  owner it computes with its own recovery word, and never takes a tag from a note, a memo or a payer.
- `rk` is the keccak root, reduced mod p, of four one-time WOTS+ public keys that the wallet derives from its seed for
  that address and that pool deployment (`docs/design/key-tree.md` section 3). The exit that opens with them checks a
  WOTS+ signature over the payout with keccak alone.
- Core, leaf, nullifier, ciphertext layout and every public input are unchanged by the tag.

The owner tag is provisional until the format freezes.

## 5. Nullifier

```
nf = H_NF([(nk * C_mint).x, psi, leaf_index])
```

- The spender derives `NK = nk * G` inside the circuit and proves the owner from `NK.x`: `H_OWNER([AK.x, NK.x, R])`
  for a key owner, `H_OWNER_ACCOUNT([handle, NK.x, W])` for a keystore account (`docs/design/keystore.md` section 6);
  `nk` is never a free witness beside a free `NK`. `NK` is the point of the note's own address, for both owner kinds,
  and the nullifier reads `nk` alone.
- `C_mint` is a witness point, checked on the curve and equal in x to the leaf's `c_mint_x`, so a compliance key
  rotation never gives an old note a second nullifier. The twin `-C_mint` has the same x and gives
  `(nk * -C_mint).x == (nk * C_mint).x`: the same nullifier, so no second one exists. The tests cover even and odd
  `nk`, the twin, `q - nk` (which yields `-NK` with the same x and the same nullifier) and a stale `C_mint`.
- Compliance computes `(c * NK).x`, which equals `(nk * C).x`, from the `NK.x` word every ciphertext carries
  (section 8). A payer knows neither `nk` nor `c`, so a payer cannot compute the payee's nullifier.
- The nullifier formula is fixed by `note_version`; the circuits open only leaves of version 1.

Review status: pending outside cryptographer review (soundness, one nullifier per note under rotation, what `NK`
reveals, prior art).

## 6. Spend authority

Every spend verifies one Schnorr signature over the action inside the circuit:
`z * G - e * AK == R` with `e = Poseidon2([SCHNORR_DOMAIN, R.x, R.y, AK.x, AK.y, m], 6)` and
`SCHNORR_DOMAIN = keccak256("hisoka.frost.grumpkin") mod p`. This is the challenge `H2` of the ciphersuite
FROST-GRUMPKIN-POSEIDON2-v1, an RFC 9591 FROST instantiation on Grumpkin with Poseidon2 hashes. The full challenge is
below `p < q`, so it needs no truncation, and the check is one two-point MSM. `AK` and `R` are checked on the curve.
`z` is a field element; a signer whose `z` falls in `[p, q)` (probability about 2^-127) signs again with fresh
nonces. The message `m` is one field element; signers encode it as exactly 32 big-endian bytes below `p`.

Pending outside cryptographer review: the ciphersuite (domain tags, hash-to-scalar, the `z` encoding, the strict
message encoding) and the GJKR second-generator derivation.

The off-circuit hashes of the ciphersuite (wallets `frost/ciphersuites/grumpkin.ts`) use capacity-word tags
(section 3), with hash-to-scalar as a wide reduction `(H(x || 0) * 2^254 + H(x || 1)) mod q`:

| RFC 9591 hash           | form                                                                               | tag label                 |
| ----------------------- | ---------------------------------------------------------------------------------- | ------------------------- |
| H1 binding factor       | `to_scalar(H_RHO([GPK.x, GPK.y, H4(m), H5(commitments), id]))`                     | `hisoka.howl.frost.rho`   |
| H3 nonce                | `to_scalar(H_NONCE([r_hi, r_lo, s_hi, s_lo]))` over 32 random bytes and the secret | `hisoka.howl.frost.nonce` |
| H4 message              | `H_MSG([m])`                                                                       | `hisoka.howl.frost.msg`   |
| H5 commitment list      | `H_COM([id, D.x, D.y, E.x, E.y, ...])`, sorted by id                               | `hisoka.howl.frost.com`   |
| DKG proof of possession | `H_POP([id, context, A_0.x, A_0.y, R.x, R.y]) mod q`                               | `hisoka.howl.frost.pop`   |

The secret is split around `p` (`s_hi = s / p`, `s_lo = s mod p`) because shares live mod `q > p`. The coordinator
rejects identity or off-curve commitments and repeated identifiers before hashing.

Group keys come from a GJKR DKG (Gennaro, Jarecki, Krawczyk, Rabin, J. Cryptology 2007, Fig. 2; wallets
`frost/gjkrGrumpkin.ts`). Phase 1 is Pedersen VSS with the second generator
`H = std::hash::derive_generators("hisoka.howl.gjkr.h", 0)` (barretenberg hash-to-curve, so `log_G H` is unknown);
a dealer with `t` or more distinct complaints, or one that cannot answer a complaint with a pair that verifies,
leaves QUAL. Phase 2 reveals `A_k = a_k * G` with a proof of possession bound to the group context. A phase-2
failure aborts the run and names the dealer, which the group restarts without: no secret is ever reconstructed.
The circuit sees only the group key, so a t-of-n group spends exactly like a single signer (the Noir fixture
`verifies_a_ts_frost_2_of_3_group_signature` checks a 2-of-3 signature made by the TS coordinator).

Signed messages:

| action      | `m`                                                                                                   |
| ----------- | ----------------------------------------------------------------------------------------------------- |
| withdraw    | `H_MSG_WITHDRAW([nf, change_leaf, withdraw_value, asset_id, bound_params_hash])`                      |
| transfer    | `H_MSG_TRANSFER([nf, memo_leaf, memo_tag, memo_word_0, memo_word_1, change_leaf, bound_params_hash])` |
| join        | `H_MSG_JOIN([nf_a, nf_b, out_leaf, bound_params_hash])`                                               |
| split       | `H_MSG_SPLIT([nf, out_1_leaf, out_2_leaf, bound_params_hash])`                                        |
| swap, taker | `H_MSG_SWAP_INTENT([nf, change_leaf, received_leaf, bound_params_hash])`                              |
| swap, maker | `H_MSG_SWAP_SETTLE([nf, received_leaf, change_leaf, bound_params_hash])`                              |

The leaves fix owner, value, asset, `psi` (hence the CEK and every ciphertext word) and `c_mint_x`; the payment tag
fixes the recipient's discovery key; the memo words are witnesses, so they are signed directly. A prover that is
handed the witness therefore cannot redirect an output. It does learn the input address's nullifier scalar (which with
the address tweak key `dk` gives the account's `nk`), the blinds and, for a keystore account, `acc_secret`, so
delegated proving stays opt-in and an account-held witness leaves the wallet only on the caller's explicit consent.
No message signs a time: a prover holding a signed witness with `expiry` 0 can prove it again with a fresh time
word until the note is spent, so a wallet sets a non-zero `expiry` whenever it hands a witness out.
The root is left out of `m`: authority does not depend on which valid root the proof uses.

A join spends two notes of one spender under one signature: one key owner, or one keystore account under one address
point (each input under its own handle blind); wallets join per key. Both inputs carry the same `c_mint_x`, so the
circuit computes `(nk * C_mint).x` once for both nullifiers; a note minted before a compliance key rotation joins a
newer one after a split or transfer to self, which mints under the current key. For a keystore account the signing key is the
one its keystore leaf names as live at `now`, not a key in the owner. A deposit and a posting carry no signature: each
proves the owner hash matches the owner's address (`AK` or handle), its owner tag and on-curve `NK`, which binds the
`NK.x` word.

## 7. Bound parameters

Every circuit takes one public input `bound_params_hash`; every spend carries it into the signed message. The
contract recomputes it and compares:

```
bound_params_hash = uint256(keccak256(abi.encode(
    BOUND_DOMAIN, block.chainid, address(pool), circuit_id, submitter, expiry, action_params, data_hash
))) mod p
```

The types are `bytes32, uint256, address, uint256, address, uint64, bytes32, bytes32` (eight words) and
`BOUND_DOMAIN = keccak256("hisoka.howl.bound")` (`NoteLib.boundParamsHash`, wallet `boundParamsHash`).

- `submitter` 0 means anyone may submit; otherwise `msg.sender` must equal it.
- `expiry` 0 means none; otherwise `block.timestamp <= expiry`. Optional so offline wallets keep working. The
  keystore window bounds a proof's time word, never the signature, so `expiry` is what bounds a signed witness
  handed to a prover (section 6).
- `circuit_id` and `address(pool)` stop replay across circuits and pools; circuit ids are assigned by the verifier
  router.
- `data_hash` is `keccak256` of the 64-byte sender record the action emits (section 8) followed by the action's
  rule blob, 32 bytes per word (no blob today, so the hash covers the 64 bytes alone), so a relayer can neither strip
  nor swap event data the proof never sees. The record is always exactly 64 bytes, so the split stays unambiguous.
- `action_params` starts every action's preimage with its own domain word `keccak256("hisoka.howl.action.<kind>")`,
  so two actions that share a circuit id (a plain withdraw, a fee withdraw, an adaptor spend) can never present one
  another's parameters. Deposit, transfer, join and split have no fields of their own and hash their word alone:

| action                         | `action_params`                                                                                                  |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| deposit, transfer, join, split | `keccak256(abi.encode(ACTION_<kind>))`                                                                           |
| withdraw                       | `keccak256(abi.encode(ACTION_WITHDRAW, recipient, intent_hash))`                                                 |
| relayer fee withdraw           | `keccak256(abi.encode(ACTION_FEE, adapter, intent_hash))`                                                        |
| adaptor spend, completion      | `keccak256(abi.encode(ACTION_COMPLETION, target, call_hash, (core, asset_id, min_value)[], refund, expiry))`     |
| posting of a partial note      | `keccak256(abi.encode(ACTION_POSTING, core, asset_id, min_value, refund_to, expiry))`                            |
| one side of a private swap     | `keccak256(abi.encode(ACTION_SWAP, H_SWAP_TERMS([give_asset_id, give_value, want_asset_id, min_return, salt])))` |

A relayer fee is a withdraw (same circuit and circuit id) to the payment adapter under its own domain word
`ACTION_FEE`, so a fee proof never verifies where a plain withdraw is expected. Its intent names the action it pays
for:

```
intent_hash = keccak256(abi.encode(FEE_DOMAIN, paired_bound_hash, paired_key, nox_payment_id))
```

with `FEE_DOMAIN = keccak256("hisoka.howl.fee")` and `paired_key` the paired action's first input nullifier; for a
deposit, which spends nothing, its output leaf; for a posting, which has no leaf until a payer pays, its posted core
(the one value the posting proof fixes). The bound hash alone is not unique to an action:
a relayer's own join with the same context words has the same one. The paired key is, so the pool releases the fee
only when the action that carries both executes in the same transaction.

No circuit can open the keccak, so what a rule circuit may need to read is a field public input outside it, carried
by every spend statement (section 9):

- the time word `time = now + root_time * 2^64`, both below `2^64`: `now` is the proof time the keystore window
  accepts (up to 6 h back, 15 minutes ahead of the block), `root_time` the pool's stamp of the proof's root. A rule
  circuit runs under its id's proof-time window, so its `now` is never after the block, and `root_time` is a stamped
  past time (`context.nr`, `docs/design/kernel.md`). An account spend reads `now` to pick the key its keystore leaf
  makes live;
- `ks_root`, the keystore root an account spend proves its leaf under, which the pool checks with
  `requireSpendable(ks_root, now)` on every spend (a key owner's proof leaves it unconstrained);
- `hook_root`, compared by the pool against its governance-set value (0 at launch, the previous value accepted for at
  least 6 h after a change);
- on withdraw, `recipient` as `uint256(uint160(recipient))`, the same value the pool hashes into `action_params`.

The plain circuits take these words and leave them to the pool's checks; a key owner's outputs never depend on them.

## 8. Encryption

- `cek = (eph * C).x`; the note binds it through `psi = H_PSI([cek])`.
- Keystream: a Poseidon2 sponge keyed in the rate by `cek` and a public seed, with a tag in the capacity:
  `S_0 = perm([cek, seed, 0, tag])`, `S_(i+1) = perm(S_i)`, words `k_(3i+j) = S_i[j]`. Three words per permutation.
  Both tags are below `2^64` while every tagged hash IV is at least `2^64`, so no keystream block equals a hash output.
- The seed is public, so every party that holds the CEK can decrypt:
  - a minted note (every output a circuit inserts as a leaf): `seed = leaf`, `tag = ENC`;
  - a partial note, whose circuit never sees asset or value: `seed = core`, `tag = ENC_CORE`. Its core is public at
    posting and at completion.
    No cycle: the leaf commits the plaintext note, never the ciphertext.
- `ct_k = pt_k + k_k`; decryption subtracts the same word. Integrity comes from the leaf check, which recomputes
  the leaf from the decrypted plaintext. The leaf, and for a posted note its core, authenticates words 0 to 3 and
  `psi`; a core leaves asset and value open, so a row with no leaf opens only with both 0. Word 4 (`NK.x`) and the
  memo words are covered only by the event they were read from: an owner or payee checks word 4 against its own
  `NK.x` (`openNote`'s `expectNkX`), and compliance trusts the event source for them.
- A retry that repeats the ephemeral repeats the CEK, but any change to a field the leaf commits to (the amount
  included) changes the leaf and so the whole stream. The two memo words sit outside the leaf: a retry that changes
  only the memo leaks the memo difference, so the wallet treats a different memo as a different payment with a
  different first input. Within one action every output has its own `psi`, hence its own CEK (the circuits assert it).
- Partial completion: a partial note's ciphertext is made with asset and value at zero under its core seed. The
  core excludes asset and value, so the stream does not depend on them, and the cipher only adds: the pool adds
  `asset_id` to word 0 and `value` to word 1 (`NoteLib.completeCiphertextHead`) and the result is the ciphertext of
  the completed note under the same stream.
- Which seed a decryptor uses: a row with a leaf is tried under the leaf seed first. A completion emits the core of
  every leaf it completes in its event, so its row also carries the core, and the decryptor tries the core seed next.
  Compliance cannot rebuild a core (its owner word sits under the core-keyed stream), so without that event field a
  completed note opens for no one who reads events alone. A row with only a core is a posted partial note. An attempt is accepted only when the decrypted note hashes back to the row's leaf (and,
  under the core seed, to its core), so a wrong seed is refused, never parsed as a note (`openNote` in the wallet).
- What an observer learns: the `NewNote` layout is the same for a minted and a completed note. Which seed a note
  uses is visible only through what is already public: a completion names its core in public chain data.
- Every completion of one core shares its stream and `psi`: the ciphertext deltas are the public completion amounts,
  and the nullifiers differ by leaf index. Whether a core may be completed more than once is the completion
  entrypoint's rule.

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

Asset fills the low 232 bits of word 0 and value the low 128 bits of word 1, with nothing else below them; that is
what makes the completion above exact. The top bytes of word 0 are the payload version and kind: a decoder reads them
before it parses the rest.
`asset_id < 2^232`, `value < 2^128` and `parents <= 2^64` hold for every note a circuit mints (deposits take
`asset_id` from the contract; every other mint copies an input's), so the packing is injective.

`parents` values from `2^65` up are reserved for a later commitment to a list of input indexes. Word 1 holds
`parents` only below about `2^126` (value takes its low 128 bits), so such a commitment takes a new payload version:
the core keeps `parents` as a full field, so the leaf and every root stay as they are, and only the ciphertext
layout moves. A decoder refuses a reserved value and every value between `2^64` and `2^65` (`unpackHead`).

Payment outputs always carry the two memo words, zero when unused, so memo use never shows. Each memo word holds 31
bytes; byte 0 of the 62 is the memo type (0 empty, 1 UTF-8 text, 2 payment request id, others reserved). A longer
memo uses a later payload version.

Discovery:

- Payment output: `tag = V.x` of the recipient; `cek_wrap = cek + H_WRAP([(eph * V).x])`; the recipient computes
  `(v * eph_pub).x` from the transmitted `eph_pub.x`.
- Self output: `tag = eph_pub.x` from the owner's own ephemeral sequence.
- `NK.x` (word 4) is what lets compliance compute the nullifier. In a self output the circuit binds it to the
  spender's derived `NK`; in a payment output it is bound to the payee's owner hash.

### Sender record

Every action emits one 64-byte sender record, so a wallet restored from its seed alone finds whom it paid:

```
(s0, s1, _) = perm([ovk, anchor, out_leaf, OUT])
record = [s0, V_d.x + s1]      a payment: V_d.x is the payee's view key x
filler = [s0, s1]              no payee to record
data_hash = keccak256(record[0] || record[1] || rule blob)      no blob: keccak256(abi.encode(record[0], record[1]))
```

- `anchor` is the action's first input nullifier; for a deposit, its output leaf; for a posting, its posted core
  (the same key as a fee's `paired_key`, section 7). A Kage settlement carries one record per party, anchored at the
  nullifier of the note that party spends and describing its solver fee; each party signs its own in its bound hash,
  and the settlement module emits both (maker first) before the pool's rows of the settlement. `out_leaf` is the leaf of the payment output the record
  describes, otherwise the anchor's output (the deposit leaf or the posted core). A rebuilt payment to another
  payee has another leaf, so its record shares nothing with the first attempt's.
- The record rides as event data outside the proof. `data_hash` is the last word of the signed bound hash
  (section 7), so a relayer can neither strip nor swap it. The pool hashes it with `NoteLib.dataHash`, which refuses
  a half of `p` or more.
- Both halves are field elements drawn from the `ovk` stream (or a field sum with one), so without `ovk` a filler and
  a real record have the same distribution and the field never marks which wallets keep sent history.
- With `ovk`, the owner recomputes `s0` for its anchor and output: a match is its own record, and `r1 - s1` is the
  payee's `V_d.x`, or 0 for a filler (`openSenderRecord` in the wallet). No circuit computes the record.

## 9. Public statement

| circuit  | public inputs                                                                      | public outputs                                                                                                  |
| -------- | ---------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| withdraw | `bound_params_hash, time, ks_root, hook_root, C.x, C.y, recipient, withdraw_value` | `nf, root, asset_id, change_leaf, change_eph_x, change_ct[5]`                                                   |
| transfer | `bound_params_hash, time, ks_root, hook_root, C.x, C.y`                            | `nf, root, memo_leaf, memo_eph_x, memo_tag, memo_cek_wrap, memo_ct[7], change_leaf, change_eph_x, change_ct[5]` |
| join     | `bound_params_hash, time, ks_root, hook_root, C.x, C.y`                            | `nf_a, nf_b, root, out_leaf, out_eph_x, out_ct[5]`                                                              |
| split    | `bound_params_hash, time, ks_root, hook_root, C.x, C.y`                            | `nf, root, out_1_leaf, out_1_eph_x, out_1_ct[5], out_2_leaf, out_2_eph_x, out_2_ct[5]`                          |
| deposit  | `bound_params_hash, C.x, C.y`                                                      | `leaf, eph_x, value, asset_id, ct[5]`                                                                           |
| posting  | `bound_params_hash, C.x, C.y`                                                      | `core, eph_x, ct[5]`                                                                                            |

Every spend statement starts with the same six words, so a rule circuit for an action decodes the plain statement
of that action exactly. Mints (deposit, posting) carry the bound hash only: they read no root and no key time.

The contract checks the compliance key against its registry, decodes `asset_id` with `NoteLib.localToken` at
withdraw (bits 232 and up zero, kind ERC-20, chain id equal to `block.chainid`, token non-zero), recomputes `bound_params_hash`, checks the root against root history and the nullifiers against the set,
then inserts the output leaves. A Grumpkin key check on chain is the on-curve equation.

### Posting

A public payer pays into a partial note its payee proved. The payee's wallet proves a `posting` the way it proves a
deposit: the core of a note it owns (`owner` matched to its `AK` and on-curve `NK`, `parents = 0`, no rule, the
current compliance key) with asset and value at zero, and that note's compliance ciphertext under the core seed
(section 8). The proof publishes the core, `eph_x` and the five words. The pool takes the asset and value it measures
from the payer, inserts `leaf = H_LEAF([core, asset_id, value])` with `NoteLib.noteLeaf` and completes the ciphertext
with `NoteLib.completeCiphertextHead`, so the resulting note is a normal note: its leaf equals the leaf a deposit of
the same note would insert. The posting's `action_params` (section 7) binds the core, asset, minimum value, refund
address and expiry.

The payer pays in two steps, so a payment never depends on the payee being online. `payPosting(terms, value)` pulls
the value like a deposit (the asset policy, then an exact pull) and escrows it under the leaf
`H_LEAF([core, asset_id, value])`, storing the posting's `action_params` over the terms. `completePosting(terms, value,
posting)` takes the payee's posting proof over exactly those terms, closes the escrow and inserts the leaf; anyone may
submit it. `refundPosting(terms, value)` pays exactly the escrowed value back to `refund_to` once, from 144 hours
after the expiry: one whole closure episode (72 hours) plus the cooldown before the next. A leaf escrows at most once
and its escrow closes for good on completion or refund, so completion and refund exclude each other; there is no
consumed-cores set, so a front-run of 1 wei is another leaf and burns nothing. Pause classes: a payment stops under a soft pause (an entry), a completion is hatch
class (open under a soft pause, shut by a hard pause), and a refund runs under every pause; the delay keeps at least
72 hours of completion time open after the expiry wherever pause closures fall, so no run of hard pauses turns a
payment into a refund before the payee could complete. Two instant powers that restrict can leave an open escrow to
the refund, which pays the payer back: a removal of the posting verifier, and a revocation of the compliance key the
core was minted under. A relayer fee pairs with a completion by the posting's bound hash and its core.

No signature in the posting: the owner's keys are public, so anyone can prove a core for them. The payee's wallet
derives the ephemeral of every core it proves from its seed (a counter on the device's lane for a payee's posting, the
spend's `tau_int` and the core's index for an adaptor spend's; `docs/design/key-tree.md` section 6), so a seed-only
restore opens every completed core, and a payer pays only a core its payee handed it. A core a third party proved for
the payee's keys strands what is paid into it (the payee lacks its `psi`), so a payment request carries the payee's
authentication of the core and its terms before a payer completes it. A posting costs fewer gates than a deposit
(4,722 against 4,804: no leaf). A naive posting flag on the deposit circuit that runs both mint paths measured 6,649
gates and an extra public input on every deposit; a shared-path flag was not measured. The separate circuit is
chosen for its simplicity: no flag branch to get wrong.

## 10. Who can compute what

| actor            | can                                                                            | cannot                                                                                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| payer            | the payment leaf, its ciphertext and tag                                       | the payee's nullifier (needs `nk` or `c`)                                                                                                                                                                                   |
| payee            | decrypt (via `v`), check the leaf, compute the nullifier (`nk`), spend (`ask`) |                                                                                                                                                                                                                             |
| compliance       | decrypt every note (`c`), compute every nullifier (`c * NK`)                   | sign (no `ask`)                                                                                                                                                                                                             |
| delegated prover | prove a spend the owner signed                                                 | change its outputs; it learns the address's `w_d` (with `dk`, the account's `nk`), so it can link that owner's spends, and for a keystore account `acc_secret`, which with the live keystore key spends the account's notes |
| indexer          | serve rows by tag                                                              | read any field                                                                                                                                                                                                              |

## 11. Reserved for later, with no note migration

- Typed rules: `conditions_hash = H_RULE([kind, w0, ..., w7])`, the RULE tag in the capacity word and unused words
  0, so one rule has one hash (nine inputs, three permutations). Kind numbers, provisional until the first rule
  circuit ships and never reused: 1 TIMELOCK, 2 HTLC, 3 INHERIT, 4 CLAWBACK, 5 VESTING, 6 POLICY, 7 CIRCLE, 8 ESCROW,
  9 ORDER, 12 ALL_OF; 10 and 11 are held for parked kinds and named nowhere in code. `rule.nr`, `ruleHash` (wallet)
  and `NoteLib.ruleHash` compute it. The circuits assert `conditions_hash == 0` at mint and at spend, and every kind
  hashes to a non-zero slot, so a note with a rule can only appear once a circuit that enforces that kind exists;
  each circuit has a test that refuses a timelock rule on every input and output.
- Exclusion and ripening hook: every spend statement carries `hook_root` (section 7), 0 until a transition table
  exists. A later spend circuit proves membership of a public transition in that table; the leaf already carries what
  such rules read (its index, `parents`, `conditions_hash`).
