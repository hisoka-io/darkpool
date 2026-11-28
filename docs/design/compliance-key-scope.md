# What the compliance key opens

This note records what the compliance key `C = c*G` (BabyJubJub, `G` = Base8) opens at the current note format,
and the format options for scoping it at the next note-format version. It changes no code.

## How a note binds to C

Every minted note derives its content key by ECDH with the compliance key current at mint time:

| Step             | Formula                                                    | Source                                                                                                          |
| ---------------- | ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| content key      | `CEK = (eph * C).x`                                        | `packages/circuits/shared/src/common/kem.nr` (`derive_cek`), `packages/wallets/src/crypto/kem.ts` (`deriveCek`) |
| spend marker     | `psi = Poseidon2(CEK, PSI_DOMAIN)`                         | `packages/circuits/shared/src/common/note_nullifier.nr` (`psi`)                                                 |
| nullifier        | `nf = Poseidon2(psi, leaf_index)`                          | `note_nullifier.nr` (`nullifier`)                                                                               |
| ciphertext       | Poseidon2 stream over the 7 transmitted fields under `CEK` | `packages/circuits/shared/src/mint.nr` (`mint_common`), `packages/wallets/src/crypto/dem.ts`                    |
| recipient access | `cek_wrap = CEK + Poseidon2((eph * view_pub).x)`           | `kem.nr` (`wrap_cek`)                                                                                           |

`eph_pub.x` and the ciphertext ride in the `NewNote` / `NewPrivateMemo` events. The leaf commits the 8 plaintext
fields, so the cipher can change at a format version while existing leaves stay valid.

## What c opens today

Whoever can compute `c * eph_pub` for a note (the full committee key, or a quorum of shares through
Chaum-Pedersen-checked partial decryptions) gets that note's `CEK`, and from it:

- the 7 transmitted fields: `noteVersion`, `assetId`, `noteType`, `conditionsHash`, `value`, `owner`, `parents`;
- `psi` and the nullifier, so the note links to the transaction that later spends it;
- through `parents`, the leaf indexes the note was made from, so the graph can be walked backward and, through the
  nullifier, forward.

This holds for every note type (deposit, self, change, incoming memo, multisig), since `CEK` is derived the same way
for all of them and the recipient wrap sits on top. Self notes share one `owner` value per wallet, so opened notes
also group by wallet.

Spend authority stays with the owner: spending proves the BabyJubJub scalar behind `owner` in-circuit, and `c`
plays no part in that proof.

## What the key lifecycle already bounds

- **Threshold.** The key comes from a t-of-n DKG ceremony (`packages/wallets/src/threshold/ceremony.ts`,
  `scripts/compliance-ceremony.ts`); decryption of one note takes `t` partials, each checked against its member's
  verification key. Any `t` members together can rebuild `c`, so "one note at a time" is a committee policy, which
  the disclosure log contract (`contracts/compliance/DisclosureLog.sol`) can make visible, and the cryptography
  enforces the quorum. A revealed log entry publishes the partials, so every chain reader can then open the named
  notes; whether the log ships in the deployment is an open decision.
- **Rotation.** `rotateComplianceKey` sets the key for new notes. Notes minted under an earlier key stay openable by
  that key's committee, since their ciphertexts are permanent event data. The previous key stays accepted for
  `COMPLIANCE_KEY_OVERLAP` so wallets that have not adopted the new key can still mint and exit;
  `revokePreviousComplianceKey` ends that overlap at once (a compromised previous key, or to replace a bad new key).
  The key rides in each transaction's public inputs, so during an overlap the key a transaction uses shows whether
  its wallet has adopted the rotation; the overlap is kept to the length the exit guarantee needs.

## Format options for the next note version

| Option                                                                                                                               | What C opens afterwards                                                                                                  | Format change                                                                   | Cost and notes                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. Keep                                                                                                                              | content and nullifier of every note                                                                                      | none                                                                            | simplest; scope rests on committee policy and the disclosure log                                                                                                                                                    |
| B. Nullifier through an owner key: `nf = Poseidon2(NF_DOMAIN, (nk * C_mint).x, psi, leaf_index)`, `NK = nk*G` committed in the owner | content of every note; the nullifier of a note only through a second, separate `c * NK` partial decryption for that note | one public `NK.x` word per output; every spend circuit; the Nox fee `paymentId` | removes the payer's ability to compute the payee's nullifier; content disclosure and spend linking become two distinct, separately logged requests; one extra in-circuit BabyJubJub scalar multiplication per input |
| C. Header and body under two keys                                                                                                    | a compliance header (`assetId`, `value`, `owner`); the rest only to the recipient                                        | a second key derivation and a split ciphertext                                  | narrows what one disclosure shows, and backward tracing through `parents` then needs the recipient's cooperation, which weakens the main compliance use; needs a design pass before it is costed                    |
| D. Scheduled rotation (epoch keys)                                                                                                   | as A or B, per epoch                                                                                                     | none                                                                            | bounds the reach of one epoch's shares to that epoch's notes; pairs with the wallet pin on rotations                                                                                                                |
| E. Two-chamber key `T = C_1 + C_2`                                                                                                   | as A or B, with two committees required                                                                                  | none (T is one point in the same public input)                                  | a key-generation change: both chambers run a ceremony and the deploy publishes `T`; per-note access then needs both                                                                                                 |

## Recommendation for the format version

Take B at the next note version, together with the nullifier direction it shares: it is the only option that
changes what a single disclosure reveals (content without spend linking), at one scalar multiplication per input.
D and E need no format change and can follow the key lifecycle work on their own schedule. C should wait for a
design that keeps backward tracing available to a quorum.
