# Compliance engine: design note and measured prototype

Status: experimental design. The prototypes under `packages/circuits-experimental/compliance/` and
`packages/wallets/src/experimental/` measure the riskiest claims; production circuits and contracts are unchanged.
The design targets the version 2 note format (`docs/design/note-format-v2.md` on the v2 format branch): Grumpkin
keys, the typed rule slot `conditions_hash = H_RULE([kind, params...])` with RIPEN and EXCLUDE kinds reserved, and
v1 circuits running beside v2 in one tree. Two recommendations reopen decided records (ADR-007 in section 5,
ADR-020 for oracle-fed exclusion in section 10) and are marked for a decision before anything is built.

## 1. The rules every mechanism is judged against

1. One shared pool. Every note lives in one tree and is spent by the same circuits, whatever its tier, age or
   screening result. Anything that splits the crowd by status is out.
2. Compliance lives inside the transaction and its proof. A service may help a user (for example by signing an
   attestation), but its absence or refusal must never stop a spend, and no registry or waiting room sits between
   a user and their own notes.
3. Exits stay open. A private exit waits at most 72 hours; a public exit is always available.
4. Every historical Merkle root stays valid. No fee on shield or unshield.
5. Priorities in order: safety of funds and simplicity, then privacy, then compliance.

**The test the rulings apply (section 10).** A mechanism is in when all three hold:
(a) the transaction's own proof or the entry transaction enforces it;
(b) no party's discretion, absence or posted state can stop a spend: at most it delays a private exit inside the
72 h ceiling, or routes value to the public exit, and only for value still inside its window;
(c) the public exit stays open.
A check that acts only at entry, before funds are in the pool, meets (b) by construction. A mechanism that meets
(a) to (c) but adds a party or a registry with no effect on funds is stopped on simplicity (rule 5), not on rule 2.

## 2. What was measured

Toolchain: nargo 1.0.0, bb 5.3.0 (`bb gates -t evm`; LOG_N read from word 0 of the EVM verification key).

| circuit                                                    |  gates | LOG_N |   delta vs deposit |
| ---------------------------------------------------------- | -----: | ----: | -----------------: |
| deposit (today, reference copy)                            | 10,851 |    14 |                    |
| deposit + 1 screener, Schnorr over Grumpkin (full check)   | 13,929 |    14 |             +3,078 |
| deposit + 3 screeners, Schnorr over Grumpkin (full check)  | 17,315 |    15 |             +6,464 |
| deposit + 1 BabyJubJub Schnorr (signature only, see below) | 17,696 |    15 |             +6,845 |
| deposit + 1 secp256k1 ECDSA (signature only, see below)    | 51,854 |    16 |            +41,003 |
| exclusion check, depth 20, alone                           |  4,932 |    13 |                    |
| two exclusion checks, depth 20                             |  7,036 |    13 |   +2,104 per check |
| exclusion check, depth 32, alone                           |  5,884 |    13 | +952 over depth 20 |

The full check includes the screener-set hash, the present or absent branch per screener, the on-curve checks on
keys and nonces, the strictest-tier selection, the ripening stamp and the rule commitment with its derived blinder.
The BabyJubJub and secp256k1 rows check one signature and stamp the rule, without the set hash, the branch or the
key check, so their deltas understate how far Grumpkin leads; they are comparisons of the signature primitive, not
of the same check.

Derived: one more Grumpkin screener costs about 1,693 gates; the fixed part of the screened deposit about 1,385. An
exclusion check costs 2,104 gates inside a larger circuit at depth 20 and about 3,056 at depth 32. Withdraw today is
17,082 gates at LOG_N 15 (ceiling 32,768); one exclusion check plus opening the rule [estimate: about 2,400 gates]
keeps it at LOG_N 15 [estimate, not measured on a withdraw circuit; the v2 withdraw count is the v2 branch's to
measure].

Threshold math (TS, on BabyJubJub, the curve today's circuits use): T = C + G is an ordinary compliance key to the
circuits. A Noir test mints a deposit under T with today's `mint_deposit`, and the CEK `(eph * T).x` matches the TS
two-chamber decryption byte for byte. Each chamber's partial is 224 bytes (point plus Chaum-Pedersen proof); a
disclosure with two 3-of-5 quorums carries 6 partials, 1,344 bytes.

Gas figures marked [estimate] come from arithmetic or from an earlier bb 5.0 spike that measured one LOG_N step at
about 18 to 19k verify gas plus 384 proof bytes (about 6.1k calldata gas), and about 301 verify gas per added public
input. They are re-measured on chain before anything ships.

## 3. Layer 1: instant screening at entry, checked in the deposit proof

**Property.** A deposit carries a screened risk tier that only the depositor, the screeners and whoever may decrypt
the note learn; the chain verifies it inside the proof; one attestation covers one deposit; and a missing
attestation never refuses anyone.

**Mechanism (prototype `compliance_lib/src/screening.nr` and `screened_deposit.nr`, TS twin
`experimental/screening/attestation.ts`).**

- Screeners hold Grumpkin keys (BN254's embedded curve, so scalar multiplication is a native black box). The pool
  stores one value, the hash of the screener key set; the circuit opens it.
- The contract computes two public inputs from the token payer (`msg.sender` of the deposit, which is who the pool
  pulls tokens from): `origin = keccak256(abi.encode(ORIGIN_DOMAIN, chainid, pool, payer)) mod p` and
  `deposit_nonce = depositNonce[payer]++`. The circuit asserts `origin != 0`.
- A screener signs `m = Poseidon2(ATTEST_DOMAIN, origin, deposit_nonce, asset, value, tier, expiry, eph_pub.x)`
  with a Schnorr signature whose challenge is `Poseidon2(SCHNORR_DOMAIN, R, Y, m)`. The circuit checks
  `z*G - e*Y == R` in one two-point MSM (the prime-order verification equation of RFC 9591). The origin stops an
  attestation moving to another chain, pool or payer; the counter makes it single use, since the payer's next
  deposit runs under the next counter value (test `reject_attestation_reused_on_the_payers_next_deposit`); `eph_pub.x`
  ties it to this note's ciphertext. `expiry` is checked against the public `now`, which the contract holds inside a
  short window ending at `block.timestamp`, since `now` also dates the ripening clock.
- The tier is the strictest over the whole set; an absent attestation counts as HIGH. Withholding the strict
  screener's attestation therefore cannot lower the tier, and nobody is refused for lacking one.
- The tier leaves the circuit only as the ripening rule `H(RULE_DOMAIN, ripe_epoch, origin, blinder)` with
  `blinder = H(RULE_BLINDER_DOMAIN, psi)`, constrained in the circuit. Under version 2 this is
  `H_RULE([RIPEN, ripe_epoch, origin, blinder])` in `conditions_hash` (the RIPEN kind number is the v2 format's to
  assign), so the chain sees one leaf and nothing else. The wallet recovers the preimage from its seed: psi from the
  CEK gives the blinder, the public deposit names the payer and so the origin, and the public `now` plus at most three
  windows gives `ripe_epoch` (it tries each against the rule hash in the ciphertext). The blinder keeps the rule hash
  hiding wherever it is shown alone, for example in a later rule-table proof.
- Sanctions refusal stays the single refusal: the deposit transaction reads an on-chain sanctions oracle for the
  payer and reverts on a listed payer, before any funds are in the pool.

**Who learns what.** User: its own tier. Screener: the tier it signed, so the deposit's ripe time (see the split
below). Relayer and Raven: nothing beyond the public deposit. Whoever can decrypt the note (both compliance chambers
together under layer 4): the rule, so the tier and origin. Chain observer: that a deposit happened, never the tier
(every deposit carries the same public inputs). Attacker: cannot reuse, replay or forge an attestation (tests
`reject_attestation_reused_on_the_payers_next_deposit`, `reject_attestation_on_the_next_deposit_nonce`,
`reject_attestation_replayed_on_another_eph`, `reject_attestation_from_another_origin`,
`reject_tier_lowered_after_signing`, `reject_swapped_signatures`, `reject_signed_tier_out_of_range`).

**The screeners' view splits the crowd by tier.** A screener knows every deposit's ripe time. For a private exit at
root epoch E it can drop the deposits not yet ripe at E from the candidate set, so if most deposits are HIGH, a fast
exit hides among the LOW minority only. The chain and other users see no split; the screeners (and anyone they
share with) do. Wallets ripening at a random delay blur it; a uniform minimum delay for every tier would remove it at
the cost of LOW instant exits. This is a cost against rule 1 that the ruling in section 10 weighs.

**Cost.** One Grumpkin screener: +3,078 gates, deposit stays at LOG_N 14, so verify gas moves only by the four added
public inputs (screener set, origin, deposit nonce, now: about 1.2k verify gas and 128 calldata bytes [estimate])
plus the contract checks (one SLOAD for the set, one keccak, one oracle staticcall: about 8 to 10k gas [estimate])
and the counter SSTORE (about 22k gas on a payer's first deposit, about 5k after [estimate]). Three independent
screeners: LOG_N 15, about +24k gas per deposit [estimate].

**Recommendation.** Several screeners sign as one FROST group on Grumpkin (n of n for the LOW and MEDIUM tiers).
A FROST signature is an ordinary Schnorr signature, so the circuit checks one signature whatever the group size and
deposit stays at LOG_N 14. Every screener must co-sign a tier, so the group tier is the strictest view: the property
of the three-signature form at 48% of its gates (+3,078 against +6,464). A screener that is offline drops deposits to
HIGH, which delays a private exit and never refuses entry. Screener keys on Grumpkin are independent of the note
curve decision.

**Simplicity baseline (row 417's minimal screener).** One attestation valid 5 minutes, checked by the contract with
`ecrecover` (about 3k gas, 65 bytes, no circuit change) is simpler, but the tier it carries is public on the deposit,
which splits the crowd on chain (rule 1). It fits only as a pass or fail gate, and a fail gate is a refusal outside
sanctions. The in-proof form costs 3,078 gates to keep the tier private.

**What breaks.** A lax or colluding screener set signs LOW for dirty funds (the bound is the set's honesty; the
in-proof form adds nothing there). Per-screener exposure caps need public tiers, so with private tiers they become an
off-chain screener duty. The screener sees the payer's address and amount, as it does today.

## 4. Every way value enters the pool

Screening at deposit alone would leave side doors. Each entry path is ruled here (code: `DarkPool.sol` deposit pulls
from `msg.sender`; `publicTransfer` also pulls from `msg.sender` and its memo stores no payer; `publicClaim` mints a
self note from a memo; `BundleExecutor` may call `deposit` and `publicTransfer` inside a pull).

| path                                      | rule once ripening is on                                                                                                                                                                                                                                                                                                                                                                    | cost [estimate]                                   |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| v2 deposit                                | screened as in section 3                                                                                                                                                                                                                                                                                                                                                                    | section 3                                         |
| `publicTransfer` then `publicClaim`       | `publicTransfer` reads the sanctions oracle for the payer and stores the payer's origin with the memo; the claim circuit stamps the rule with that origin and the HIGH window from the claim's `now`, or a lower tier under an attestation bound to that origin and the payer's counter, exactly as at deposit                                                                              | one SSTORE and one staticcall; claim +3,078 gates |
| `BundleExecutor` re-entry inside a pull   | the contract passes a public entry kind; for an executor deposit or claim inside an active pull the circuit stamps window 0. This is sound only because the executor holds nothing during a pull but the output of the withdraw that started it, and that withdraw is a private exit that already proved its input ripe and not excluded. Outside a pull, the executor is an ordinary payer | one public input, a select                        |
| v1 deposit and v1 claim beside v2         | turned off when ripening turns on, since v1 circuits carry no rule; v1 notes already in the tree stay spendable (rule 4) and count as ripe                                                                                                                                                                                                                                                  | none                                              |
| v1 to v2 paired migration                 | the v2 note is born ripe: its v1 input was deposited before ripening existed                                                                                                                                                                                                                                                                                                                | the same entry-kind input                         |
| Kage settlement and other in-pool actions | no new value enters; legs take ripe inputs only, and self outputs follow section 5's constraints                                                                                                                                                                                                                                                                                            | none                                              |

Without the `publicTransfer` rule a not-yet-listed payer could skip screening, the oracle refusal and the origin
stamp through a public memo, and the glass exit would have no payer to route to. Without the entry kind every swap
return would wait 72 h.

## 5. Layer 2: risk-scored timing

**Property.** Riskier value waits longer before it can leave privately or be paid on, with no review queue and no
refusal.

**Mechanism.** The tier maps to a window: LOW 0, MEDIUM 24 h, HIGH 72 h (`ripe_epoch = now / 1 h + window`). The
72 h ceiling is the exit rule, so no private exit ever waits longer. A note is ripe once `ripe_epoch <= epoch(root)`
for the root its proof uses; a root's epoch comes from its on-chain stamp, which keeps the prover's clock out of the
proof. The lazy-checkpoint branch adds exactly this: `rootStamps` with a 1 h `ROOT_EPOCH` and a permissionless
`checkpoint()`, so in a quiet pool anyone (a relayer, a keeper) can stamp a fresh root and a HIGH note ripens on time
without its owner moving it first.

**Spend-output constraints.** These are the acceptance criteria for the spend circuits that enforce RIPEN; each
gets a planted-failure test when those circuits are built.

1. Every input with a RIPEN rule opens it under the leaf (the preimage is witness data checked against
   `conditions_hash`).
2. A private exit (withdraw, a payment output, a Kage leg) requires every input ripe and not excluded (section 6).
3. A payment output to another key carries `conditions_hash = 0`. The payee therefore receives only ripe value,
   never an origin, and cannot be poisoned: a payer cannot write a far-future ripe epoch or a flagged origin into
   someone else's note. It also means the payee learns nothing of the payer's tier or deposit hour.
4. A self output (change, split) of an unripe input carries the same origin and the latest `ripe_epoch` of its
   unripe inputs, with a fresh blinder; a self output of ripe inputs only carries `conditions_hash = 0`. A self move
   therefore can neither reset the window nor drop the origin.
5. A join of two unripe inputs requires one origin; a join of one ripe and one unripe input carries the unripe
   input's rule.
6. A deposit or claim to another person's key (`mint_deposit` accepts any non-zero owner, and nothing links an
   Ethereum payer to a Grumpkin key) is a gift of unripe value. The holder sees the rule, waits out the window to
   spend privately, and if the origin is flagged in the window, the glass exit pays the payer, not the holder.
   Wallets show such a note as unripe until its epoch and never treat it as a settled payment.

**Two adopted directions changed to fit the rules.** "Short review for medium risk" becomes a timer inside the
proof, since a review queue is a waiting room. "High risk refused" becomes the longest window, since only sanctions
refuse.

**Who learns what.** A payee learns nothing (constraint 3). The owner waits up to 72 h. A watcher sees an exit and
could time it against public deposits; wallets ripen at a random delay to blur that. Screeners: see section 3.

**Cost.** Opening the rule is one Poseidon2 permutation plus a u64 comparison per input, and carrying it into a
self output is one more hash [estimate: under 400 gates per input]. No contract gas beyond root stamps, which the
lazy-checkpoint branch already writes.

**Recommendation.** Stamp the rule at deposit only from the release that ships spend circuits enforcing RIPEN. The
v2 circuits assert `conditions_hash == 0` at mint and at spend, so a note stamped earlier could not be spent until
such a circuit existed. Notes minted before the switch carry no rule and count as ripe, which needs no migration.
The switch is a community decision.

## 6. Layer 3: retroactive exclusion

**Property.** A deposit whose payer is flagged while the deposit is still unripe loses its private exit; its value
leaves only publicly, to its payer. A flag that lands after a note ripened never reaches it.

**Mechanism (prototype `compliance_lib/src/exclusion.nr`, TS twin `experimental/exclusion/indexedTree.ts`).**

- The origin is per payer address and is fixed by the contract at entry (section 3), so a depositor cannot pick an
  origin no flag would ever match; the rule binds it (tests `kat_rule_blinder_and_commitment_match_ts` and
  `kat_screened_deposit_keeps_the_deposit_outputs` pin it, and a planted failure that drops it from the rule turns
  both red).
- Flagged origins live in a separate fixed-depth indexed Merkle tree: leaves `(value, next_value, flag_epoch)` form a
  sorted linked list, and the contract stamps `flag_epoch` with the insert's own epoch. An exit passes iff the origin
  is absent (a leaf brackets it) or listed with `flag_epoch > ripe_epoch`. The check opens one leaf whichever case
  holds, with full-field comparisons, a domain-tagged leaf hash and each node hashed with its height,
  `Poseidon2(left, right, h)`, so leaves and nodes cannot be confused and the depth is fixed by the array length (the
  path index is range-checked to the depth). These are the three checks the Sealance freeze-list audit asked for. A
  list whose epochs are all 0 is plain non-membership, which is what clean-funds proofs use (section 9).
- The bound: a flag reaches a note only while `ripe_epoch >= flag_epoch`, so at most 72 h after a HIGH deposit,
  24 h after a MEDIUM one, and only within the deposit hour for LOW. The contract accepts any exclusion root that was
  current within the last hour, so a busy flagger cannot grief in-flight proofs, and the last root stays valid if
  flaggers go quiet. The price of that hour: a flag is certain to bind only if it lands at least an hour before the
  note's ripe epoch.
- Inserting is objective: anyone may insert the origin of an address that the on-chain sanctions oracle lists; the
  contract computes the origin from the address and stamps the epoch itself, so neither can be chosen by the
  inserter. The root depends on insertion order (a TS test shows it), so insertion runs on chain or under an
  insertion proof. A posted root is stopped: its values and epochs would be unchecked, and a poster could stamp
  epoch 0 and remove every note's private exit for good.
- The tree is append-only. A delisted address's entry stays, and binds nothing new, since every note it bound was
  inside its window at the flag and already had the glass exit.

Tests: `accept_value_flagged_after_it_ripened`, `reject_value_flagged_in_its_ripe_epoch`,
`reject_value_flagged_while_unripe`, `reject_value_on_an_epoch_zero_list_whatever_its_ripe_epoch`,
`reject_listed_value_with_a_forged_later_epoch`, plus the bracket, root, index and depth cases, in Noir and TS.

**Who learns what.** The exit proof reveals nothing about the origin. The tree is public (flagged origins are hashes
of public deposit payers). A flagged payer learns it from the public list.

**Cost.** 2,104 gates per check at depth 20 (one million flags), about 3,056 at depth 32; the epoch costs 94 gates
over a plain bracket. On-chain insertion is two leaf updates, about 40 Poseidon2 hashes at depth 20, about 0.8M gas per
flag [estimate from on-chain Poseidon2 at about 20k gas]; an insertion proof is the cheaper path if flags become
frequent.

**Conflict with ADR-007.** ADR-007 and the build list's Not-doing table reject in-note origin labels and the
labelled-origin ragequit for four reasons. The window-bounded single origin answers them as follows.

- Leak to payees: payments carry no rule (constraint 3), so a payee never sees an origin. Answered.
- Leak to solvers: Kage legs take ripe inputs and settle into self notes, so a solver sees no rule. Answered.
- Merge cap: inside the window a join needs one origin, so a user cannot merge unripe deposits from two payers until
  both ripen. Remains, bounded to 72 h.
- Swaps and profit: unripe value cannot swap (a swap starts with a private exit), and no label survives a payment or
  a swap, so profit is never labelled. Answered by waiting for ripeness.

The form is narrower than what ADR-007 rejected, but it is still an in-note origin, so building it needs Jay to
reopen ADR-007. Until then the recommendation is only to keep the RIPEN rule's origin word in the reserved kind.

**Lineage study (PP2-style capped origins).** One origin per unripe note is enough because unripe value never
changes hands (constraint 3). A cap of k origins per note would cost k checks per input (about 2.1k gates each), leak
the origin count to anyone who receives the note, and cap merges for good. Recommendation: one origin, window only.

**Appeal path.** A flag binds at most a note's window and the value always leaves publicly to its payer, so the
appeal is a human process on the public record outside the protocol; the contract needs only the append-only tree.

**Dust guard.** With ripe-only payments an incoming payment is always ripe and ruleless, so dust poisoning has
nothing to carry. The wallet-side guard (never auto-merge notes the wallet did not create) belongs to the wallet
privacy branch, which owns that row.

**Recommendation.** Reserve the hook in version 2: the origin word in the RIPEN rule and an exclusion-root input in
the spend circuits that enforce it. Keep it switched off at launch, and turn it on only after the ADR-007 and ADR-020
decisions.

## 7. Layer 4: threshold disclosure

**Property.** No single body can open a note. Court-ordered disclosure needs two independent chambers, and only the
requester reads what is disclosed.

**Mechanism (prototype `experimental/compliance/twoChamber.ts`, Noir parity test `two_chamber.nr`).**

- Two chambers: the compliance committee holds C, the guardian chamber holds G, each as a 3 of 5 Shamir sharing from
  a Feldman DKG. The pool stores `T = C + G`; every circuit takes T where it takes C today, so the two-chamber key
  needs no circuit change (measured on today's format: a deposit minted under T passes today's circuit code, and a
  note bound to C alone fails it).
- Admission: a chamber key is accepted only as the sum of its members' DKG constant terms, each carrying a Schnorr
  proof of knowledge bound to the member id and to a context that names the chamber and the key epoch (the FROST key
  generation proof of Komlo and Goldberg, eprint 2020/852, which is today's DKG proof with a chamber context). A rogue
  term `X - (others + G)` fails because nobody knows its logarithm; a proof made for the other chamber, another
  epoch or another member fails; a forged proof fails. `C = G` and `C = -G` are refused outright. What arithmetic
  cannot see is any other relation, for example `C = 2G`: the chambers stay independent only if their member sets do,
  which the transcript records by member id and governance must keep disjoint.
- Disclosure: each member computes `D_i = s_i * P` with a Chaum-Pedersen proof against its public verification share;
  each chamber combines its quorum by Lagrange in the exponent; the two results add to `(c + g) * P`. A short guardian
  quorum stops the decryption whatever the committee does (test), and one chamber's full quorum alone gives a wrong
  key (test).
- Partials stay private: combining needs no secret, so anyone holding the partials holds the answer. Members encrypt
  each partial to the requester's key, and the chain records only the order hash, the partial type and a commitment to
  the encrypted partials. The requester checks the proofs off chain against the public verification shares.
- Membership change keeps the secret: each old quorum member deals `lambda_i * s_i` to the new members under Feldman
  commitments, and commitment 0 must equal `lambda_i * V_i`, so no dealer can change the secret (verifiable secret
  redistribution, Desmedt and Jajodia 1997; Wong, Wang and Wing 2002). Measured: 3 of 5 redistributed to 4 of 7 keeps
  C and decrypts the same CEK; a dealer that shifts its share, a tampered sub-share and a withheld sub-share are each
  caught; old and new epoch shares mixed in one quorum give a wrong key; a dealing posted by someone outside the old
  quorum moves no share and no public verification share.
- Graduated custody: yearly epoch keys (T rotates for new notes); old epochs are redistributed to a cold vault with a
  higher threshold using the same redistribution; members prove possession on a schedule with the same bound proof.
- Court-order commitment: before any partial, the order hash and its partial type go on chain as an event, and the
  partial commitment references it, so every disclosure has a public timestamped cause.

**What a partial discloses under version 2.** The v2 compliance key plays two roles: the CEK is `(eph * C).x` and the
nullifier takes `(nk * C_mint).x`, which compliance computes as `(c * NK).x` from the `NK.x` word every ciphertext
carries. Under T = C + G both roles take T, so there are two partial types.

| partial on      | gives                       | discloses                                                                                                 |
| --------------- | --------------------------- | --------------------------------------------------------------------------------------------------------- |
| a note's eph    | that note's CEK             | that note's plaintext (owner hash, value, asset, parents, rule with tier and origin) and its psi          |
| an owner's `NK` | `(t * NK).x` for that epoch | the nullifier of every note that owner holds under that key epoch, so every spend of that owner is linked |

There is no per-note spend disclosure: whether one note was spent needs the `NK` partial, and that links the owner's
whole spend set for the epoch. Orders must name the partial type, and the event records it.

**Curve.** The prototype runs on BabyJubJub, the curve of today's notes. Shamir sharing, Lagrange in the exponent,
Feldman commitments, Chaum-Pedersen and the proofs of knowledge are the same on any prime-order group, and Grumpkin
has cofactor 1, so the subgroup checks become on-curve checks; the vectors do not carry over byte for byte, and a
Grumpkin port with vectors against the v2 key is a next milestone. v1 notes keep the BabyJubJub key; T applies to the
v2 Grumpkin key from its first epoch, and to v1 only through a key rotation.

**Who learns what.** One chamber alone: nothing. Both chambers: what the order's partial type gives (table above).
The requester: the same, and nobody else. The public: that an order of a given type exists, when, and that partials
were delivered. Users: nothing changes in their flow.

**Cost.** 0 circuit gates. One stored point. A disclosure posts the order hash and one commitment [estimate: under
10k gas]; the encrypted partials travel off chain or as calldata the requester alone can read.

**Recommendation.** Adopt T = C + G when the v2 compliance key is set, with transcript admission, redistribution and
scheduled possession proofs in the chamber tooling, and the order commitment in the compliance key branch's
disclosure log rather than a second contract. The two chambers read; they sit off every spend path, so they meet
rule 2.

## 8. Glass exit (public ragequit)

**Property.** Value that cannot pass the clean exit check, or whose owner prefers it, can always leave, in the open.

**Mechanism.** A mode of the exit hatch built on the withdraw circuit (withdraw stays its own circuit): it proves
ownership, inclusion and the nullifier, skips the exclusion and ripening checks, and reveals the note's origin with
the payout. Value still inside its window (flagged or not) pays only its payer: the exit names the payer's address,
the contract recomputes the origin from it and compares, and the payout goes to a pull ledger the payer claims (a
contract recipient or a Safe claims the same way). This is PP2's ragequit rule, and it keeps the window meaningful:
without it a fresh deposit could leave publicly to a new address before its flag lands. Ripe value has no reason to
use the glass exit, and may leave to any address if it does. It stays open under soft pause, lapses with the 72 h hard
pause like every exit, follows the hatch's outflow cap, and charges no fee.

**Who learns what.** Everyone learns the origin and payout of that one note; nothing else.

**Cost.** About the size of withdraw without the change output [estimate: 13 to 15k gates, LOG_N 14]. Measuring it
is the next milestone after the version 2 note format settles.

**Recommendation.** Adopt. It is what lets layers 2 and 3 exist without freezing anyone's funds.

## 9. Clean-funds proofs

**Property.** A user proves to a counterparty or auditor that its funds did not come from a listed set.

**Mechanism.** The same gadget against any list the user's wallet picks (association sets from several providers),
stamped epoch 0 so it is plain non-membership: for unripe value, the note's origin is absent from the list; for ripe
value, it ripened unflagged by construction. The proof is voluntary and verified by whoever asked; the pool needs no
change.

**Cost.** About 2,104 gates per list at depth 20 inside the proof.

**Recommendation.** Adopt as a wallet feature on top of the gadget.

## 10. Rulings against the rules

Each row applies the test in section 1.

| mechanism                                                          | ruling                                  | reason                                                                                                                                                                    |
| ------------------------------------------------------------------ | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Screener attestations checked in the deposit proof                 | in                                      | (a) in the proof; (b) a screener's absence or discretion only sets a window within 72 h; cost: screeners see the tier split (section 3)                                   |
| Sanctions oracle refusal at entry, including `publicTransfer`      | in                                      | acts only at entry, before funds are in the pool                                                                                                                          |
| Risk-scored windows, capped at 72 h, HIGH when unattested          | in, check switched off at launch        | a timer in the proof that no party holds; meets (b) and the exit rule                                                                                                     |
| Short human review for medium risk                                 | stopped                                 | a person's discretion decides when value moves, with no ceiling in the mechanism: a waiting room (rule 2)                                                                 |
| Refusing high-risk depositors                                      | stopped                                 | a refusal outside sanctions; HIGH gets the longest window instead                                                                                                         |
| Exclusion tree with oracle-checked, epoch-stamped inserts          | hook reserved, off; needs Jay (ADR-020) | meets (a) to (c): reach bounded to the window, routes to the glass exit, never freezes; but the oracle is a registry in the spend path, which ADR-020 names without bound |
| Screener-posted exclusion roots                                    | stopped                                 | fails (b): unchecked values and epochs let a poster remove private exits beyond any window                                                                                |
| One origin per unripe note (RIPEN rule origin word)                | reserved; needs Jay (ADR-007)           | answers three of ADR-007's four reasons and bounds the fourth (merge cap) to 72 h                                                                                         |
| Two chambers T = C + G, transcript admission, redistribution       | in                                      | read only, off every spend path                                                                                                                                           |
| Committee node (Kagi) running the chamber tooling                  | in, at most one share per node          | off the spend path; a node that held a quorum would be a single body that can open notes                                                                                  |
| Court-order commitment before partials, partials to requester only | in                                      | a public event off the spend path; partials never public                                                                                                                  |
| Committee tracing over the trace graph, oracle price band on swaps | stopped                                 | fails (b): a decrypting service's discretion decides exclusion, and a live price oracle can stop a swap                                                                   |
| Per-asset issuer freeze module in the circuit                      | stopped                                 | fails (b): a registry that can stop a spend inside the pool with no window; issuers keep their token-level freeze                                                         |
| Bonded screeners as an on-chain registry                           | stopped on simplicity                   | meets (b) but adds a registry with no effect on funds; bonds stay an off-chain agreement                                                                                  |
| Budgeted sealed class                                              | deferred with the compliance key branch | depends on its identity escrow (row 352); risk to watch: a visible seal entrypoint splits the crowd unless sealed notes stay indistinguishable                            |
| Glass exit, unripe value to its payer                              | in                                      | the release valve for every other layer                                                                                                                                   |
| Clean-funds proofs                                                 | in, wallet side                         | voluntary, inside a proof                                                                                                                                                 |

## 11. Conflicts and dependencies

- ADR-007 (in-note origin labels rejected): the RIPEN origin word reopens it in a narrow form (section 6). Needs Jay.
- ADR-020 (no registry in the spend path): oracle-fed exclusion keeps a registry there, bounded to the window.
  Needs Jay.
- Note format version 2: the RIPEN kind and its number, the origin word and the exclusion-root input belong to the v2
  format branch, which today asserts `conditions_hash == 0` everywhere and reserves `rule_table_root` for rule tables
  of public transitions; the exclusion root here is a separate input, to reconcile there. The two-chamber key applies
  to the v2 Grumpkin key (section 7).
- Root stamps: ripening reads a root's stamp. The lazy-checkpoint branch's `rootStamps`, 1 h `ROOT_EPOCH` and
  permissionless `checkpoint()` are what this design assumes; the epoch unit here (3,600 s) must stay equal to it.
- Exit hatch branch: the glass exit is a hatch mode and inherits its pause rules and outflow cap.
- Compliance key branch: it adds a disclosure log (commit and reveal) and a compliance ceremony; the court-order
  commitment, partial commitments and chamber admission should land there, not in a second contract.
- Wallet privacy branch: it owns the dust guard (row 409); section 6's paragraph is design input to it.
- Deposit public inputs grow by four (screener set, origin, deposit nonce, now), plus the entry kind; deposit and claim
  verifiers and the contract change together.
- Test-count pin: `[wallets]` moves to 445 here (417 + 28); the v2 format, lazy-checkpoint and compliance key branches
  each move the same line from 417, so a merge takes 417 plus every branch's delta and is re-measured.

## 12. Next milestones

1. Real gas on a local chain for the screened deposit (one FROST group signature) against today's deposit, including
   the counter SSTORE and the oracle staticcall.
2. The spend circuits that enforce RIPEN, with section 5's constraints as planted-failure tests.
3. The glass exit circuit on the version 2 note, with gates and gas.
4. A Grumpkin port of the two-chamber tooling with vectors against the v2 compliance key, and the encrypted partial
   delivery.
5. An insertion proof for the exclusion tree, against on-chain insertion gas.
