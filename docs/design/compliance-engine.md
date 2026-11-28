# Compliance engine: design note and measured prototype

Status: experimental design. The prototypes under `packages/circuits-experimental/compliance/` and
`packages/wallets/src/experimental/` measure the riskiest claims; production circuits and contracts are unchanged.

## 1. The rules every mechanism is judged against

1. One shared pool. Every note lives in one tree and is spent by the same circuits, whatever its tier, age or
   screening result. Anything that splits the crowd by status is out.
2. Compliance lives inside the transaction and its proof. A service may help a user (for example by signing an
   attestation), but its absence or refusal must never stop a spend, and no registry or waiting room sits between
   a user and their own notes.
3. Exits stay open. A private exit waits at most 72 hours; a public exit is always available.
4. Every historical Merkle root stays valid. No fee on shield or unshield.
5. Priorities in order: safety of funds and simplicity, then privacy, then compliance.

A mechanism that cannot meet these rules is stopped, and section 9 says which ones and why.

## 2. What was measured

Toolchain: nargo 1.0.0, bb 5.3.0 (`bb gates -t evm`; LOG_N read from word 0 of the EVM verification key).

| circuit                                                                |  gates | LOG_N |   delta vs deposit |
| ---------------------------------------------------------------------- | -----: | ----: | -----------------: |
| deposit (today, reference copy)                                        | 10,851 |    14 |                    |
| deposit + 1 screener, Schnorr over Grumpkin                            | 13,851 |    14 |             +3,000 |
| deposit + 3 screeners, Schnorr over Grumpkin                           | 17,236 |    15 |             +6,385 |
| deposit + 1 screener, Schnorr over BabyJubJub (today's FROST verifier) | 17,618 |    15 |             +6,767 |
| deposit + 1 screener, secp256k1 ECDSA (std black box)                  | 51,776 |    16 |            +40,925 |
| exclusion non-membership, depth 20, alone                              |  4,790 |    13 |                    |
| two non-membership proofs, depth 20                                    |  6,800 |    13 |   +2,010 per proof |
| exclusion non-membership, depth 32, alone                              |  5,742 |    13 | +952 over depth 20 |

Derived: one more Grumpkin screener costs about 1,690 gates (signature, message hash, on-curve checks); the fixed
part of the screened deposit (screener-set hash, rule commitment, ripening epoch, expiry checks) about 1,310.
A depth-20 non-membership proof costs 2,010 gates inside a larger circuit, a depth-32 proof about 2,960.
Withdraw today is 17,082 gates at LOG_N 15 (ceiling 32,768), so one exclusion check keeps it at LOG_N 15.

Threshold math (TS, on the BabyJubJub curve the circuits use): T = C + G is an ordinary compliance key to the
circuits. A Noir test mints a deposit under T with today's `mint_deposit`, and the CEK `(eph * T).x` matches the TS
two-chamber decryption byte for byte. Each chamber's partial is 224 bytes (point plus Chaum-Pedersen proof); a
disclosure with two 3-of-5 quorums posts 6 partials, 1,344 bytes.

Gas figures below marked [estimate] come from arithmetic or from an earlier bb 5.0 spike that measured one LOG_N
step at about 18 to 19k verify gas plus 384 proof bytes (about 6.1k calldata gas), and about 301 verify gas per
added public input. They are re-measured on chain before anything ships.

## 3. Layer 1: instant screening at entry, checked in the deposit proof

**Property.** A deposit carries a screened risk tier that nobody but the depositor and the screeners learn, the
chain verifies it inside the proof, and a missing attestation never refuses anyone.

**Mechanism (prototype `compliance_lib/src/screening.nr`, TS twin `experimental/screening/attestation.ts`).**

- Screeners hold Grumpkin keys (BN254's embedded curve, so scalar multiplication is a native black box). The pool
  stores one value, the hash of the screener key set; the circuit opens it.
- A screener signs `m = Poseidon2(ATTEST_DOMAIN, context, asset, value, tier, expiry, eph_pub.x)` with a Schnorr
  signature whose challenge is `Poseidon2(SCHNORR_DOMAIN, R, Y, m)`. The circuit checks `z*G - e*Y == R` in one
  two-point MSM.
- `context = keccak256(chainid, pool, depositor) mod p` is recomputed by the contract, so an attestation cannot
  move to another chain, pool or depositor. `eph_pub.x` is the deposit's own ephemeral key, so an attestation is
  single use with no nonce storage. `expiry` is checked against the public `now`. The contract must hold `now`
  inside a short window ending at `block.timestamp`: `now` also dates the ripening clock, so a prover that chose an
  old `now` would ripen early.
- The tier is the strictest over the whole set; an absent attestation counts as HIGH. Withholding the strict
  screener's attestation therefore cannot lower the tier, and nobody is refused for lacking one.
- The tier and its ripening epoch leave the circuit only inside a hiding commitment
  `Poseidon2(RULE_DOMAIN, tier, ripe_epoch, blinder)`. Under the version 2 note format this commitment fills the
  note's conditions slot, so the chain sees one leaf and nothing else. The preimage travels in the note
  ciphertext and the blinder derives from the CEK (as `psi` does), so the wallet seed alone recovers it.
- Sanctions refusal stays the single refusal: the deposit transaction reads an on-chain sanctions oracle for the
  payer and reverts on a listed payer. That check sits at entry, before any funds are in the pool.

**Who learns what.** User: its own tier. Screener: the deposit it signed (deposits are public anyway). Relayer and
Raven: nothing beyond the public deposit. Compliance: the tier, through the note it can decrypt. Chain observer:
that a screened deposit happened, never the tier (every deposit carries the same public inputs). Attacker: cannot
reuse, replay or forge an attestation (tests `reject_attestation_replayed_on_another_eph`,
`reject_attestation_from_another_depositor_context`, `reject_tier_lowered_after_signing`, `reject_swapped_signatures`).

**Cost.** One Grumpkin screener: +3,000 gates, deposit stays at LOG_N 14, so verify gas moves only by the added
public inputs (screener set, context, now: about 0.9k verify gas and 96 calldata bytes [estimate]) plus the
contract checks (one SLOAD, one keccak, one oracle staticcall: about 8 to 10k gas [estimate]). Three independent
screeners: LOG_N 15, about +24k gas per deposit [estimate]. BabyJubJub costs 2.3x the gates of Grumpkin for the same
check; secp256k1 ECDSA costs 13.6x and lifts deposit to LOG_N 16.

**Recommendation.** Several screeners sign as one FROST group on Grumpkin (n of n for the LOW and MEDIUM tiers).
A FROST signature is an ordinary Schnorr signature, so the circuit checks one signature whatever the group size and
deposit stays at LOG_N 14. Every screener must co-sign a tier, so the group tier is the strictest view, which keeps
the "strictest wins" property of the three-signature form at one third of its cost. A screener that is offline
drops deposits to HIGH, which delays a private exit and never refuses entry. Screener keys on Grumpkin are
independent of the note curve decision.

**What breaks.** A lax or colluding screener set signs LOW for dirty funds (the bound is the set's honesty; the
in-proof form adds nothing there). Per-screener exposure caps need public tiers, so with private tiers they become
an off-chain screener duty. The screener sees the depositor's address and amount, as it does today.

## 4. Layer 2: risk-scored timing

**Property.** Riskier value waits longer before it can leave privately, with no review queue and no refusal.

**Mechanism.** The tier maps to a window: LOW 0, MEDIUM 24 h, HIGH 72 h (`ripe_epoch = now / 1 h + window`). The
72 h ceiling is the exit rule, so no private exit ever waits longer. A private exit (withdraw, a payment to someone
else, a Kage leg) opens the note's rule commitment and proves `ripe_epoch <= epoch(root)`, where the root's epoch
comes from stored root timestamps (a root records when it was made; anchoring it this way keeps the prover's clock
out of the proof). Moves between a user's own notes stay free while the clock runs; outputs keep the latest
`ripe_epoch` of their inputs.

**Two adopted directions changed to fit the rules.** "Short review for medium risk" becomes a timer inside the
proof, since a review queue is a waiting room. "High risk refused" becomes the longest window, since only sanctions
refuse.

**Who learns what.** A payee receives only ripe value, so it learns nothing about the payer's tier or deposit time.
The owner waits up to 72 h. A watcher sees an exit and could time it against public deposits; wallets ripen at a
random delay to blur that.

**Cost.** Opening the rule commitment is one Poseidon2 permutation plus a u64 comparison [estimate: under 300
gates]. No contract gas beyond root timestamps, which store a time in the slot that already marks a root as known.

**Recommendation.** Stamp the commitment at deposit from the first version 2 deployment (it is cheap and needs the
format slot), and keep the exit-side check switched off until ripening is turned on with community input. Old notes
then carry real stamps when it is.

## 5. Layer 3: retroactive exclusion

**Property.** A deposit flagged inside its window loses its private exit; its value leaves only publicly.

**Mechanism (prototype `compliance_lib/src/exclusion.nr`, TS twin `experimental/exclusion/indexedTree.ts`).**

- While unripe, a note carries one origin (the PP2 rule with one label, and only for the window): self moves keep
  it; joins take two ripe inputs or two inputs of one origin; payments take ripe value only. After ripening the
  origin is cleared and exclusion stops reaching the value; court orders remain (layer 4).
- Flagged origins live in a separate fixed-depth indexed Merkle tree: leaves `(value, next_value)` form a sorted
  linked list, and `x` is absent iff a leaf brackets it. The proof checks the bracket with full-field comparisons,
  the leaf with a domain-tagged hash, and each node with its height, `Poseidon2(left, right, h)`, so leaves and
  nodes cannot be confused and the depth is fixed by the array length (the path index is range-checked to the
  depth). These are the three checks the Sealance freeze-list audit asked for.
- Ripening (a mode of withdraw and its twins) proves the origin absent from an exclusion root the contract accepts.
  The contract accepts any root of the last hour, so a busy flagger cannot grief in-flight proofs (a new flag
  bites within that hour), and the last root stays valid if flaggers go quiet, so liveness never traps funds.
- Inserting an origin is objective: anyone may insert an origin whose depositor the on-chain sanctions oracle
  lists, and the contract checks the oracle and the insertion (two leaf updates). The root depends on insertion
  order (a TS test shows it), so insertion runs on chain or under an insertion proof, never as a posted root.

**Who learns what.** The exit proof reveals nothing about the origin. The tree is public (flagged origins are
public deposits anyway). A flagged owner learns it from the public list.

**Cost.** 2,010 gates per proof at depth 20 (one million flags), 2,960 at depth 32; withdraw stays at LOG_N 15.
On-chain insertion is about 40 Poseidon2 hashes at depth 20, about 0.8M gas per flag [estimate from on-chain
Poseidon2 at about 20k gas]; an insertion proof is the cheaper path if flags become frequent.

**Lineage study (PP2-style capped origins).** One origin per unripe note is enough because unripe value never
changes hands. A cap of k origins per note would cost k proofs per input (about 2k gates each), leak the origin
count to anyone who receives the note, and cap merges; with one origin and ripe-only payments, payees never see an
origin. Recommendation: one origin, window only.

**Appeal path.** A flag binds at most 72 h of a deposit's life and the value always leaves publicly to its
depositor, so the appeal is a human process on the public record outside the protocol; the contract needs only the
append-only tree.

**Dust guard.** With ripe-only payments an incoming note is always ripe, so dust poisoning has nothing to carry.
Wallets still never auto-merge notes they did not create.

**Recommendation.** Reserve the hook in version 2: the origin field in the rule commitment and an exclusion-root
input in the ripening proof. Keep it switched off at launch. The measured cost makes it affordable when the
community turns it on.

## 6. Layer 4: threshold disclosure

**Property.** No single body can open a note. Court-ordered disclosure needs two independent chambers.

**Mechanism (prototype `experimental/compliance/twoChamber.ts`, Noir parity test `two_chamber.nr`).**

- Two chambers: a compliance committee holds C, a guardian chamber holds G, each as a 3 of 5 Shamir sharing from a
  Feldman DKG. The pool stores `T = C + G`; every circuit takes T where it takes C today, so escrow needs no circuit
  change (measured: a deposit minted under T passes today's circuit code, and a note bound to C alone fails it).
- Disclosure: each member posts `D_i = s_i * eph_pub` with a Chaum-Pedersen proof; each chamber combines its quorum
  by Lagrange in the exponent; the two results add to `(c + g) * eph_pub`, whose x is the CEK. A short guardian
  quorum stops the decryption whatever the committee does (test).
- Admission: a new chamber key needs a proof of possession. The rogue key `C' = X - G`, which would make T a key the
  attacker holds, fails it because nobody knows `log(C')` (test). T equal to the identity is refused.
- Membership change keeps the secret: each old quorum member deals `lambda_i * s_i` to the new members under Feldman
  commitments, and commitment 0 must equal `lambda_i * V_i`, so no dealer can change the secret (verifiable secret
  redistribution, Desmedt and Jajodia 1997; Wong, Wang and Wing 2002). Measured: 3 of 5 redistributed to 4 of 7
  keeps C and decrypts the same CEK; a dealer that shifts its share, a tampered sub-share and a withheld sub-share
  are each caught; old and new epoch shares mixed in one quorum give a wrong key.
- Graduated custody: yearly epoch keys (T rotates for new notes); old epochs are redistributed to a cold vault with a
  higher threshold using the same redistribution; members prove possession on a schedule with the same proof.
- Court-order commitment: before any partial, the requester's order hash goes on chain as an event, and partials
  reference it, so every disclosure has a public timestamped cause.

**Who learns what.** One chamber alone: nothing. Both chambers: the notes they choose to open, one note at a time
(a partial is per `eph_pub`). Users: nothing changes in their flow.

**Cost.** 0 circuit gates. One stored point. A disclosure posts 1,344 bytes of partials [estimate about 25 to 40k
gas as calldata and an event]. Partials verify off chain or in a small contract.

**Recommendation.** Adopt T = C + G when the compliance key is set, with redistribution and possession proofs in
the chamber tooling. The two chambers read; they sit off every spend path, so they meet rule 2.

## 7. Glass exit (public ragequit)

**Property.** Value that cannot pass the clean exit check, or whose owner prefers it, can always leave, in the open.

**Mechanism.** A mode of the exit hatch built on the withdraw circuit (withdraw stays its own circuit): it proves
ownership, inclusion and the nullifier, skips the exclusion and ripening checks, and reveals the note's origin with
the payout. Flagged value pays only its depositor's address through a pull ledger the depositor claims (a contract
recipient or a Safe claims the same way); unflagged value may choose any address. It stays open under soft pause and
lapses with the 72 h hard pause like every exit, and it charges no fee.

**Who learns what.** Everyone learns the origin and payout of that one note; nothing else.

**Cost.** About the size of withdraw without the change output [estimate: 13 to 15k gates, LOG_N 14]. Measuring it
is the next milestone after the version 2 note format settles.

**Recommendation.** Adopt. It is what lets layers 2 and 3 exist without freezing anyone's funds.

## 8. Clean-funds proofs

**Property.** A user proves to a counterparty or auditor that its funds did not come from a listed set.

**Mechanism.** The same non-membership gadget against any list the user's wallet picks (association sets from
several providers): for unripe value, the note's origin is outside the list; for ripe value, it ripened unflagged
by construction. The proof is voluntary and verified by whoever asked; the pool needs no change.

**Cost.** About 2,010 gates per list at depth 20 inside the proof.

**Recommendation.** Adopt as a wallet feature on top of the gadget.

## 9. Rulings against the rules

| mechanism                                                          | ruling                           | reason                                                                                                                          |
| ------------------------------------------------------------------ | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Screener attestations checked in the deposit proof                 | in                               | inside the proof; absent means HIGH, never refusal                                                                              |
| Sanctions oracle refusal at entry                                  | in                               | inside the entry transaction, before funds enter                                                                                |
| Risk-scored windows, capped at 72 h                                | in, check switched off at launch | inside the proof; meets the exit rule                                                                                           |
| Short human review for medium risk                                 | stopped                          | a review queue is a waiting room (rule 2)                                                                                       |
| Refusing high-risk depositors                                      | stopped                          | only sanctions refuse; HIGH gets the longest window                                                                             |
| Exclusion tree with objective inserts                              | hook reserved, off at launch     | liveness never traps funds; glass exit always open                                                                              |
| Screener-posted exclusion roots                                    | stopped                          | a service that can block a private exit (rule 2); roots also depend on insertion order                                          |
| Capped origins, one per unripe note                                | in with the hook                 | payees never see origins; no merge cap after ripening                                                                           |
| Two chambers T = C + G, redistribution, custody                    | in                               | read-only, off every spend path                                                                                                 |
| Court-order commitment before partials                             | in                               | a public event, off the spend path                                                                                              |
| Committee tracing over the trace graph, oracle price band on swaps | stopped                          | a decrypting service in the exclusion path and a live oracle                                                                    |
| Per-asset issuer freeze module in the circuit                      | stopped                          | a registry that can stop a spend inside the pool (rule 2); issuers keep their token-level freeze                                |
| Bonded screeners as an on-chain registry                           | stopped                          | adds a registry with no effect on users' funds; bonds stay an off-chain agreement                                               |
| Budgeted sealed class                                              | deferred with zk credentials     | needs the credential lane; risk to watch: a visible seal entrypoint splits the crowd unless sealed notes stay indistinguishable |
| Glass exit                                                         | in                               | the release valve for every other layer                                                                                         |
| Clean-funds proofs                                                 | in, wallet side                  | voluntary, inside a proof                                                                                                       |

## 10. Conflicts and dependencies

- Note format version 2: the rule commitment (tier, ripening epoch, origin) needs the conditions slot. Every spend
  circuit must carry it forward, which is part of the format bump.
- Root timestamps: ripening reads the root's epoch; the timestamp type is fixed at deployment.
- Deposit public inputs grow by three (screener set, context, now); deposit verifier and contract change together.
- Kage: legs take ripe value only once ripening is on.
- Curve: the Grumpkin screener path holds whichever curve the notes use.

## 11. Next milestones

1. Real gas on a local chain for the screened deposit (1 FROST group signature) against today's deposit.
2. The glass exit circuit on the version 2 note, with gates and gas.
3. An insertion proof for the exclusion tree, against on-chain insertion gas.
4. Chamber tooling: redistribution and possession proofs over the existing DKG, with a disclosure-log contract.
