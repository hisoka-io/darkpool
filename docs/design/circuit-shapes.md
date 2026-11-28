# Circuit shapes and throughput

Status: design study with measured prototypes. Nothing here is deployed or wired into the pool. The prototypes live in
`packages/circuits-experimental/shapes/` (own Nargo workspace, outside the production circuits workspace) and
`measure.sh` there reproduces every number marked measured.

Scope: multi-input spends (two-input transfer, 16-input join), one entrypoint with a padded envelope versus a menu of
shapes, the payment-output-above-zero rule, one event shape, batch deposit and N-output shapes, dual proofs for large
exits, the recursive batch lane, proof aggregation through Nox exits, and batched claim rounds.

Toolchain for every measurement: nargo 1.0.0, native bb 5.3.0 (`bb gates -t evm`, `bb prove -t evm`), Solidity
verifiers from `bb write_solidity_verifier --optimized`, solc 0.8.28 at 1,000,000 runs and `cancun` (the repo's
verifier settings), one anvil chain. Machine: Ryzen 7 9800X3D, 16 threads, under a load average of about 25 from other
builds, so prove times are upper bounds. Format: today's note (v1). Section 10 lists what the v2 format changes.

## 1. Measured results

Each row is a working circuit: a real witness, a native prove and verify, an on-chain `verify()` that returns true,
and the same call with one public input changed, which the verifier rejects. `transfer` is today's production
circuit measured the same way, as the anchor.

| circuit                                       |  bb gates | LOG_N | public inputs | prove (s) | peak RSS (MB) | proof (B) | verifier (B) | verify tx gas | calldata gas | verify gas |
| --------------------------------------------- | --------: | ----: | ------------: | --------: | ------------: | --------: | -----------: | ------------: | -----------: | ---------: |
| transfer (today, 1 in, 2 out)                 |    27,484 |    15 |            24 |      1.02 |            72 |     8,384 |       17,067 |       845,951 |      140,816 |    684,135 |
| transfer_2in (2 in, one key, dummy-capable)   |    30,785 |    15 |            25 |      1.32 |            75 |     8,384 |       17,067 |       846,733 |      141,388 |    684,345 |
| transfer_2in_perkey (2 in, a key per input)   |    32,993 |    16 |            25 |      0.80 |            85 |     8,768 |       17,278 |       870,895 |      147,580 |    702,315 |
| envelope_2x2 (2 in, both outputs as payments) |    35,701 |    16 |            27 |      1.04 |            87 |     8,768 |       17,279 |       872,267 |      148,532 |    702,735 |
| join_16in (16 in, one key, dummy-capable)     |    65,468 |    16 |            28 |      1.82 |           123 |     8,768 |       17,279 |       873,109 |      149,164 |    702,945 |
| aggregate_2 (two transfer proofs, recursive)  | 1,471,237 |    21 |            46 |     21.12 |         2,016 |    10,688 |       18,397 |     1,021,658 |      190,732 |    809,926 |

"verify tx gas" is a bare transaction to the verifier; "verify gas" is that minus 21,000 and the calldata.
`bb gates` circuit_size includes the public inputs. The rule-costs spike measured the LOG_N edge at 2^n - 5 for
n = 14 and 15, so the last LOG_N 16 size is taken as 65,531 [inference]. Today's other circuits on this toolchain:
deposit 10,851, public_claim 13,413, withdraw 17,082, split 22,567, join 22,572, identical to the earlier toolchain.

Contract-side anchors (base mirror gas bench, near-empty tree): a full transfer action is 1,075,058 gas and a full join
1,017,569, so a transfer spends about 229k beyond its verify transaction on one nullifier, two inserts and events.
A frontier insert transaction costs 106,684 to 182,008 near empty. A nullifier costs about 22.9k
[estimate: a cold read 2,100, a zero to non-zero store 20,000, a one-topic `NullifierSpent` log 750].

Findings that hold regardless of the recommendation:

- One key derivation for all inputs is what keeps a two-input transfer in today's proving class: 30,785 (1,978 under
  the edge) against 32,993 with a key per input, which crosses into LOG_N 16 (+18,180 verify gas, +384 proof bytes).
  The per-key row reproduces the rule-costs spike's 32,993 exactly on the new toolchain.
- A 16-input join fits LOG_N 16: 68 gates under 2^16, about 63 under the edge. Any per-input addition (the v2 nullifier key, a signature per
  input, a wider leaf) pushes it to LOG_N 17.
- A uniform envelope (every output pays the payment mint) costs 4,916 gates over transfer_2in, enough to cross into
  LOG_N 16 on today's stack: about +18.4k verify gas and +6.1k calldata gas per action.
- Two transfers through one recursive proof cost 1,021,658 in the verify transaction, 510,829 each, against 845,951
  for a direct transfer: 39.6% less verification spend per transfer.

## 2. Row 307: two-input transfer and 16-input join

Property: pay from up to two notes, or consolidate up to 16, in one proof, instead of a chain of two-input joins that
each cost a full action.

Mechanism (`shapes_lib::spend_same_owner<N>`): one spend scalar, one fixed-base key derivation, one owner hash; every
input's `owner` must equal it, and each input then runs today's membership and nullifier code
(`spend_membership_nullifier`, the same function `verify_spend` uses, so nothing in the spend path is re-implemented).
All real inputs share one root. Real inputs come first and are strictly index-ordered, which makes their nullifiers
distinct without a pairwise check. The two-input transfer binds the change note's parents to both indexes with
today's two-slot packing; the 16-input join commits to the index list (`commit_parents`: Poseidon2 over a domain tag
and, per slot, index + 1 or 0 for an empty slot).

What each actor learns or can do:

- User: one proof per payment whatever the note count, up to two (transfer) or 16 (join). Inputs must share one owner
  key; a wallet with several keys joins per key.
- Payee: nothing new; the memo is minted exactly as today (the two-input golden's memo leaf equals today's).
- Relayer and chain observer: two (or 16) nullifiers and one root; with dummy padding (section 3) not how many notes
  were real.
- Raven: unchanged; outputs keep today's tags.
- Compliance: the change note's parents carry both indexes; for a 16-input join the parents field is a hash, so the
  index list must travel in the output's compliance ciphertext (3 more encrypted words: 16 indexes of 32 bits, 7 per
  word). Not built; about +250 gates and +3 public words (about 3.2k gas) [estimate: three keystream hashes of about
  75 gates each, the data-placement spike's 1.07k gas per word].
- Attacker: cannot mix owners (one key), cannot reuse an input (ordering), cannot inflate (u128 conservation,
  today's `assert_conserved`), cannot point a valued input outside the tree (membership is enforced for every non-zero
  input). Each of these has a test that a planted mutation turns red (EVIDENCE).

Cost: transfer_2in +3,301 gates over today's transfer, same LOG_N, +210 verify gas (one public input). A payment that
needs two notes today costs a join plus a transfer, 2,092,627 gas (measured actions); with transfer_2in it is about
1.10M [estimate: verify transaction 846,733 + today's 229k contract work + one more nullifier]. A full 16-note
consolidation today is 15 joins, 15.26M gas (measured per action); join_16in is about 1.37M [estimate: verify
transaction 873,109 + today's join contract work, about 180k (the join action minus a LOG_N 15 verify transaction
with its 14 public inputs) + 14 more nullifiers].
Prove times stay about a second natively; join_16in peaks at 123 MB.

What breaks: nothing in the pool, the tree or the nullifier set; these are new verifiers next to the existing ones.
A real 16-input join needs the encrypted index list above and a contract entrypoint that loops 16 nullifiers.

Conflicts: C4 (headroom). On today's stack the two-input transfer holds LOG_N 15 with 1,978 spare, so the memo (+525),
the v2 rules or a wider leaf each push it over unless the v2 optimisations land with it. C11 (section 4).

Recommendation: build the two-input transfer as THE transfer (it covers the one-note case through a dummy, so today's
one-input transfer can retire) with one key derivation. Build the multi-input join at the largest size that fits
the v2 budget once the v2 spend cost per input is measured; on today's stack that is 16.

## 3. Dummy inputs

Property: fixed-arity circuits accept fewer real inputs without revealing the count.

Mechanism: a slot whose note has value 0 is a dummy. Its membership is not enforced (it still runs, and still needs a
canonical index for its path), its owner check still runs (the wallet fills its own owner), and it posts
`Poseidon2(DUMMY_NF_DOMAIN, r)` with a fresh random `r` instead of a real nullifier. The first slot must be real, so the
posted root always comes from a real inclusion proof. A dummy's index never enters parents.

Why the separate domain is required: Howl's nullifier is `Poseidon2(psi, leaf_index)`. The payer of a note chose its
CEK, so it knows psi, and the leaf index is public. If a dummy could post a real-domain nullifier over a fabricated
zero-value note, any payer, and the compliance key holder, could burn any note they can compute the nullifier of.
Orchard's value-0 dummies are safe only because its nullifier needs the owner's nk. Under the v2 nullifier
(`nk * C_mint`) compliance still computes every nullifier, so the separate domain stays required there too.

Cost: about 190 gates per dummy-capable slot (transfer_2in 30,785 against the 30,594 the ideation spike measured for
the same shape without dummies, an earlier toolchain [estimate for the split]). On chain a dummy nullifier is stored
like a real one, about 22.9k gas each: the chain cannot tell them apart, and a pool that skipped dummies would let a
real nullifier skip too. A 16-input join with 2 real inputs pays about 320k for 14 dummies. Privacy of the input count
costs exactly that.

Recommendation: adopt the value-0 rule and the dummy domain in every padded circuit; price each padded shape with the
dummy nullifier writes, not the verify gas alone.

## 4. Rows 308, 309 and 321 (C11): one envelope, a shape menu, a non-zero payment

Property wanted: the action type (transfer, split, join) and the input count stop showing on chain.

Options:

- 308, one entrypoint and one padded proof shape (ZIP 326 style): every action is 2-in-2-out, unused inputs are
  dummies, every output is minted on the payment path with a tag and a key wrap. Measured (envelope_2x2): 35,701
  gates, LOG_N 16, about +26.5k gas per action over transfer_2in (+18.4k verify, +6.1k calldata for 384 more proof
  bytes, +2 public words). Joins of more than two notes do not fit the envelope; they would need a second, larger
  envelope, which is a second shape.
- 309, Railgun's menu (shapes up to 14 nullifiers plus outputs, 54 circuits, 91 verification keys on chain): each
  action pays its cheapest verify. Every shape is a verifier (17 to 18 KB each here), an audit item, a VK pin and a
  router entry, and the shape is visible on chain, so it fingerprints the action.
- Middle (measured parts): two padded shapes: a 2-in-2-out (transfer, split and two-note join, LOG_N 15 if outputs
  stay asymmetric, LOG_N 16 if uniform) and one large join (16 in, LOG_N 16). Withdraw stays its own circuit (a fixed
  rule), so the set is three spend shapes in all.

Conflict C11 and its resolution: 321 rejects a zero-value payment output so that faking a paid request costs at least
one unit; a uniform envelope needs zero-value dummy outputs. Both hold if the rule binds the output whose private kind
is "payment": each output slot carries a private kind bit, a payment slot requires value above zero and a real
recipient key, a dummy slot is a self-kind output of value 0 with a dummy tag and wrap. The chain sees one shape; the
proof still guarantees a real payment output is non-zero. The probe measures the dominant cost (the payment mint on
every slot); the kind bit and selects are a few gates [estimate].

The dummy tag must be the x of a real even-y prime-subgroup point (for example from a fresh scalar). A random field
element is such an x with probability about 1/16 (half of all x are on the curve, an eighth of those in the
subgroup, half of those even-y), so a random dummy tag marks itself 15 times out of 16 [estimate from the curve
structure]. The dummy key wrap may be random: a real wrap is CEK plus a hash, uniform in the field.

Recommendation: the middle option. One 2-in-2-out shape for transfer, split and the two-note join, with dummy inputs,
and one large join. Make the outputs uniform (308's hiding of payment versus change) only if the v2 budget leaves the
2-in-2-out at LOG_N 15 with it; on today's stack uniformity costs a LOG_N step on every action. Reject the wide menu.

## 5. Row 310: one event shape and length per output

Property: `NewNote` (self notes) versus `NewPrivateMemo` (payments) stops showing which output pays.

Mechanism: every output emits one event with leaf, eph.x, tag, wrap and the 7-word ciphertext. Self outputs carry the
dummy tag and wrap of section 4. If the circuit outputs tag and wrap for every slot (as envelope_2x2 does), the event
data is proof-bound; a relayer cannot alter it.

Cost per self output: 2 more public words, about 2.1k gas [estimate: 2 x 301 verify gas per public input (rule-costs),
2 x 512 calldata, 2 x 256 log data]; if the tag and wrap are free witnesses the circuit pays nothing more. Raven
indexes the dummy tag as an unknown tag; the owner still finds its self notes through eph.x as today.

What breaks: today's indexers and the wallet scanner key on the event name; they would read one event.
Conflict: row 218 puts a 2-word memo on the payment output only, which adds a second length; pad self outputs to it
or drop the asymmetry.

Recommendation: ship with the uniform envelope or not at all: one event shape over two proof shapes still shows the
kind through the public-input layout.

## 6. Row 384: batch deposit and N-output shapes

Property: several notes from one deposit, and one spend paying N outputs (payroll).

Mechanism: the generic `assert_conserved<NIN, NOUT>` already exists; an N-output circuit is the transfer_2in input
side with N mint calls. Measured slopes: today's deposit circuit (one compliance-key check and one self mint) is
10,851 gates, and a payment mint costs 4,916 more than a self mint (envelope_2x2 against transfer_2in).

Cost [estimate from those slopes]: a 2-in-8-out payout with 7 payments and 1 change is about 30,785 + 6 x (10.9k +
4.9k), about 126k gates, LOG_N 17. A batch deposit of 4 notes is at most 4 x 10,851, about 43k, LOG_N 16. Each output
adds a frontier insert (about 85k to 160k gas near empty: the measured insert transactions minus 21,000) and 9 to 11
public words.

What breaks: nothing; new verifiers. Interacts with 330: a batch lane gives the same gas per output without a new
circuit per N.

Recommendation: do not build fixed N-output circuits now; payroll and batch deposits ride the batch lane (section 7)
first, and an N-output shape is added only if the lane's latency is unacceptable for them.

## 7. Rows 330 and 426: the recursive batch lane and aggregation through Nox exits

Property: many user proofs settle with one on-chain verification, same tree, same nullifier set, the one-proof lane
always open.

Mechanism (aggregate_2, measured): an outer circuit runs `verify_proof_with_type` on two production transfer proofs
(recursive target, VK 115 fields, proof 458 fields, 24 public inputs each), pins the transfer VK by hash (barretenberg
rejects any key whose hash differs), and posts both statements verbatim as public inputs, sharing the compliance key.
The pool then applies each statement exactly as it applies a direct transfer: root known, nullifiers fresh,
compliance key current, outputs inserted. Proves on native bb only; bb.js cannot (LEARNINGS section 1).

Measured: 1,471,237 gates (about 735.6k per inner proof, the same order as Kage's swap_settle), LOG_N 21, 21.1 s and
2.0 GB native under load, 809,926 verify gas, 1,021,658 for the verify transaction: 510,829 per transfer against
845,951 direct. With today's per-transfer contract work (about 229k) a batched transfer is about 740k against
1,075,058 direct (-31%) [estimate: contract work unchanged].

Larger batches [estimate, linear in inner proofs]: N = 4, 8, 16 give about 2.9M, 5.9M, 11.8M gates (LOG_N 22, 23, 24)
and about 4, 8 and 16 GB of prover memory (LEARNINGS section 1 slope, 1.31 to 1.45 KiB per gate). Verify gas grows
about 18.5k per LOG_N step and 301 per public input; each statement adds 22 words (about 11.3k calldata gas). At
N = 16 the verification share is about 84k per transfer, and the contract work (about 229k, mostly the two inserts)
dominates: about 313k per batched transfer, which matches the build list's 0.3M [estimate]. Below that needs the
subtree insert the row names (one insert per batch for all outputs), which moves insertion cost from O(outputs) to
O(1) plus the leaves' calldata.

Testing note: `nargo execute` accepts a tampered statement, because the ACVM does not evaluate the recursive
verification; only the backend rejects it (measured: the outer proof over a statement with one nullifier changed
fails `bb verify`, the honest one passes). Recursion soundness can only be tested through bb, never `nargo test`.

Each actor:

- Aggregator (Hisoka first, anyone may run one; a Nox exit for 426): sees only zero-knowledge proofs and statements,
  never witnesses. It can delay or drop a proof, and pick the order within a batch; it cannot forge, because every
  statement is checked on chain as a direct one would be. A user who is censored submits directly.
- User: picks the lane before proving (the recursive target uses a Poseidon2 transcript, the EVM target Keccak), so
  a proof made for one lane cannot be moved to the other. The lane is public, so it must not become a wallet
  fingerprint: one user-facing backend live at a time (PROVING-LANDSCAPE section 8).
- Attacker: an aggregator bug is a solvency bug, so the outer circuit must post statements verbatim and pin the inner
  VK; it must never recompute or rewrite a statement. The tampered-statement test in EVIDENCE shows the pinned outer
  proof fails when one statement word changes.
- Nox exit (426): batching at the exit means the exit never learns who sent what (Nox already hides that) and the
  batch shares a block and an order the exit chose, which weakens timing correlation. The exit earns the fee spread.

What breaks: no fixed rule. A batch shares one block, so a batch of one or two users gives little cover; the
direct lane stays open, so exits are never blocked.

Recommendation: the batch lane is worth building after the subtree insert; the measured data point shows the
verification half of the saving is real (-39.6% at N = 2) but the contract half is untouched without it. Keep the
outer circuit a pure verifier of pinned VKs with statements posted verbatim. Prover memory caps a flat batch near 16
on a 32 GB server; beyond that a two-level tree whose inner nodes forward statements.

## 8. Row 427: batched claim and adaptor rounds

Property: many users' adaptor intents (for example one vault deposit) become one public call, and individual amounts
never touch the public leg.

Mechanism: within a batch, intents for one adaptor action are summed into one call; each user's output note completes
with a pro-rata share. The pro-rata division is computed on chain from the round totals, never inside a claim circuit
(the Aztec Connect claim-proof bug class: a claim circuit that computes its own share can be made to over-claim).

What breaks: thin rounds leak; a round of one is a public action by that user. Async settlement needs a refund path
that never holds funds beyond the 72 h exit bound.

Recommendation: parked until the batch lane and partial notes exist; when built, a round settles only above a minimum
participant count, else every intent refunds.

## 9. Row 328 (C6): dual proofs for large exits

Post-quantum is off the Howl roadmap (ADR-019), so the second proof is not a quantum hedge. What it is for now: a
second, independent soundness check on the exits that could drain the pool, against a bug in the proof system
implementation (barretenberg, the UltraHonk verifier generator) or in the pairing setup. A forged UltraHonk proof
would pass every UltraHonk verifier, including the hatch's (UPGRADES-AND-EMERGENCIES, emergency kind 2); it would not
also pass a hash-based proof of the same statement.

Mechanism: above a threshold on a rolling outflow window (a forger splits under a per-transaction threshold), an exit
also carries a proof of the same statement in a system with different assumptions (WHIR or another hash-based system,
never a second BN254 system). Both proofs come from the same Noir program, so a Noir front-end bug passes both; that
case stays with break-glass.

Cost [from the proving survey]: one WHIR opening 0.90M gas at 80-bit to 2.97M at 100-bit; the 100-bit verifiers exceed
EIP-170 today. Not measured here.

Fixed-rule check: removing the second-proof verifier must not hold large exits past 72 h; the rule is "two proofs
when both verifiers are registered, otherwise the rate limit alone", and the rate limit never blocks an exit for more
than 72 h.

Recommendation: reserve the slot in the exit statement (a second verifier id, empty at launch) and rely on the
outflow-window rate limit until an audited hash-based Solidity verifier fits EIP-170.

## 10. Under the v2 note format

The v2 design note was not yet available; these follow the build list and the spikes.

- Spend authority becomes a signature: one signature per key, so a multi-input spend of one key signs once (+1,249
  gates on the optimised curve, rule-costs). The shared-key structure measured here is exactly what v2 needs.
- The v2 nullifier (`nk * C_mint`) adds about 3.85k gates per input on optimised BabyJubJub and about 1.4k on
  Grumpkin. transfer_2in then needs the v2 optimisations to stay at LOG_N 15; join_16in moves to LOG_N 17 unless the
  input count drops to about 12 [estimate: 63 spare gates today, about 1.4k more per input].
- The dummy nullifier domain carries over unchanged.
- The packed 4-word ciphertext shrinks every output's public words (the 16-input join's extra index words included).

## 11. Fixed rules

| rule                                       | this design                                                                                              |
| ------------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| every historical root valid                | unchanged; all shapes prove against any known root                                                       |
| withdraw its own circuit                   | kept; the menu above leaves withdraw separate                                                            |
| `parents` stays                            | two-slot packing for 2 inputs, a commitment plus an encrypted list for 16                                |
| no fees on shield or unshield              | no fee anywhere in these shapes                                                                          |
| exits never blocked beyond 72 h            | direct lane always open; the dual-proof rule falls back to the rate limit                                |
| one shared pool                            | one tree and one nullifier set for every shape and both lanes; shapes are visible, the pool is not split |
| nothing can freeze funds in the spend path | the dummy domain removes a payer-side burn; the aggregator can only delay                                |

## 12. Recommendations, in order

1. Two-input transfer with one key derivation and dummy inputs, replacing today's transfer (keeps LOG_N 15 on today's
   stack; saves about 1M gas whenever no single note covers a payment).
2. The dummy rules of section 3 (value 0, separate nullifier domain, real inputs first) for every padded shape.
3. One large join (16 on today's stack; resize once the v2 per-input cost is measured) with a committed, encrypted
   parents list.
4. Two padded spend shapes plus withdraw, not a wide menu; uniform outputs only if they fit the v2 2-in-2-out budget.
5. The batch lane after a subtree insert; outer circuit = pinned VKs and verbatim statements; Nox exits may run it.
6. Reserve the second-proof slot for large exits; rate limit until an audited hash-based verifier fits.
7. N-output shapes and batched claim rounds wait for the batch lane.

## Reproduce

From `packages/circuits-experimental/shapes/`, with nargo 1.0.0, anvil, cast and jq on PATH:

```
nargo test --workspace
BB=<native bb 5.3.0> SOLC=<solc 0.8.28> ./measure.sh
```

`measure.sh` writes `target/measure/results.tsv` and per-circuit logs, verifiers, proofs and timing files.
