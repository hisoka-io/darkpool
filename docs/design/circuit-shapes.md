# Circuit shapes and throughput

Status: design study with measured prototypes. Nothing here is deployed or wired into the pool. The prototypes live in
`packages/circuits-experimental/shapes/` (own Nargo workspace, outside the production circuits workspace). Three
scripts there reproduce the measured parts: `measure.sh` (the table in section 1), `plant.py` (the planted failures
behind every prototype test) and `tamper_aggregate.sh` (the aggregator's backend soundness check in section 7).

Scope: multi-input spends (two-input transfer, 16-input join), one entrypoint with a padded envelope versus a menu of
shapes, the payment-output-above-zero rule, one event shape, batch deposit and N-output shapes, dual proofs for large
exits, the recursive batch lane, proof aggregation through Nox exits, and batched claim rounds.

Toolchain for every measurement: nargo 1.0.0, native bb 5.3.0 (`bb gates -t evm`, `bb prove -t evm`), Solidity
verifiers from `bb write_solidity_verifier --optimized`, solc 0.8.28 at 1,000,000 runs and `cancun` (the repo's
verifier settings), one anvil chain. Machine: Ryzen 7 9800X3D, 16 threads, under a load average of 25 to 30 from other
builds, so prove times are upper bounds. Format: today's note (v1). Section 10 lists what the v2 format changes.

## 1. Measured results

Each row is a working circuit: a real witness, a native prove and verify, an on-chain `verify()` that returns true,
and two copies of the same call, one with the compliance key changed and one with the first statement word changed,
both of which the verifier rejects. `transfer` is today's production circuit measured the same way, as the anchor.

| circuit                                       |  bb gates | LOG_N | public inputs | prove (s) | peak RSS (MB) | proof (B) | verifier (B) | verify tx gas | calldata gas | verify gas |
| --------------------------------------------- | --------: | ----: | ------------: | --------: | ------------: | --------: | -----------: | ------------: | -----------: | ---------: |
| transfer (today, 1 in, 2 out)                 |    27,484 |    15 |            24 |      1.74 |            74 |     8,384 |       17,067 |       846,035 |      140,900 |    684,135 |
| transfer_2in (2 in, one key, dummy-capable)   |    30,785 |    15 |            25 |      0.70 |            79 |     8,384 |       17,067 |       846,733 |      141,388 |    684,345 |
| transfer_2in_perkey (2 in, a key per input)   |    32,993 |    16 |            25 |      1.98 |            81 |     8,768 |       17,278 |       870,931 |      147,616 |    702,315 |
| envelope_2x2 (2 in, both outputs as payments) |    35,701 |    16 |            27 |      1.65 |            81 |     8,768 |       17,279 |       872,387 |      148,652 |    702,735 |
| join_16in (16 in, one key, encrypted parents) |    65,705 |    17 |            31 |      2.61 |           125 |     9,152 |       17,489 |       899,335 |      156,772 |    721,563 |
| aggregate_2 (two transfer proofs, recursive)  | 1,471,237 |    21 |            46 |     15.05 |         2,061 |    10,688 |       18,397 |     1,021,490 |      190,564 |    809,926 |

"verify tx gas" is a bare transaction to the verifier; "verify gas" is that minus 21,000 and the calldata. Verify gas
is stable between runs; tx and calldata gas are single samples, because each ZK proof has its own count of zero
bytes, and move by up to about 200 gas between runs. `bb gates` circuit_size includes the public inputs. An earlier
measurement on this proving stack put the LOG_N edge at 2^n - 5 for n = 14 and 15, so the last LOG_N 16 size is taken
as 65,531 [inference]. Today's other circuits on this toolchain: deposit 10,851, public_claim 13,413, withdraw 17,082,
split 22,567, join 22,572, the same counts as on nargo 1.0.0-beta.22 with bb 5.0.0.

Join width on today's stack (gates only, the same circuit with `N_IN` changed):

| inputs | with encrypted parents list | without the list | LOG_N with the list |
| -----: | --------------------------: | ---------------: | ------------------: |
|     16 |                      65,705 |           65,468 |                  17 |
|     15 |                      62,512 |           62,276 |                  16 |
|     14 |                      59,171 |           59,010 |                  16 |
|     13 |                      55,979 |           55,819 |                  16 |
|     12 |                      52,785 |           52,626 |                  16 |

The 16-input join without the list (65,468, LOG_N 16, 28 public inputs) measured 702,945 verify gas.

Contract-side anchors (the repository's gas regression benchmark, near-empty tree): a full transfer action is 1,075,058
gas and a full join 1,017,569, so a transfer spends about 229k beyond its verify transaction on one nullifier, two
inserts and events. A frontier insert transaction costs 106,684 to 182,008 near empty. A nullifier costs about 22.9k
[estimate: a cold read 2,100, a zero to non-zero store 20,000, a one-topic `NullifierSpent` log 750].

Findings that hold regardless of the recommendation:

- One key derivation for all inputs is what keeps a two-input transfer in today's proving class: 30,785 (1,978 under
  the edge) against 32,993 with a key per input, which crosses into LOG_N 16 (+18,180 verify gas, +384 proof bytes).
- The join's parents list, which compliance needs to trace the consumed notes, costs 237 gates and 3 public words.
  That takes a 16-input join over the LOG_N 16 edge (65,705, +18,618 verify gas). On today's stack the widest join
  with the list at LOG_N 16 is 15 inputs (62,512, about 3,019 spare).
- A uniform envelope (every output pays the payment mint) costs 4,916 gates over transfer_2in, enough to cross into
  LOG_N 16 on today's stack: +18,390 verify gas and +7,264 calldata gas (384 proof bytes and 2 public words), about
  +25.7k per verify transaction.
- Two transfers through one recursive proof cost 1,021,490 in the verify transaction, 510,745 each, against 846,035
  for a direct transfer: 39.6% less verification spend per transfer.

## 2. Two-input transfer and 16-input join

Property: pay from up to two notes, or consolidate up to 16, in one proof, instead of a chain of two-input joins that
each cost a full action.

Mechanism (`shapes_lib::spend_same_owner<N>`): one spend scalar, one fixed-base key derivation, one owner hash; every
input's `owner` must equal it, and each input then runs today's membership and nullifier code
(`spend_membership_nullifier`, the same function `verify_spend` uses, so nothing in the spend path is re-implemented).
All real inputs share one root. Real inputs come first and are strictly index-ordered, which makes their nullifiers
distinct without a pairwise check. The two-input transfer binds the change note's parents to both indexes with
today's two-slot packing. The 16-input join commits to the index list (`commit_parents`: Poseidon2 over a domain tag
and, per slot, index + 1 or 0 for an empty slot) and also outputs the list encrypted (`encrypt_parents_list`).

What each actor learns or can do:

- User: one proof per payment whatever the note count, up to two (transfer) or 16 (join). Inputs must share one owner
  key; a wallet with several keys joins per key.
- Payee: nothing new; the memo is minted exactly as today (the two-input golden's memo leaf equals today's).
- Relayer and chain observer: two (or 16) nullifiers and one root; with dummy padding (section 3) not how many notes
  were real.
- Raven: unchanged; outputs keep today's tags.
- Compliance: the change note's parents carry both indexes. For the join, the parents field is a hash, so the index
  list travels as three encrypted words beside the output (16 slots of 33 bits, seven per word; a slot holds index + 1,
  at most 2^32). The prototype keys the list stream off the output's `psi` under its own domain, which the owner and
  compliance both recover from the CEK; a real build extends the note's DEM over the CEK instead, at the same cost of
  one Poseidon2 call per word. The list is computed in-circuit from the same slots `commit_parents` hashes, and every
  index is range-bound to 32 bits by the inclusion proof, so the packing is injective and the list cannot disagree
  with the commitment (KAT and a round trip at the slot bounds in `shapes_lib`).
- Attacker, each guard with a test whose witness passes every other check, so that removing or weakening only that
  guard makes the circuit accept it:
  - mix owners: a foreign-owned note that is in the tree, as the second input (`audit_reject_foreign_second_input`);
  - spend one note twice in one proof: the same note in two slots at one index (`audit_reject_same_note_twice`, in
    transfer_2in and join_16in, red when the order check is relaxed from `<` to `<=`), and the same note on both
    sides of a dummy at index 0 (`audit_reject_real_after_dummy`, red without the real-inputs-first rule);
  - post a root no inclusion proof produced: two dummies under a free root (`audit_reject_dummy_first`);
  - inflate (u128 conservation, today's `assert_conserved`) or point a valued input outside the tree.

  `plant.py` applies 18 such mutations; each turns its named tests red, the file is restored byte for byte and the
  workspace is green after. The strict order is the only in-circuit guard against a note counted twice; the contract's
  nullifier check is the second layer, so an entrypoint that posts N nullifiers must send each through the same
  check-then-set, which rejects a duplicate inside one transaction at its second write.

Cost:

- One-note payment through transfer_2in: +3,301 gates over today's transfer, same LOG_N, +210 verify gas for the extra
  public input, plus the second nullifier the dummy posts (about 22.9k): about +23.6k per payment [estimate: +698 tx
  gas measured, the nullifier store estimated].
- Two-note payment: today a join plus a transfer, 2,092,627 gas (measured actions); with transfer_2in about 1.10M
  [estimate: verify transaction 846,733 + today's 229k contract work + one more nullifier], about 1M saved.
- 16-note consolidation: today 15 joins, 15.26M gas (measured per action); join_16in about 1.40M [estimate: verify
  transaction 899,335 + today's join contract work, about 180k (the join action minus a LOG_N 15 verify transaction
  with its 14 public inputs) + 14 more nullifiers].
- Prove times stay about a second natively; join_16in peaks at 125 MB.

What breaks: nothing in the pool, the tree or the nullifier set; these are new verifiers next to the existing ones.
A real join needs a contract entrypoint that loops its nullifiers through the nullifier check.

Headroom: on today's stack the two-input transfer holds LOG_N 15 with 1,978 spare, so a 2-word inline memo (+525) or
a wider leaf fits once, not both. On the v2 target the combined Grumpkin transfer is estimated at about 16,110 gates,
270 under the LOG_N 14 edge; a second input tips it to LOG_N 15, about +18k verify gas on every transfer that uses
that circuit [estimate: the v2 transfer is not built here].

Recommendation:

- Keep today's one-input transfer as the default and add the two-input transfer beside it. Retiring the one-input
  transfer hides whether a payment used one note or two, but costs every one-note payment about +23.6k on today's
  stack and, on the v2 target, a LOG_N step on top (about +41k in all [estimate]). Revisit when the combined v2
  two-input transfer is measured: if it holds LOG_N 14, the single transfer shape becomes worth its dummy nullifier.
- Build the join with its encrypted parents list at the widest size that fits LOG_N 16: 15 on today's stack, about
  10 to 11 on v2 [estimate, section 10].

## 3. Dummy inputs

Property: fixed-arity circuits accept fewer real inputs without revealing the count.

Mechanism: a slot whose note has value 0 is a dummy. Its membership is not enforced (it still runs, and still needs a
canonical index for its path), its owner check still runs (the wallet fills its own owner), and it posts
`Poseidon2(DUMMY_NF_DOMAIN, r)` with a fresh random `r` instead of a real nullifier. The first slot must be real, so the
posted root always comes from a real inclusion proof. A dummy's index never enters parents.

Why the separate domain is required: Howl's nullifier is `Poseidon2(psi, leaf_index)`. The payer of a note chose its
CEK, so it knows psi, and the leaf index is public. If a dummy could post a real-domain nullifier over a fabricated
zero-value note, any payer, and the compliance key holder, could burn any note they can compute the nullifier of.
Orchard's value-0 dummies are safe only because its nullifier needs the owner's nk. The two domains stay apart because
every mint derives `psi` in-circuit as a Poseidon2 output of the CEK, so a note whose `psi` equals `DUMMY_NF_DOMAIN`
would need a Poseidon2 preimage.

Cost: about 190 gates per dummy-capable slot (transfer_2in 30,785 against 30,594 measured earlier for the same shape
without dummies on nargo 1.0.0-beta.22 [estimate for the split]). On chain a dummy nullifier is stored like a real one,
about 22.9k gas each: the chain cannot tell them apart, and a pool that skipped dummies would let a real nullifier skip
too. A 16-input join with 2 real inputs pays about 320k for 14 dummies. Privacy of the input count costs exactly that.

Recommendation: adopt the value-0 rule and the dummy domain in every padded circuit; price each padded shape with the
dummy nullifier writes, not the verify gas alone.

## 4. One envelope, a shape menu, and a non-zero payment

Property wanted: the action type (transfer, split, join) and the input count stop showing on chain.

Options:

- One entrypoint and one padded proof shape (ZIP 326 style): every action is 2-in-2-out, unused inputs are dummies,
  every output is minted on the payment path with a tag and a key wrap. Measured (envelope_2x2): 35,701 gates,
  LOG_N 16, about +25.7k per verify transaction over transfer_2in (+18,390 verify, +7,264 calldata for 384 more proof
  bytes and 2 public words). Joins of more than two notes do not fit the envelope; they would need a second, larger
  envelope, which is a second shape.
- Railgun's menu (shapes up to 14 nullifiers plus outputs, 54 circuits, 91 verification keys on chain): each action
  pays its cheapest verify. Every shape is a verifier (17 to 18 KB each here), an audit item, a VK pin and a router
  entry, and the shape is visible on chain, so it fingerprints the action.
- Middle (measured parts): a small set of padded shapes: a 2-in-2-out (transfer, split and two-note join, LOG_N 15 if
  outputs stay asymmetric, LOG_N 16 if uniform), one large join (15 in on today's stack, LOG_N 16), and today's
  one-input transfer while section 2's price stands. Withdraw stays its own circuit.

The zero-value payment conflict and its resolution: a payment output must carry value above zero, so that faking a
paid request costs at least one unit; a uniform envelope needs zero-value dummy outputs. Both hold if the rule binds
the output whose private kind is "payment": each output slot carries a private kind bit, a payment slot requires value
above zero and a real recipient key, a dummy slot is a self-kind output of value 0 with a dummy tag and wrap. The chain
sees one shape; the proof still guarantees a real payment output is non-zero. The probe measures the dominant cost (the
payment mint on every slot); the kind bit and selects are a few gates [estimate]. The probe mints its second output to
the recipient as an approximation; a real envelope's self slot never goes through the payment mint with the sender's
own key, because that would publish the sender's own discovery key as the tag.

The dummy tag must be the x of a real even-y prime-subgroup point (for example from a fresh scalar). Points of the
prime-order subgroup have pairwise distinct x (the twin (x, -y) of a subgroup point lies outside it), so about p/8 field
elements are subgroup x values and half of those have the even-y point: a random field element passes with probability
about 1/16, so a random dummy tag marks itself 15 times out of 16 [estimate from the curve structure]. The dummy key
wrap may be random: a real wrap is CEK plus a hash, uniform in the field.

The envelope hides payment versus change only while payment tags never repeat. With static tags (one discovery key per
counterparty, reused across payments) a tag seen twice marks a payment and a dummy tag never repeats, so an observer
who groups tags across actions labels the payment and the change of every recurring payer-payee pair. The property
therefore depends on per-payment tags (tag k = Poseidon2(TAG_DOMAIN, key, k), or per-pair counters); with static tags
it holds only for a first payment to each counterparty.

Recommendation: the middle option, and reject the wide menu. Make the outputs uniform only together with per-payment
tags, and only if the v2 budget leaves the 2-in-2-out at its LOG_N with it; on today's stack uniformity costs a LOG_N
step on every action.

## 5. One event shape and length per output

Property: `NewNote` (self notes) versus `NewPrivateMemo` (payments) stops showing which output pays.

Mechanism: every output emits one event with leaf, eph.x, tag, wrap and the 7-word ciphertext. Self outputs carry the
dummy tag and wrap of section 4. If the circuit outputs tag and wrap for every slot (as envelope_2x2 does), the event
data is proof-bound; a relayer cannot alter it.

Cost per self output: 2 more public words, about 2.1k gas [estimate: 2 x 301 verify gas per public input, 2 x 512
calldata, 2 x 256 log data]; if the tag and wrap are free witnesses the circuit pays nothing more. Raven indexes the
dummy tag as an unknown tag; the owner still finds its self notes through eph.x as today.

What breaks: today's indexers and the wallet scanner key on the event name; they would read one event. The
2-word inline memo, placed on the payment output only, adds a second length; pad self outputs to it or drop the
asymmetry. Like the envelope, one event shape hides the output kind only under per-payment tags (section 4).

Recommendation: ship with the uniform envelope or not at all: one event shape over two proof shapes still shows the
kind through the public-input layout.

## 6. Batch deposit and N-output shapes

Property: several notes from one deposit, and one spend paying N outputs (payroll).

Mechanism: the generic `assert_conserved<NIN, NOUT>` already exists; an N-output circuit is the transfer_2in input
side with N mint calls. Measured slopes: today's deposit circuit (one compliance-key check and one self mint) is
10,851 gates, and a payment mint costs 4,916 more than a self mint (envelope_2x2 against transfer_2in).

Cost [estimate from those slopes]: a 2-in-8-out payout with 7 payments and 1 change is about 30,785 + 6 x (10.9k +
4.9k), about 126k gates, LOG_N 17. A batch deposit of 4 notes is at most 4 x 10,851, about 43k, LOG_N 16. Each output
adds a frontier insert (about 85k to 160k gas near empty: the measured insert transactions minus 21,000) and 9 to 11
public words.

What breaks: nothing; new verifiers. Interacts with the batch lane: it gives the same gas per output without a new
circuit per N.

Recommendation: do not build fixed N-output circuits now; payroll and batch deposits ride the batch lane (section 7)
first, and an N-output shape is added only if the lane's latency is unacceptable for them.

## 7. The recursive batch lane and aggregation through Nox exits

Property: many user proofs settle with one on-chain verification, same tree, same nullifier set, the one-proof lane
always open.

Mechanism (aggregate_2, measured): an outer circuit runs `verify_proof_with_type` on two production transfer proofs
(recursive target, VK 115 fields, proof 458 fields, 24 public inputs each), pins the transfer VK by hash, and posts
both statements verbatim as public inputs, sharing the compliance key. Barretenberg rejects an inner key whose hash
differs from the pin; on this toolchain that is exercised by the repository's Kage recursion test
(`packages/prover/src/__tests__/kageRecursion.native.test.ts`, "VK Hash Mismatch"), not by an aggregate_2 run. Proves
on native bb only: bb.js does not prove `verify_proof_with_type` circuits.

Apply rule: the pool checks and applies each statement on its own, exactly as it applies a direct transfer (root
known, nullifiers fresh, compliance key current, outputs inserted). A statement whose nullifier is already spent, or
that repeats a nullifier of an earlier statement in the batch, is skipped and the rest apply; each statement is
independently proven, so skipping one cannot affect another. A batch that reverted on one stale member would let any
member (or a user who also submitted directly) stall every batch it joins. To be tested when the lane is built.

Measured: 1,471,237 gates (about 735.6k per inner proof, the same order as Kage's swap_settle), LOG_N 21, 15 to 21 s
and about 2.0 GB native under load, 809,926 verify gas, 1,021,490 for the verify transaction: 510,745 per transfer
against 846,035 direct. With today's per-transfer contract work (about 229k) a batched transfer is about 740k against
1,075,058 direct (-31%) [estimate: contract work unchanged].

Larger batches [estimate, linear in inner proofs]: N = 4, 8, 16 give about 2.9M, 5.9M, 11.8M gates (LOG_N 22, 23, 24)
and about 4, 8 and 16 GB of prover memory (1.31 to 1.45 KiB per gate, measured on Kage's swap_settle). Verify gas grows
about 18.5k per LOG_N step and 301 per public input; each statement adds 22 words (about 11.3k calldata gas). At
N = 16 the verification share is about 84k per transfer, and the contract work (about 229k, mostly the two inserts)
dominates: about 313k per batched transfer [estimate]. Going lower needs a subtree insert: the contract hashes the
batch's 2N new leaves into one subtree (about 2N - 1 Poseidon2 calls) and walks the depth-32 frontier once for its
root, instead of 2N frontier walks. That is still linear in outputs, but each output costs one hash instead of a
frontier insert [estimate, not priced here]. A proof-supplied subtree root would make the contract part constant, but
that is an in-circuit root update, which this design leaves out.

Testing note: `nargo execute` accepts a tampered statement, because the ACVM does not evaluate the recursive
verification; only the backend rejects it (`tamper_aggregate.sh`: the outer proof over a statement with one nullifier
changed fails `bb verify`, the honest one passes). Recursion soundness can only be tested through bb, never
`nargo test`.

Each actor:

- Aggregator (Hisoka first, anyone may run one; a Nox exit as one option): sees only zero-knowledge proofs and
  statements, never witnesses. It can delay or drop a proof, and pick the order within a batch; it cannot forge,
  because every statement is checked on chain as a direct one would be.
- User: picks the lane before proving (the recursive target uses a Poseidon2 transcript, the EVM target Keccak), so
  a proof made for one lane cannot be moved to the other. A user whose batched proof is not included re-proves on the
  EVM target and submits directly; the aggregator has already seen that statement and may still include its own copy,
  and the apply rule makes that harmless (whichever lands first applies, the other is skipped or reverts).
- Chain observer: the lane is visible per action (different entrypoint and proof target), so with both lanes live the
  action metadata splits into two populations; the tree and the nullifier set stay shared. Direct-lane actions
  include exactly the ones an aggregator declined. Wallet default: batch lane for every action that tolerates its
  latency, direct lane on timeout and for exits.
- Attacker: an aggregator bug is a solvency bug, so the outer circuit must post statements verbatim and pin the inner
  VK; it must never recompute or rewrite a statement.
- Nox exit: batching at the exit means the exit never learns who sent what (Nox already hides that) and the batch
  shares a block and an order the exit chose, which weakens timing correlation. The exit earns the fee spread.

What breaks: no fixed rule. A batch shares one block, so a batch of one or two users gives little cover; the
direct lane stays open, so exits are never blocked.

Recommendation: the batch lane is worth building after the subtree insert; the measured data point shows the
verification half of the saving is real (-39.6% at N = 2) but the contract half is untouched without it. Keep the
outer circuit a pure verifier of pinned VKs with statements posted verbatim, and apply statements one by one. Prover
memory caps a flat batch near 16 on a 32 GB server; beyond that a two-level tree whose inner nodes forward statements.

## 8. Batched claim and adaptor rounds

Property: many users' adaptor intents (for example one vault deposit) become one public call, and individual amounts
never touch the public leg.

Mechanism: within a batch, intents for one adaptor action are summed into one call; each user's output note completes
with a pro-rata share. The pro-rata division is computed on chain from the round totals, never inside a claim circuit
(the Aztec Connect claim-proof bug class: a claim circuit that computes its own share can be made to over-claim).

What breaks: thin rounds leak; a round of one is a public action by that user. A minimum participant count is no
privacy bound on its own: an attacker fills a round with its own intents up to the minimum, the victim is then the only
unknown participant, and the round total minus the attacker's amounts is the victim's amount. Async settlement needs a
refund path that never holds funds beyond the 72 h exit bound.

Recommendation: parked until the batch lane and partial notes exist. When built, a round settles only above a minimum
participant count, else every intent refunds, and the count needs a cost behind it that a Sybil filler pays per
intent (a bond on the adaptor leg or a minimum collection window); which one is open until the round is designed.

## 9. Dual proofs for large exits

Post-quantum security is off the Howl roadmap, so the second proof is not a quantum hedge. What it is for now: a second,
independent soundness check on the exits that could drain the pool, against a bug in the proof system implementation
(barretenberg, the UltraHonk verifier generator) or in the pairing setup. A forged UltraHonk proof would pass every
UltraHonk verifier, including the emergency withdraw path's; it would not also pass a hash-based proof of the same
statement.

Mechanism: an exit above a threshold (on a rolling outflow window, since a forger splits under a per-transaction
threshold) also carries a proof of the same statement in a system with different assumptions (WHIR or another
hash-based system, never a second BN254 system). Both proofs come from the same Noir program, so a Noir front-end bug
passes both; that case stays with break-glass.

The 72 h exit bound decides how the fallback works. A shared hourly outflow cap is the wrong fallback: with no fees on
deposit or withdraw an attacker can cycle its own capital through deposit and withdraw to keep the window full, and an
exit larger than 72 times the hourly cap could never finish inside 72 h. The fallback is per exit instead:

- An above-threshold exit that carries both proofs settles at once.
- One that carries only the UltraHonk proof is queued and releases by itself at its own submission time + D, with
  D at most 72 h, counting any hard pause inside that bound. No other user's flow, no governance action and no
  verifier state moves its release time.
- So a second verifier that is removed, never registered, or registered with a bug that rejects valid proofs costs an
  honest large exit at most D, never more.

What that leaves, honestly: under the 72 h rule the second proof cannot stop a forger who is willing to wait D. It
turns a forged large exit into a queued, single-proof exit that is visible for up to 72 h, which is time to pause the
rest of the pool and announce a fix; it bounds the drain rate, it does not prevent the drain. That is the strongest
guarantee dual proofs can give inside the fixed rules.

Cost [estimate from published WHIR Solidity verifier figures]: one WHIR opening 0.90M gas at 80-bit to 2.97M at 100-bit; the 100-bit verifiers exceed
EIP-170 today. Not measured here.

Recommendation: reserve the slot in the exit statement (a second verifier id, empty at launch), specify the per-exit
delay D with its hard release now, and fill the slot when an audited hash-based Solidity verifier fits EIP-170.

## 10. Under the v2 note format

Read against the v2 note format design (`docs/design/note-format-v2.md` on the v2 branch); its prototype circuits
were not measured here.

- Keys move to Grumpkin, where a point is valid exactly when it is on the curve, so the subgroup checks in today's
  spend and mint paths go away.
- Spend authority is one Schnorr signature per action (one two-point MSM, about +1,249 gates [estimate]), so a
  multi-input spend under one key signs once. The shared-key structure measured here is exactly what v2 needs.
- The v2 nullifier is `H_NF([(nk * C_mint).x, psi, leaf_index])`: one variable-base Grumpkin multiplication per input
  (`C_mint` is per note), about +1.4k gates per input [estimate]. transfer_2in then needs the v2 savings to stay in its
  LOG_N class, and the widest join with its parents list at LOG_N 16 drops to about 10 to 11 inputs [estimate:
  15 measured today at about 3,230 gates per input, plus about 1.4k per input and one signature].
- Under v2 a payer cannot compute the payee's nullifier (it needs `nk` or the compliance key), so the payer-side burn of
  section 3 goes away. Compliance still computes every nullifier, so the dummy domain stays required. The v2 real
  nullifier is an arity-3 tagged hash and the dummy an arity-2 one, so the two are also separated by arity.
- The v2 ciphertext is 5 words for a self output and 7 for a payment output; the join's three parents-list words come
  on top of the output's 5.

## 11. Fixed rules

| rule                                       | this design                                                                                                                                     |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| every historical root valid                | unchanged; all shapes prove against any known root                                                                                              |
| withdraw its own circuit                   | kept; every option above leaves withdraw separate                                                                                               |
| `parents` stays                            | two-slot packing for 2 inputs; for the join a commitment plus an encrypted list, both built and measured                                        |
| no fees on shield or unshield              | no fee anywhere in these shapes                                                                                                                 |
| exits never blocked beyond 72 h            | direct lane always open; a single-proof large exit releases by itself at submission + D, D at most 72 h, whatever the second verifier does      |
| one shared pool                            | one tree and one nullifier set for every shape and both lanes; shapes and lanes are visible per action (a metadata cost), the pool is not split |
| nothing can freeze funds in the spend path | the dummy domain removes a payer-side burn; the aggregator can only delay, and the apply rule keeps one member from stalling a batch            |

## 12. Recommendations, in order

1. The dummy rules of section 3 (value 0, separate nullifier domain, real inputs first and strictly ordered) for every
   padded shape.
2. A two-input transfer with one key derivation beside today's one-input transfer (about 1M gas saved whenever no
   single note covers a payment); retire the one-input transfer only if the v2 two-input transfer measures at LOG_N 14,
   since otherwise every one-note payment pays about +23.6k today and more on v2.
3. One large join with its committed and encrypted parents list: 15 inputs on today's stack, resized once the v2
   per-input cost is measured.
4. A small set of padded spend shapes plus withdraw, not a wide menu; uniform outputs only with per-payment tags and
   only if they fit the v2 2-in-2-out budget.
5. The batch lane after a subtree insert; outer circuit = pinned VKs and verbatim statements, statements applied one by
   one; Nox exits may run it.
6. Reserve the second-proof slot for large exits, with a per-exit delay of at most 72 h as the fallback.
7. N-output shapes and batched claim rounds wait for the batch lane.

## Reproduce

From `packages/circuits-experimental/shapes/`, with nargo 1.0.0, anvil, cast and jq on PATH:

```
nargo test --workspace
python3 plant.py
BB=<native bb 5.3.0> SOLC=<solc 0.8.28> ./measure.sh
BB=<native bb 5.3.0> ./tamper_aggregate.sh
```

`measure.sh` writes `target/measure/results.tsv` and per-circuit logs, verifiers, proofs and timing files;
`plant.py` writes `target/plant.log`. The join-width table comes from compiling join_16in with `N_IN` set to each
width (and the list call removed for the right-hand column) and running `bb gates -t evm`.
