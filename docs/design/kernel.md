# Kernel reservations: rule slots, root time and exits

The kernel is what stops changing at the sunset (`freezeKernel`, which ends implementation upgrades). After it no
entrypoint, statement, storage slot or event can be added, so everything a rule note needs from the pool exists before
it. This note lists what is built, what is reserved and how a rule is added later. Rules are designed for Ethereum L1:
an L2 deployment first re-prices keystore root contention (`docs/design/keystore.md`), whose cost scales with the
chain's gas price and block rate.

## 1. Circuit ids and rule slots

`contracts/libraries/CircuitIds.sol` is the one source of ids for the pool, its admin library and the verifier
registry. Every id is below 16, so the pool's 16-bit suspension mask holds any exit id; an id is a circuit when it has
a statement length.

| id  | circuit                    | statement               | exit | proof-time window                 |
| --- | -------------------------- | ----------------------- | ---- | --------------------------------- |
| 0   | deposit                    | 12 words                | no   | none (no time word)               |
| 1   | withdraw                   | 18                      | yes  | keystore window only              |
| 2   | transfer                   | 26                      | no   | keystore window only              |
| 3   | join                       | 16                      | no   | keystore window only              |
| 4   | split                      | 22                      | no   | keystore window only              |
| 5   | posting                    | reserved, no length yet |      |                                   |
| 6   | dual proof for large exits | reserved, no length yet |      |                                   |
| 8   | rule deposit               | 12                      | no   | none                              |
| 9   | rule withdraw              | 18                      | yes  | 15 minutes, never after the block |
| 10  | rule transfer              | 26                      | no   | 15 minutes                        |
| 11  | rule join                  | 16                      | no   | 15 minutes                        |
| 12  | rule split                 | 22                      | no   | 15 minutes                        |
| 13  | rule posting               | reserved, no length yet |      |                                   |

A family's rule id is its plain id with bit 3 set. A rule verifier proves its family's statement exactly, so the rule
note uses the same entrypoint, the same public inputs and the same events as a plain note.

**Dispatch.** Each entrypoint passes its plain id. The admin library rebuilds `bound_params_hash` for that id and, only
when it does not match the proof's word 0, for the family's rule id; the matching id picks the verifier. The circuit id
is a word of the bound keccak, so a proof binds exactly one id and a plain spend pays one keccak as before. Reserved ids
take no verifier (`UnknownCircuitId`) and read as zero through `verifier(id)`.

**Proof-time window.** A rule spend takes a proof time `now` that is not after the block and at most 15 minutes before
it (`ProofTimeOutsideWindow`). Inside a rule circuit, then, an "after T" check on `now` never opens early, and a
"before T" check reads a time within 15 minutes of the block. Plain spends keep the keystore window alone (6 h back,
15 minutes ahead), so a slow relay path stays usable for them.

**Rule slots start empty.** The registry activates a rule verifier other than the rule withdraw only once the rule
withdraw is live (`RuleExitNotLive`), and the live verifier of an exit id is never removed, so a rule note always has
an exit. Every rule registration declares its kind mask (bit k for each kind k it opens or mints; plain ids declare
none). A rule verifier goes live only for kinds the live rule withdraw opens (`KindsNotOpenable`), and the rule withdraw
is replaced only by one that opens every kind the live one opens (`RuleExitNarrows`), at genesis as at `activate`. A
new kind therefore ships as a rule withdraw replacement first, then as the verifiers that mint it. The mask is
governance's assertion, like the key hash: it stops a mistaken activation, never a verifier that lies about its kinds.

## 2. Kinds and carry rules

`conditions_hash = H_RULE([kind, w0, ..., w7])`, unused words 0. Numbers and carry rules are constants in
`shared/src/rule.nr` and `wallets/src/note/rule.ts`, pinned in tests in both. A number, once shipped, is never reused;
10 and 11 are held for parked kinds and named nowhere in code.

| #   | kind                      | carry    |
| --- | ------------------------- | -------- |
| 1   | TIMELOCK `[T_abs, delta]` | consumed |
| 2   | HTLC                      | consumed |
| 3   | INHERIT                   | consumed |
| 4   | CLAWBACK                  | consumed |
| 5   | VESTING                   | updated  |
| 6   | POLICY                    | kept     |
| 7   | CIRCLE                    | kept     |
| 8   | ESCROW                    | consumed |
| 9   | ORDER                     | updated  |
| 12  | ALL_OF                    | per part |

Consumed: each output carries no rule or one the spending circuit may mint. Kept: every output to the same owner keeps
the rule. Updated: the remainder keeps the rule with updated words. Per part: each part carries its own way.

TIMELOCK opens once `now >= T_abs` and, when `delta` is non-zero, once `now >= root_time + delta` with `root_time` not 0. The root a note is proven under already held the note, so the second check means the note is at least `delta` old.

## 3. Root time

Every spend statement carries `time = now + root_time * 2^64`. The pool requires `root_time` to equal its stamp of the
statement's root, which the known-root check already reads, and passes `now` to the keystore. Every root the pool saves
carries the block time it was saved at, the genesis root included; `rootStamp` returns 0 only for an unknown root. Rule
circuits still refuse a root time of 0.

## 4. Hook root

One governance value, 0 at launch, set only by the timelocked upgrader role and still settable after the freeze. A
spend's `hook_root` must equal it, or the previous value while its 6 h overlap runs; a change is refused while an
overlap runs. A table-reading kind asserts `hook_root != 0` and refuses any table entry that creates value.

## 5. Storage namespaces

| namespace                     | state                                                                                                                                            |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `hisoka.darkpool.context`     | built: keystore, hook root, previous hook root and its overlap end                                                                               |
| `hisoka.darkpool.transitions` | reserved, not declared by any contract; a transition table built after the freeze is its own contract and reaches the pool only as the hook root |

No exclusion namespace exists. The storage-layout test lists every declared namespace and checks that the reserved one
is distinct from all of them and reads zero.

## 6. Fail-closed rules

| #   | rule                                                                                                                                                       | test                                                                                                                |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| 1   | Plain circuits refuse a non-zero rule at mint and at spend                                                                                                 | every plain crate's rule tests; RuleExample (the plain withdraw refuses a rule note)                                |
| 2   | A rule circuit refuses any kind outside its compiled list                                                                                                  | `examples/rule_deposit`, `examples/rule_withdraw` (kind 2 refused)                                                  |
| 3   | No rule verifier goes live before the rule withdraw or for a kind it does not open; the rule withdraw never narrows; a live exit verifier is never removed | RegistryModulesAndExits "the rule slots"                                                                            |
| 4   | The hook root is the current value or the previous one inside its overlap; timelock only; settable after the freeze                                        | SpendStatement hook root tests                                                                                      |
| 5   | Root time comes from the pool's stamp; age rules refuse root time 0                                                                                        | RuleExample (older root time refused), `shared` and `rule_withdraw` tests, CheckpointRoots, the LazyRoots invariant |
| 6   | The rule withdraw is an exit: open under a soft pause, metered with the plain withdraw, suspended only inside the shared 72 h closure budget               | RuleSlots, RuleExample                                                                                              |
| 7   | Break-glass refuses a rule note unless an evaluator covers its kind                                                                                        | `BreakGlassCost.bench.ts` (rule note refused); with break-glass                                                     |
| 8   | A kind number is never reused                                                                                                                              | kind and carry pins in Noir and TypeScript                                                                          |
| 9   | A table-reading kind asserts `hook_root != 0` and creates no value                                                                                         | with the first such kind                                                                                            |
| 10  | The time word's halves are each below 2^64                                                                                                                 | `context.nr` range check; the pool refuses a word of 2^128 or more and a high half other than the stamp             |

## 7. The example rule

`packages/circuits/examples/rule_deposit` and `rule_withdraw` are test-only crates: a relative TIMELOCK minted on the
deposit statement and spent on the withdraw statement, with the plain leaf formula. Their verifiers are generated into
`contracts/test/rule-examples`, outside every deploy path, with VK hashes pinned in `packages/prover/scripts/circuits.js`.
The RuleExample suite proves both with real proofs through the reserved rule slots of the production pool. Gates
(`bb gates`): rule deposit 5,087 (LOG_N 13), rule withdraw 13,382 (LOG_N 14), against 4,806 and 13,085 for the plain
circuits.

## 8. Exits

**Rule notes under the hatch.** A rule note leaves through the rule withdraw on the `withdraw` entrypoint. It is in
`EXIT_CIRCUITS`, so it is open under a soft pause, draws on the same per-asset outflow meter as the plain withdraw, and
can be suspended only inside the one closure episode that the hard pause and every exit suspension share (72 h at most,
then a 72 h cooldown). Its live verifier is never removed. Every withdraw passes the plain withdraw's exit check
before dispatch, so suspending the plain withdraw (id 1) also shuts the rule withdraw, inside the same episode;
suspending the rule withdraw (id 9) shuts rule notes only. A rule's own condition, such as a lock time not yet
reached, is a term of the note chosen when it was minted, not a closure; wallets refuse lock words of 2^64 or more and
show the unlock time before accepting a rule note. A rule spend must be proven at most 15 minutes before its block,
so a wallet or relayer whose transaction misses that window re-proves before resubmitting.

**Across a compliance-key rotation.** A spend statement names the current compliance key (or the previous one inside
its 7-day overlap); the input's own mint key stays a private witness of the nullifier. A note minted before a rotation
therefore exits after the overlap ends, also through the hatch during a soft pause, with its change minted under the
current key (`HatchRotation` test, real proofs). A rotation is allowed during a pause.

**Exit ids.** Every circuit id is below 16 and the suspension mask is 16 bits, so every exit id the registry can name
fits the mask; no id is added after the freeze. Ids 5 (posting), 6 (dual proof) and 13 (rule posting) have no
statement length, so they take no verifier after the freeze either: the freeze checklist has each of them filled or
recorded as abandoned.

## 9. Dual-proof slot for large exits (reserved)

Id 6 is reserved with no statement length, so no verifier can take it before its statement is fixed. When built, the
gate works as follows:

- The second proof's statement is one word, `keccak256(abi.encode(circuitId, publicInputs)) mod p` of the withdraw it
  backs, so any second proof system can attest any withdraw shape.
- The threshold meters cumulative per-asset outflow per window, like the hatch meter, never the size of one withdraw:
  a withdraw has a change output, so a per-withdraw threshold is bypassed by exiting in chunks.
- Removal switches the requirement off: a removed or never-added dual verifier means no second proof is required, so
  its removal can never hold an exit. Only the governor removes it, through its delay, because an instant removal by the
  guardian would relax a safety check.
- A suspension of the dual verifier joins the shared closure episode and holds only outflow above the threshold, until
  the episode ends.
- Threshold changes are timelocked. The second prover must be public and runnable by any user before the threshold is
  turned on.

What remains to build: the threshold and on/off flag (packed beside `closureEndsAt` so withdraws pay no new cold read
while it is off), the `attestation` argument on `withdraw`, and the registry's exit-gating category. Each changes the
withdraw entrypoint or the exit storage layout, so they land together with the chosen second verifier, before the
freeze.

## 10. Break-glass on the current format (priced)

Break-glass is the proof-free exit after a declared cryptographic emergency: the owner reveals the note opening and
signs with the spend key, and the contract checks what a proof would have. It is priced, not built; it lands before the
freeze as linked libraries. `BreakGlassCostHarness` (test only) checks one key-owned note: core and leaf, the depth-32
lean path against a root saved before the emergency, `owner = H_OWNER(AK.x, AK.y, NK.x)`, the nullifier
`H_NF((w*C_mint).x, psi, leaf_index)` and a Grumpkin Schnorr signature by `AK`. The scalar `w` is either revealed
(`w*G` must equal `NK`) or kept hidden behind a Chaum-Pedersen proof that `NK` and `w*C_mint` share a discrete log.
It refuses a rule note. Gas from `BreakGlassCost.bench.ts` over two runs (random keys, so curve costs vary):

| case                                        | gas                    |
| ------------------------------------------- | ---------------------- |
| exit, scalar revealed, 32 non-zero siblings | 2,038,585 to 2,089,396 |
| exit, scalar hidden, 32 non-zero siblings   | 2,363,273 to 2,381,103 |
| exit, scalar revealed, 20 non-zero siblings | 1,808,029 to 1,826,948 |
| exit, scalar hidden, 20 non-zero siblings   | 2,133,089 to 2,141,198 |
| one Grumpkin scalar multiplication (tx)     | 362,282 to 364,175     |
| one Schnorr verification (tx)               | 515,982 to 531,099     |
| one Chaum-Pedersen verification (tx)        | 978,620 to 1,036,402   |
| one Poseidon2 permutation, inline / linked  | 19,727 / 20,540        |

These figures are a lower bound: the harness is one 32,338-byte contract compiled at optimizer runs 1,000,000,
over the 24,576-byte EIP-170 limit, so the deployed form splits into linked libraries and adds their call overhead.
The same harness at optimizer runs 1 (the deploy-size setting) measured 3,232,905 gas revealed and 3,715,526 hidden at
depth 32, 2,872,144 and 3,370,965 at depth 20. A split layout prices between the two plus its linked-call overhead;
every figure here fits one transaction. An account owner adds its keystore leaf and depth-20 path, about 23 more
permutations, against a keystore root recorded when the emergency is declared. Once `burnLaunchControl` runs nobody can
declare an emergency, so break-glass is unreachable from then on; verifier replacement and the dual proof remain.

## 11. Home chain

The kernel is designed and priced for Ethereum L1: 12 s blocks, L1 gas prices, and the timelock and window lengths
above. Any L2 deployment first re-prices keystore root contention, whose cost to an attacker scales with the chain's
gas price and block rate, and checks the sequencer's ordering rule.

## 12. The router after the freeze

After `freezeKernel` the verifier registry still registers and activates verifiers, but only into the existing ids
(no id is added after the freeze), only through the timelocked governor, and only once the exact call was announced
on the registry at least 30 days earlier (`POST_FREEZE_MIN_DELAY`). Settlement modules follow the same notice. A rule
verifier can therefore join its reserved slot after the freeze, and a reserved id with no statement length stays
refused.
