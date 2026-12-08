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
an exit. A new kind ships as a replacement verifier at the same id that opens every kind the current one opens.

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

| #   | rule                                                                                                                                         | test                                                                                                                |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| 1   | Plain circuits refuse a non-zero rule at mint and at spend                                                                                   | every plain crate's rule tests; RuleExample (the plain withdraw refuses a rule note)                                |
| 2   | A rule circuit refuses any kind outside its compiled list                                                                                    | `examples/rule_deposit`, `examples/rule_withdraw` (kind 2 refused)                                                  |
| 3   | No rule verifier goes live before the rule withdraw; a live exit verifier is never removed                                                   | RegistryModulesAndExits "the rule slots"                                                                            |
| 4   | The hook root is the current value or the previous one inside its overlap; timelock only; settable after the freeze                          | SpendStatement hook root tests                                                                                      |
| 5   | Root time comes from the pool's stamp; age rules refuse root time 0                                                                          | RuleExample (older root time refused), `shared` and `rule_withdraw` tests, CheckpointRoots, the LazyRoots invariant |
| 6   | The rule withdraw is an exit: open under a soft pause, metered with the plain withdraw, suspended only inside the shared 72 h closure budget | RuleSlots, RuleExample                                                                                              |
| 7   | Break-glass refuses a rule note unless an evaluator covers its kind                                                                          | with break-glass                                                                                                    |
| 8   | A kind number is never reused                                                                                                                | kind and carry pins in Noir and TypeScript                                                                          |
| 9   | A table-reading kind asserts `hook_root != 0` and creates no value                                                                           | with the first such kind                                                                                            |
| 10  | The time word's halves are each below 2^64                                                                                                   | `context.nr` range check; the pool refuses a word of 2^128 or more and a high half other than the stamp             |

## 7. The example rule

`packages/circuits/examples/rule_deposit` and `rule_withdraw` are test-only crates: a relative TIMELOCK minted on the
deposit statement and spent on the withdraw statement, with the plain leaf formula. Their verifiers are generated into
`contracts/test/rule-examples`, outside every deploy path, with VK hashes pinned in `packages/prover/scripts/circuits.js`.
The RuleExample suite proves both with real proofs through the reserved rule slots of the production pool. Gates
(`bb gates`): rule deposit 5,087 (LOG_N 13), rule withdraw 13,382 (LOG_N 14), against 4,806 and 13,085 for the plain
circuits.
