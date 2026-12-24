# Freeze triggers: the Howl test pool on Ethereum Sepolia

This note is the published trigger page the freeze Safe of the Sepolia test pool answers to. The deployment record
names it, with its sha256 digest, as `GUARD_FREEZE_TRIGGERS`. The mechanism is in `docs/design/guards.md` section 6.

## What the freeze is

The freeze is a time-boxed emergency hold on the pool. It is held by the freeze Safe, a 2-of-3 Safe of its own
(`GUARD_FREEZE_SAFE` in `packages/evm-contracts/deploy-config/sepolia.json`), and by two-share one-time secrets when
governance sets their root. A freeze moves, redirects and takes no one's funds, and it ends by itself.

While a freeze runs:

- New deposits, transfers, splits, joins, settlements and escrowed payments wait.
- Withdrawals and escrow completions wait only inside the pool's shared exit-closure budget: at most 72 hours per
  closure episode, then 72 hours open before the next episode can start. The hard pause and every exit-verifier
  suspension draw on the same budget, so no combination of them keeps withdrawals shut longer. A freeze raised during
  those 72 open hours holds the other actions only.
- When the closure episode ends, withdrawals reopen under the pool's published daily outflow limits, while the freeze
  continues.
- Payouts already booked in the exit queue pay on schedule, and refunds of unclaimed escrows pay under the same
  outflow limits as every other payout.

**Next milestone.** Once the hash-only exit covers every note, a freeze on the capped mainnet may also hold
proof-verified withdrawals for its whole window, since every owner can still leave through the hash-only exit, which
no freeze holds. That step arrives as a public, timelocked upgrade. The test pool runs the shared-budget rule above.

## Conditions (any one is enough)

**C1. Unbacked spend.** The compliance view shows a spent nullifier that matches no note, or an exit whose value no
note covers.

**C2. Demonstrated forgery.** Anyone shows a proof that the live verifier of a Howl circuit accepts for a false
statement, as a transaction on a public fork of the chain or a reproducible script against the deployed bytecode.

**C3. Confirmed break upstream.** A soundness bug in the Groth16 prover or verifier or in the circom compiler, or a
published break of BLS12-381 or Jubjub discrete logs or of the pairing behind the verifier, affects a deployed Howl
circuit or verifier, confirmed by the upstream maintainers or reproduced by us.

**C4. Exploit in progress.** A contract bug in a Howl entry or exit path is being used, shown by a reproducing fork
transaction.

**C5. Second-proof disagreement** (once the second-proof gate is live). A withdraw that the first verifier accepts
gets no valid second proof while other withdraws above the threshold do, shown by repeated refused attempts.

**Alongside C1 or C2 in a circuit other than withdraw,** the guardian also removes that circuit's verifier, which stops
new notes from being created through it. Notes a forged proof already created are notes in the tree, and the pool cap
bounds that case.

**Two other instant powers** leave an open escrow to its refund, which pays the payer back: a removal of the posting
verifier, and a revocation of the compliance key the escrow's core was minted under.

**A compromised governance, guardian or council key is answered by cancelling the queued operation in the timelock.**
Users keep their exit open to leave before any queued governance change lands, so the freeze stays reserved for the
conditions above.

## Evidence

Every freeze names one condition and carries the keccak-256 hash of an evidence bundle, which the pool emits in its
`Frozen` event. The freeze holders publish the bundle in this repository, next to this note, within 24 hours,
signed by at least two of them:

| condition | evidence                                                                                                                                     |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| C1        | The nullifier or exit transaction, and the compliance key holders' signed statement that no note matches it. No note contents are disclosed. |
| C2        | The accepted false statement, the proof bytes, the verifier address and the fork transaction or script.                                      |
| C3        | The advisory or paper, the affected component and version, and our reproduction or the maintainers' confirmation.                            |
| C4        | The exploit transaction or fork reproduction, and the affected function.                                                                     |
| C5        | The refused transactions and the statement words they lacked a second proof for.                                                             |

Governance ends early a freeze whose bundle is still unpublished after 24 hours. The record stays on chain.

## Length, spacing and sunset

- A freeze lapses by itself 8 days after it starts, so a verifier replacement through a 7-day timelock lands while it
  runs. On the test pool the timelock delay is 1 hour.
- The freeze Safe may end a freeze early; the next can then start 7 days later. Governance may end one early through
  the timelock; the next can then start at once. After a freeze lapses, the next can start 7 days later.
- A freeze that fails to land may be resubmitted at once; a running freeze refuses another, so retries never stack.
  A refused secret reveal has used its secret, so a retry uses a new one.
- When the same condition persists after a freeze lapses, the next freeze cites new evidence: a new instance, or proof
  that the condition persists.
- The freeze power ends 180 days after the deploy, a date written into the pool by the opening governance batch.
  Governance can end it earlier, once and for good. Only an implementation upgrade through the timelock extends it,
  and that upgrade is public for the whole timelock delay.

## What the freeze leaves untouched

A freeze never moves, redirects, cancels or takes a note, a booked payout or a refund, and never changes a verifier, a
cap, a limit or a key. Withdrawals wait only inside the shared 72-hour closure budget.
