# @hisoka/wallet-runtime

The chain side of a Howl wallet: pool reads over JSON-RPC, the pool's logs over a stable head, and the submission
of a proven action to DarkPool.

- `RpcChainReader` reads the pool's leaf count, latest checkpoint, known roots and compliance key, each pinned to one
  block by its hash (EIP-1898).
- `RpcLogSource` and `readAtStableHead` read pool logs filtered by address and topic0 only, so the node never learns
  which notes a wallet holds, and refuse a range a reorg moved under them.
- `preparePoolCall` encodes a proven deposit, withdraw, transfer, join or split for its entrypoint with the bound
  context its proof commits to, checks the statement against the pool's layout (length, canonical words, the
  withdraw recipient) and names the nullifiers and leaves the action spends and inserts.
- `DirectSubmitter` simulates the call first, so a call the pool would refuse comes back with the pool's error name
  and is never broadcast, then sends it with the gas estimate plus the checkpoint headroom and waits for its receipt.

`validateChainConfig` takes every value from app config; `HARDHAT_CHAIN_CONFIG` is the one preset, for a local chain.
Note discovery, restore and transaction planning live in `@hisoka/wallets` (`/state`, `/tx`).

## `@hisoka/wallet-runtime/client`

`HowlClient` is a whole wallet on one pool: each action reads the pool's history, restores the wallet from the seed
against it (every keystore the pool trusted included), assembles the action with `@hisoka/wallets`, proves it with the
injected `ClientProver` and lands it through `DirectSubmitter`. `runUserPath`
runs deposit, a transfer to a diversified address, split, join, withdraw and a keystore-account spend, then opens a
second client from the seed alone and checks the restore against every note the run minted.
`packages/evm-contracts/scripts/howl-client.ts` is the command line (`status`, `path`), with `@hisoka/prover` proving
locally; the local deploy rehearsal runs it before and after a keystore failover. The command line acts on any chain
other than the local development chain (31337) only when `--chain-id` names the pool config's chain. New keystore
accounts go on the pool's own keystore, which its spends read again when a failover ends. An action whose state another
user's transaction moved is rebuilt on a fresh sync, up to `RACE_ATTEMPTS` times.

**The prover answers, the wallet decides.** Before anything is sent, the client compares every public word of a returned
proof with the words it computed from its own assembly (`depositStatement` and the others in `@hisoka/wallets/tx`), for
deposits, registrations, transfers, splits, joins and withdraws. Any difference is refused as `PROOF_MISMATCH`. A
`ClientProver` says where it runs. One with `runsOn: "remote"` needs `delegation` terms: every action then carries an
expiry `actionLifetimeSeconds` after the synced block, within the keystore's root window, each witness passes
`assertWitnessDelegable` before it leaves the device, and a witness that carries an account's `acc_secret` (its spends
and its registration) leaves only with `revealAccountSecret`. The client cannot check where a prover runs: whoever
wires a prover package in vouches for the `runsOn` it states. A payment to an address with an expiry binds that expiry,
or the delegation's when it comes first.

**A deposit's approval.** A deposit asks for the token approval only after that comparison and after the pool's own
verifier accepted the proof in an `eth_call`, which costs no gas and needs no allowance; a refusal is `PROOF_INVALID`.
It approves exactly the deposited value and sets a smaller allowance to 0 first, unless the token refuses an approval of
0; it then raises the allowance directly and says so. When the deposit does not follow, or the approval after the
clearing fails, the error says what was changed and what allowance is left.

**What an action came to.** A pool action names no sender, so any account can land a copy of one it saw before it was
mined. Unless the client's own transaction was included, it reads the pool's logs for the action that spent its note
(for a deposit, for the one that made its outputs) and compares every output, and a withdraw's recipient, with its own
words:

| The chain shows                                     | The client                                                                               |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| the same action                                     | returns it as landed, with the hash, block and gas of the transaction that landed it     |
| it, but not its receipt                             | `ON_CHAIN`: never send it again                                                          |
| another action on that note                         | `NOTE_SPENT`, with that transaction, which may be an earlier attempt                     |
| nothing, and it may yet land                        | `OUTCOME_UNKNOWN`: sync before you repeat it, and repeat a spend from the same note only |
| nothing, and this wallet's transaction did not land | `SUBMISSION`: refused by the signer or the simulation, or reverted                       |

A `SUBMISSION` is final for this wallet's transaction only. Whoever saw the call of a spend (the node, a remote prover,
anyone after a revert) can still send it, so repeat that spend from the same note: only one of the two can land. A
deposit has no such guard. One repeated while an earlier attempt may still land can be word for word the same deposit;
then both land and are paid, and the wallet holds two notes. When the client finds the earlier one on chain it returns
that one as landed, and its log names what may still land beside it.

When the chain cannot be read, the error keeps the first outcome and adds that. A transaction the client builds itself
(an approval, a checkpoint, a registration) is called reverted only on a receipt that says so; one its account sped up
counts under the new hash, and every wait ends after `receiptTimeoutMs`. Each registration is on record before its proof
is asked for, and one that landed without an answer comes back as `ON_CHAIN` from the next `registerAccount`.

**What a withdraw paid.** `withdraw` returns `payout`: what the recipient got at once and, when the pool booked the
payout, the exit queue's address, the payout's id and value, and the time from which anyone may call `release(id)`. The
client warns before the proof when the value is above what the pool still pays at once.

**When a keystore account may be paid.** `nextAddress`, `settleAccount` and `deposit` refuse an account whose live key
is not this wallet's, in the keystore the pool reads now or the one it reads outside a failover: its notes could not be
spent from here. `nextAddress` and `deposit` also take an account only once its registration is settled: at or below
the node's finalized block (`accountDepth`, default `"finalized"`; 0 on the local development chain;
`--account-depth` on the command line). The client reads block headers for that, so a node that prunes old state serves
it. Every keystore mutation names the keystore's one root, so a reorganisation that lets another one land first makes
the registration revert, while a deposit or payment to the account names no keystore and still lands. A stranger can
then take the slot, and no registration gives that account back. A final block is the depth that rules this out on
every chain; a chain whose RPC names none takes a block count. `settleAccount` waits for that depth and, when the
registration went off the chain, sends it again at the same slot and number, which gives the same account.
`registerAccount` does the same before it opens the next account. The client keeps the slot and number of each
registration it sends in `store`; pass a durable `RuntimeStore` to keep them across sessions.

**Roots under traffic.** A spend proves under the pool's latest saved root that covers its note. The client saves a
checkpoint only when the note is newer, and reads the pool again after it, so leaves other users insert around it
change nothing. A checkpoint that fails while the tree moves is sent again, one the signer refuses is not. Every
attempt spends the note the first one found at the named leaf: when a reorganisation puts another note there, the
action is refused. Every transaction the client builds itself gets its gas estimate plus a quarter and 50,000 gas, a
checkpoint the pool's checkpoint headroom on top.
