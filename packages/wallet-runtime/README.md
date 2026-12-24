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

- `RuntimeStore` is the wallet's durable storage. `BrowserStore` keeps it in IndexedDB, each batch one transaction, and
  `holdWallet` lets one tab at a time use a wallet. `SealedStore` goes over it for private rows: AES-GCM under a key
  expanded from the seed's state key, with row names that show neither a nullifier nor a payee.

`validateChainConfig` takes every value from app config; `HARDHAT_CHAIN_CONFIG` is the one preset, for a local chain.
Note discovery, restore and transaction planning live in `@hisoka/wallets` (`/state`, `/tx`).

## `@hisoka/wallet-runtime/client`

`HowlClient` is a whole wallet on one pool. Each action reads what the pool added since the last read, restores the
wallet from the seed against it (every keystore the pool trusted included), assembles the action with `@hisoka/wallets`,
proves it with the injected `ClientProver` against the pool's last saved root, and lands it. Its inputs:

- `source` and an optional `spare`: a node that stops answering is replaced by the other and named in the progress events.
- `history`: a `HistorySource` that serves the pool's rows with their tree. The client compares its leaf count and root
  with the chain before it uses them, and reads the logs itself when they differ or the source is away.
- `submitter`: a `SubmitterPort` that lands proven actions, such as a relayer. A relayed action is bound to no account, is
  read back from the pool's own log, and never touches the wallet's account. Without one, the wallet's account sends.
- `store`: a `RuntimeStore` for what the seed cannot give back: the next unused address, the payment tries already
  counted, the account counters and the action in flight. That action is written before it is sent, so a reload finds it
  and the wallet refuses a second one until the first has landed or lapsed.
- `paid`: exits that land a payment or a cash out for a fee from another note, when a call names one (below).

`HowlWallet` is the client by amount, the calls a page makes (`WalletCalls`): `newAddress`, `balance`, `shield`, `pay`,
`cashOut`, `estimateFee`, `payWithFee`, `cashOutWithFee`, `pending`, `sendPending` and `connect`. It picks the notes over
`planSpend`, merges them when one does not cover the amount, splits a restored wallet's old note before that note pays
anyone, and says so in its progress events.
It reads the pool's caps and what can still leave today before it proves anything, and answers a cash out with "paid" or
with the time the payout queue releases it. A repeat of a call whose result was open is held back once when the first one
landed.

## Paying an exit from a note

`payWithFee` and `cashOutWithFee` do what `pay` and `cashOut` do, landed by an exit of the Nox mesh that another note of
the wallet pays. Neither the public account nor a relayer sends anything. `paid` names the exits (`meshExits` of
`@hisoka/nox-transport`), the pool's `HowlPaymentAdapter` and the token the exits take, one of the wallet's `tokens`.

```js
const { token, fee, max } = await wallet.estimateFee("pay"); // an exit's price now, and a limit to agree to
const sent = await wallet.payWithFee("hUSD", 30_000_000n, to, max); // sent.fee is what the note paid
```

- **What it costs is said first.** `estimateFee` asks an exit with nothing proven. During the call the progress step
  `fee` carries the exact amount before anything is sent, and an exit that asks more than the limit gets nothing
  (`FEE_TOO_HIGH`).
- **The action and its fee are one transaction.** The wallet proves its action for the payment adapter alone, then the fee
  for the exit's quote. Both land or neither does, and a refused payment costs nothing.
- **Paid once.** The payment id, the salt and the fee note are stored before the first exit is asked. `sendPending` goes
  to the exits again with the same three, also after a reload, so no two tries can both settle, and answers with the fee.
  What landed is read from the pool's own log, by the same rules as a relayed action, and `pending` then names the fee
  too.
- **A repeat spends the same note.** The call names the payment adapter as its sender, not who pays the fee, so an exit
  that saw it can land it later for a fee from a note of its own. Until it expires or its own note is spent, the wallet
  takes that note first for a repeat, also when the fee note has gone elsewhere: one of the two lands at most.
- **A refusal ends one try.** The exits' last answer is no word on an earlier one. Once a fee was proven for the call, an
  error says that an exit may still send it. `sendPending` keeps an earlier execution on file and starts no other while it
  may settle (`UNCONFIRMED`, with the time). When the price has risen above the limit agreed to (`FEE_TOO_HIGH`), the
  action waits for a lower price or its expiry.
- **The price follows the pool's size.** The gas limit holds until the pool has at least doubled. When it outgrew the
  limit before the payment landed, nothing was paid, and the wallet asks for a new quote with the same proof.
- **Two notes.** The fee comes from another note than the payment. The wallet picks the smallest that fits each. With one
  note for both, the relayer splits it first, and the progress says `preparing` with `why: "fee"`. Without a relayer only
  the public account could split, merge or save a root, which would show that account beside the notes: the wallet then
  sends nothing and says so (`NO_FEE_NOTE` for a missing second note), and shielding or receiving a second note is the way
  on.
- **Who sees what.** The exit learns that somebody asks for a price, then the whole transaction, as every sender does. The
  node behind `preflight` simulates it first and sees the same, so choose one the wallet trusts, such as `transport.rpc`.
  The chain shows more than for a relayed action: the nullifiers of the action's note and of the fee note stand in one
  transaction, so both notes are seen to belong to one wallet, and the exit, the fee's token and its exact amount are
  public, beside one more sealed change note.

## In a page

A restore of 100 notes takes about 2 seconds of hashing, so a page runs the wallet in a worker:

```js
// wallet.worker.js
import {
  HOWL_SEPOLIA,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { BrowserProver, parseProverManifest } from "@hisoka/prover/browser";

const prover = new BrowserProver({
  files: `${location.origin}/prover`,
  manifest: parseProverManifest(__PROVER_MANIFEST__),
});
serveWallet(
  (ask) => openBrowserWallet({ network: HOWL_SEPOLIA, prover, ...ask }),
  self,
);
```

```js
// the page
import {
  openPageWallet,
  savedPhrase,
  newPhrase,
} from "@hisoka/wallet-runtime/page";

const wallet = await openPageWallet({
  worker: new Worker(new URL("./wallet.worker.js", import.meta.url), {
    type: "module",
  }),
  phrase: (await savedPhrase()) ?? newPhrase(),
  progress: (at) => show(at),
});
await wallet.connect(
  await new BrowserProvider(window.ethereum, "any").getSigner(),
);
```

- `@hisoka/wallet-runtime/browser`: the whole wallet, for the worker. `scripts/browser-bundle.mjs` bundles it for a browser
  target with no alias and no shim, and `@hisoka/prover/browser` is the prover that goes with it: it proves on the
  device (`runsOn: "device"`) from the files `packages/prover/scripts/browser-site.mjs` writes, served at `/prover`, each checked against the manifest the build puts into the page.
- `@hisoka/wallet-runtime/page`: the page's side, without proving code.
- `@hisoka/wallet-runtime/fake`: `FakeWallet`, the same calls in memory, for building screens offline. One test holds the
  wallet, the wallet in a worker and the stand-in to the same answers.

`browser-check/` runs the parts in a real Chromium (`npm ci`, then `node check.mjs prover`, `store`, `page`,
`dev` or `live`); its
`howl.vite.js` holds the bundler settings a page needs, and `src/wallet.worker.js` is such a worker. `live` shields, pays
and cashes out on the deployed Sepolia pool (testnet only) over a local anvil fork with fresh keys; `run-live.mjs` lists
its settings. `page` holds what a browser does around the wallet: two tabs on a first visit, the back button, a prover
closed halfway. `scripts/pool-rows.mjs` writes the pool's older rows to a file a page can serve, so a first visit asks the
node for the newest blocks alone. `HOWL_SEPOLIA` is a testnet deployment with test tokens.

## The command line

`runUserPath` runs deposit, a transfer to a diversified address, split, join, withdraw and a keystore-account spend, then opens a
second client from the seed alone and checks the restore against every note the run minted.
The command line is its own entry,
`@hisoka/wallet-runtime/cli`; `packages/evm-contracts/scripts/howl-client.ts` runs it (`status`, `path`) with
`@hisoka/prover` proving locally; the local deploy rehearsal runs it before and after a keystore failover. The command line acts on any chain
other than the local development chain (31337) only when `--chain-id` names the pool config's chain. New keystore
accounts go on the pool's own keystore, which its spends read again when a failover ends. An action whose state another
user's transaction moved is rebuilt on a fresh sync, up to `RACE_ATTEMPTS` times.

**The prover answers, the wallet decides.** Before anything is sent, the client compares every public word of a returned
proof with the words it computed from its own assembly (`depositStatement` and the others in `@hisoka/wallets/tx`), for
deposits, registrations, transfers, splits, joins and withdraws. Any difference is refused as `PROOF_MISMATCH`. A
`ClientProver` says where it runs. Every action expires 30 minutes after it is built. One with `runsOn: "remote"` needs
`delegation` terms: an action then expires `actionLifetimeSeconds` after the synced block when that is sooner, within
the keystore's root window, each witness passes `assertWitnessDelegable` before it leaves the device, and a witness that
carries an account's `acc_secret` (its spends and its registration) leaves only with `revealAccountSecret`. The client
cannot check where a prover runs: whoever wires a prover package in vouches for the `runsOn` it states. A transfer to an
address that stops taking payments sooner expires with that address.

**A deposit's approval.** A deposit asks for the token approval only after that comparison and after the pool's own
verifier accepted the proof in an `eth_call`, which costs no gas and needs no allowance; a refusal is `PROOF_INVALID`.
It approves exactly the deposited value and sets a smaller allowance to 0 first, unless the token refuses an approval of
0; it then raises the allowance directly and says so. When the deposit does not follow, or the approval after the
clearing fails, the error says what was changed and what allowance is left.

**What an action came to.** A deposit, and a spend the wallet's own account sends, names that account, so nobody else can
land it. A relayed spend names nobody, and any account can land a copy of one it saw before it was mined. After a
relayed action, and whenever its own transaction was not included, the client reads the pool's logs for the transaction
that spent its note and compares every output, and a withdraw's recipient, with its own words:

| The chain shows                              | The client                                                                            |
| -------------------------------------------- | ------------------------------------------------------------------------------------- |
| the same action                              | returns it as landed, with the transaction that landed it                             |
| another action on that note                  | `NOTE_SPENT`, with that transaction, which may be an earlier attempt                  |
| nothing, and it may yet land                 | `UNCONFIRMED`: the wallet starts nothing new until it shows or expires                |
| nothing, and the relayer says it was refused | `SUBMISSION`; anyone who saw the call may still send it, so repeat from the same note |
| another action on the note that pays the fee | `NOTE_SPENT`; the call itself may still land, so repeat from its own note             |
| nothing, and the account's own one failed    | `SUBMISSION`, or `DECLINED` when the account turned it down                           |

An action whose result was open stays in the store with its call, so a later session settles it, and a repeat of one that
landed meanwhile is held back once as `EARLIER_LANDED`. When the chain cannot be read, the error keeps the first outcome
and adds that. A transaction the client builds itself (an approval, a checkpoint, a registration) is called reverted only
on a receipt that says so; one its account sped up counts under the new hash, one its account replaced is named as such,
and every wait ends after `receiptTimeoutMs`.

**What a withdraw paid.** `withdraw` returns `payout`: null when all of it was paid at once, else the exit queue's
address, the payout's id and value, and the time from which anyone may call `release(id)`, or `unknown` when it landed
and the queue's rows could not be read. The client warns before the proof when the value is above what the pool still
pays at once.

**When a keystore account may be paid.** `nextAddress`, `settleAccount` and `deposit` refuse an account whose live key
is not this wallet's, in the keystore the pool reads now or the one it reads outside a failover: its notes could not be
spent from here. `deposit` also refuses an account while a key of another wallet is scheduled on it. `nextAddress` and
`deposit` take an account only once its registration is settled: at or below
the node's finalized block (`accountDepth`, default `"finalized"`; 0 on the local development chain;
`--account-depth` on the command line). The client asks the node for the rows and the header of the registration's
block for that, whoever served the history, so a node that prunes old state serves it. Every keystore mutation names the keystore's one root, so a reorganisation that lets another one land first makes
the registration revert, while a deposit or payment to the account names no keystore and still lands. A stranger can
then take the slot, and no registration gives that account back. A final block is the depth that rules this out on
every chain; a chain whose RPC names none takes a block count. `settleAccount` waits for that depth and, when the
registration went off the chain, sends it again at the same slot and number, which gives the same account.
`registerAccount` does the same before it opens the next account. The client keeps the slot and number of each
registration it sends in `store`, sealed like its other rows; pass a durable `RuntimeStore` to keep them across
sessions. A registration whose transaction came back with an error is looked up on chain before it counts as lost, and one
that landed without an answer is named once (`EARLIER_LANDED`) before `registerAccount` opens a further account.
The client also keeps the hash of the transaction that carried a registration: while the account's node still holds that
transaction outside a block, no second one is sent for the slot (`UNCONFIRMED`), and once the node has dropped it the
registration is sent again.

**Roots under traffic.** A spend proves under the pool's latest saved root that covers its note. The client saves a
checkpoint only when the note is newer, and reads the pool again after it, so leaves other users insert around it
change nothing. A checkpoint that fails while the tree moves is sent again, one the signer refuses is not. Every
attempt spends the note the first one found at the named leaf: when a reorganisation puts another note there, the
action is refused. Every transaction the client builds itself gets its gas estimate plus a quarter and 50,000 gas, a
checkpoint the pool's checkpoint headroom and 250,000 gas for new storage on top.
