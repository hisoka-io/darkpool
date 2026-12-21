# @hisoka/nox-transport

One switch for a wallet page on the Sepolia test pool. On: every read, private lookup and private spend leaves the browser through the Nox mixnet. Off: the same requests leave from the page. Testnet only.

```ts
import { openTransport } from "@hisoka/nox-transport";
import { HowlClient } from "@hisoka/wallet-runtime/browser";

const transport = openTransport({
  mode: "nox", // or "direct"
  relayerUrl: "https://relay-sepolia.hisoka.io",
  rpcUrls: [
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://rpc.sepolia.ethpandaops.io",
  ],
  workerUrl: "/anon-rpc-worker.js",
});
transport.subscribe((status) => showStatus(status));
await transport.ready;
```

| It gives you          | For                                                                                                                                                                 |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `providers`           | one ethers provider per RPC URL, in order. The wallet decides when to use the spare; the transport never does                                                       |
| `account`             | an ethers provider for the visitor's own public account: its balance, its signer. Its connections are its own, so a server cannot tie the account to the pool reads |
| `rpc`                 | raw JSON-RPC to the first URL. A node's error keeps its `code` and `data`                                                                                           |
| `relayer`             | the wallet's `SubmitterPort`, plus `info()`, `drip(address)`, `status(hash)` and `outcome(resumeToken)`                                                             |
| `fetch`               | a `fetch` for the private lookup client                                                                                                                             |
| `status`, `subscribe` | what to show, below                                                                                                                                                 |
| `close()`             | ends everything. To flip the switch, close and open again in the other mode                                                                                         |

## Rules it keeps

- On, no request ever leaves by the page's own `fetch`, whatever fails. Going direct is a new `openTransport` that the visitor chose.
- When every exit has stopped answering, the transport starts a fresh worker and runs the waiting requests on it: they had not left. A spend made meanwhile waits for up to 20 s.
- A read leaves at most twice. A spend and a signed transaction leave once. A spend whose answer is lost is looked up at the relayer by the hash of its call data.
- Reads, lookups, spends and the visitor's public account use separate connections.

## What to show

| Status                                | In plain words                                                                                                                                                                  |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `network: "connecting"`               | Connecting to the mixnet. A first connection took 2 to 7 s in our runs. It shows again for a few seconds when the exits stopped answering and the transport opens the road anew |
| `network: "ready"`                    | On. Requests leave through Nox                                                                                                                                                  |
| `network: "no-entry"`                 | No entry node has answered for 20 s. Some networks carry no UDP. Offer "go direct"; it still turns `ready` if one answers                                                       |
| `network: "failed"`                   | The mixnet connection ended. Offer to open it again or go direct                                                                                                                |
| `network: "direct"`                   | Off. Requests leave from this browser                                                                                                                                           |
| `rpc[i]: "slow"`                      | The server has not answered for 12 s; the request goes on                                                                                                                       |
| `rpc[i]: "refusing"`, `"unreachable"` | The server turned the request down, or gave no answer. The wallet can use the spare                                                                                             |
| `relayer: "paused"`                   | The relayer is resting and comes back by itself. Reads work; the visitor can also send the spend from their own account, which then shows as the sender                         |
| `relayer: "unreachable"`              | The relayer gives no answer. The same choice                                                                                                                                    |
| `spend: "sending"`, `"landing"`       | Handed to the relayer; waiting for a block                                                                                                                                      |
| `spend: "checking"`                   | The answer was lost. Asking the relayer what became of it; nothing is sent twice                                                                                                |

`relayer.submit` ends in one of four ways: `included`; `reverted`; `not-sent` with the pool's error name when it gave one; `unknown` with a `resumeToken` for `relayer.outcome` later. `drip` answers `already-given` when the address had its test money, also when only the first answer was lost: read the balance.

## Who sees what

| Watcher                                               | Switch off                                                                                                                  | Switch on                                                 |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| RPC provider                                          | the visitor's network address and every read                                                                                | the reads, from an exit's address                         |
| Relayer                                               | the visitor's network address and the spend                                                                                 | the spend, from an exit's address                         |
| Lookup server                                         | the visitor's network address and sealed questions                                                                          | sealed questions, from an exit's address                  |
| Entry node                                            | nothing                                                                                                                     | the visitor's address, and that they use Nox              |
| Exit node                                             | nothing                                                                                                                     | the server names, sizes and times; no content, no visitor |
| The chain                                             | shield: wallet, token, amount. Private send: the relayer and two sealed notes. Withdraw: the relayer, the payee, the amount | the same                                                  |
| Holders of the testnet compliance key (3 of 5 shares) | can open every note, cannot spend                                                                                           | the same                                                  |

Time and amount can link a shield to a withdraw while few people use the pool, and a withdraw to the wallet that shielded links the two: offer a fresh address. Browsers send only their own requests; cover traffic from browsers is a later milestone. 10 live nodes run by the Hisoka team; operator onboarding open with a public kit.

## What the page must serve

- Two headers, for the threaded prover: `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`.
- The worker file, `@hisoka-io/anon-rpc-worker/dist/anon-rpc-worker.js`, at `workerUrl` on its own origin. Its hash is pinned in this package, and another file does not run.
- Under a content security policy: `script-src 'self' 'wasm-unsafe-eval' blob: 'sha256-Ym3P8QZAOfAK6j+zXubnGqDWrzVmA+sAoh1BfdRj0+s='`. The hash is the start script of the worker's hidden frame, from `@anon-rpc/browser-harness` 0.4.0. In direct mode add the RPC, relayer and lookup servers to `connect-src`.
- For the wallet code: `util` and `tty` aliased to `packages/wallets/browser-shims`, and its globals set before the wallet loads. `road/vite.config.ts` and `road/globals.ts` do both.

ethers' `waitForTransaction` can wait for ever after a failed read; give it a timeout.

## Checks

```bash
pnpm test                                   # one test per rule
pnpm exec vite build road
node road/run.mjs <circuit artifacts dir>   # headers, worker and a threaded proof on one page
node road/sync.mjs <deployment record>      # ten live syncs, each equal to a direct one at the same block
node road/break.mjs                         # no entry, a refusing server, no relayer
node road/close.mjs                         # a quick close leaves nothing running
```
