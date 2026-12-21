# @hisoka/nox-transport

One switch for a wallet page on the Sepolia test pool. On: every read, private lookup and private spend leaves the browser through the Nox mixnet. Off: the same requests leave from the page. Testnet only.

`road/example.ts` opens a wallet with it:

```ts
import "./globals.js";
import { BrowserProver } from "@hisoka/prover/browser";
import {
  type ClientDeps,
  DEFAULT_LOG_SPAN,
  HowlClient,
} from "@hisoka/wallet-runtime/browser";
import type { Provider, Signer } from "ethers";
import { openTransport, type TransportOptions } from "@hisoka/nox-transport";
import { noirWasm } from "./noir.js";

type Own = Pick<ClientDeps, "config" | "seed" | "store" | "progress">;

export async function openWallet(
  road: TransportOptions,
  account: (provider: Provider) => Signer,
  own: Own,
  show: Parameters<ReturnType<typeof openTransport>["subscribe"]>[0],
) {
  const transport = openTransport(road);
  transport.subscribe(show);
  await transport.ready;
  const [provider, spare] = transport.providers;
  const wallet = await HowlClient.open({
    ...own,
    provider: provider!,
    spare,
    signer: account(transport.account),
    submitter: transport.relayer ?? undefined,
    prover: new BrowserProver({
      noirWasm,
      srsHosts: [`${location.origin}/crs`],
    }),
    logSpan: DEFAULT_LOG_SPAN,
    receiptPollMs: 3_000,
    receiptTimeoutMs: 120_000,
    log: () => undefined,
  });
  return { transport, wallet };
}

/** A visitor's first minutes: test money once, a shield from their own account, a withdraw that the relayer lands. */
export async function firstVisit(
  { transport, wallet }: Awaited<ReturnType<typeof openWallet>>,
  token: string,
  payee: string,
) {
  await transport.relayer!.drip(wallet.sender);
  // The ETH is the second half of the gift, so the tokens are there when it is.
  while ((await transport.account.getBalance(wallet.sender)) === 0n)
    await new Promise((ok) => setTimeout(ok, 3_000));
  await wallet.deposit(token, 90_000_000n);
  const [note] = HowlClient.unspent(await wallet.sync());
  return wallet.withdraw(note!.leafIndex, 10_000_000n, payee);
}
```

```ts
const opened = await openWallet(
  {
    mode: "nox", // or "direct"
    relayerUrl: "https://relay-sepolia.hisoka.io",
    rpcUrls: [
      "https://ethereum-sepolia-rpc.publicnode.com",
      "https://rpc.sepolia.ethpandaops.io",
    ],
  },
  (provider) => new Wallet(visitorKey, provider),
  { config, seed: await SeedRoot.fromMnemonic(phrase), store },
  (status) => showStatus(status),
);
const landed = await firstVisit(opened, hUSD, payee);
```

With a browser wallet, `account` returns that wallet's own signer; its app then picks the server and the fee for shields. `config`, `phrase`, `visitorKey` and `store` are the page's own; `road/wallet.ts` fills them in for the check below.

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
- When every exit has stopped answering, the transport starts a fresh worker and runs the waiting requests on it: they had not left. A spend made meanwhile waits for up to 20 s; one that never left ends as `not-sent`.
- The transport tries a read at most twice. A spend and a signed transaction leave once. A spend whose answer is lost is looked up at the relayer by the hash of its call data.
- Reads, lookups, spends and the visitor's public account use separate connections.

## What to show

| Status                                | In plain words                                                                                                                                                                                                         |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `network: "connecting"`               | Connecting to the mixnet. A first connection took 2 to 7 s in our runs. It shows again for a few seconds when the exits stopped answering and the transport opens the road anew                                        |
| `network: "ready"`                    | On. Requests leave through Nox                                                                                                                                                                                         |
| `network: "no-entry"`                 | No entry node has answered for 20 s. Some networks carry no UDP. Offer "go direct"; it still turns `ready` if one answers                                                                                              |
| `network: "no-exit"`                  | An entry node answers and no exit does. Each new request tries again, on a fresh worker once a minute at most. Offer "go direct"                                                                                       |
| `network: "failed"`                   | The mixnet connection ended. Offer to open it again or go direct                                                                                                                                                       |
| `network: "direct"`                   | Off. Requests leave from this browser                                                                                                                                                                                  |
| `rpc[i]: "slow"`                      | The server has not answered for 12 s; the request goes on                                                                                                                                                              |
| `rpc[i]: "refusing"`, `"unreachable"` | The server turned the request down, or gave no answer. The wallet can use the spare                                                                                                                                    |
| `relayer: "paused"`                   | The relayer is resting and comes back by itself; `relayer.info()` asks again. Reads work. To spend meanwhile, open the wallet again without `submitter`: the visitor's own account then sends, and shows as the sender |
| `relayer: "unreachable"`              | The relayer gives no answer. The same choice. A spend whose outcome stayed `unknown` is the wallet's open action: `wallet.sendOpenAction()` lands it from the visitor's own account                                    |
| `spend: "sending"`, `"landing"`       | Handed to the relayer; waiting for a block                                                                                                                                                                             |
| `spend: "checking"`                   | The answer was lost. Asking the relayer what became of it; nothing is sent twice                                                                                                                                       |

`relayer.submit` ends in one of four ways: `included`; `reverted`; `not-sent` with the pool's error name when it gave one; `unknown`, when the answer was lost and the relayer could not be asked. `relayer.outcome(hash)` asks again later, by the transaction's hash or the keccak-256 of the call data. `drip` answers `already-given` when the address had its test money, also when only the first answer was lost: read the balance.

## Who sees what

| Watcher                                               | Switch off                                                                                                                  | Switch on                                                                  |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| RPC provider                                          | the visitor's network address and every read                                                                                | the reads, from an exit's address                                          |
| Relayer                                               | the visitor's network address, the spend, and the account that asks for test money                                          | the spend and the account that asks for test money, from an exit's address |
| Lookup server                                         | the visitor's network address and sealed questions                                                                          | sealed questions, from an exit's address                                   |
| Entry node                                            | nothing                                                                                                                     | the visitor's address, and that they use Nox                               |
| Exit node                                             | nothing                                                                                                                     | the server names, sizes and times; no content, no visitor                  |
| The chain                                             | shield: wallet, token, amount. Private send: the relayer and two sealed notes. Withdraw: the relayer, the payee, the amount | the same                                                                   |
| Holders of the testnet compliance key (3 of 5 shares) | can open every note, cannot spend                                                                                           | the same                                                                   |

Time and amount can link a shield to a withdraw while few people use the pool, and a withdraw to the wallet that shielded links the two: offer a fresh address. Browsers send only their own requests; cover traffic from browsers is a later milestone. 10 live nodes run by the Hisoka team; operator onboarding open with a public kit.

## What the page must serve

- Two headers, for the threaded prover: `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`.
- The worker file, `@hisoka-io/anon-rpc-worker/dist/anon-rpc-worker.js`, at `workerUrl` on its own origin. Its hash is pinned in this package, and another file does not run.
- The prover's setup points, 4 MB, at `/crs` on its own origin. Every byte is checked against a hash in the prover:

  ```bash
  curl -r 0-4194303 -o public/crs/g1_compressed.dat https://crs.aztec-cdn.foundation/g1_compressed.dat
  curl -o public/crs/g2.dat https://crs.aztec-cdn.foundation/g2.dat
  ```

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

The visitor's whole path in a browser, from `packages/relayer` after a build of both packages and `vite build road`:

```bash
pnpm exec tsx scripts/page-check.ts <deployment record>         # on a local fork, switched off
READ=1 pnpm exec tsx scripts/page-check.ts <deployment record>  # live, switched on: opens and reads, sends nothing
RELAYER_URL=https://relay-sepolia.hisoka.io pnpm exec tsx scripts/page-check.ts <deployment record>  # live, sends
```
