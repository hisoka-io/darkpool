# @hisoka/nox-transport

One switch for a wallet page on the Sepolia test pool. On: every read, private lookup and private spend leaves the browser through the Nox mixnet. Off: the same requests leave from the page. Testnet only.

## Build

From the repository root, once. It needs Node 20, pnpm 10.24 and circom 2.2.3, linked as [the root README](../../README.md) shows; the checks on a local fork also need Foundry's anvil.

```bash
pnpm install
pnpm exec turbo run build --filter=@hisoka/relayer   # this package, the relayer and all they stand on
```

## Example

The page, `road/example.ts`. The mixnet needs a page, since a worker has neither frames nor WebRTC, so the transport stays here and is lent to the wallet's worker:

```ts
import {
  newPhrase,
  openPageWallet,
  savedPhrase,
  type WalletProgress,
} from "@hisoka/wallet-runtime/page";
import type { NonceManager } from "ethers";
import {
  lendTransport,
  openTransport,
  RelayerRefusal,
  type TransportOptions,
  type TransportStatus,
} from "@hisoka/nox-transport";

/** Opens this browser's wallet, with a switch that turns the mixnet on and off while the wallet stays open. */
export async function openWallet(
  road: TransportOptions,
  show: (now: TransportStatus | WalletProgress) => void,
) {
  let transport = openTransport(road);
  transport.subscribe(show);
  const worker = new Worker(new URL("./wallet.worker.ts", import.meta.url), {
    type: "module",
  });
  lendTransport(worker, () => transport);
  const phrase = (await savedPhrase()) ?? newPhrase();
  const wallet = await openPageWallet({ phrase, worker, progress: show });
  return {
    wallet,
    transport: () => transport,
    flip(mode: "nox" | "direct") {
      transport.close();
      transport = openTransport({ ...road, mode });
      transport.subscribe(show);
    },
  };
}

/** A visitor's first minutes: test money once, a shield from their own account, a cash out that the relayer lands. */
export async function firstVisit(
  { wallet, transport }: Awaited<ReturnType<typeof openWallet>>,
  account: NonceManager,
  payee: string,
) {
  try {
    const { relayer, account: node } = transport();
    const gift = await relayer!.drip(await account.getAddress());
    await node.waitForTransaction(gift.txHashes.at(-1)!, 1, 120_000);
  } catch (cause) {
    // Given on an earlier try, or the account has money of its own: go on.
    const { error } = cause as Partial<RelayerRefusal>;
    if (error !== "already-given" && error !== "holds-money") throw cause;
  }
  await wallet.connect(account);
  await wallet.shield("hUSD", 90_000_000n);
  return wallet.cashOut("hUSD", 10_000_000n, payee);
}
```

The wallet's worker, `road/wallet.worker.ts`. Put the page in `packages/<name>` and take the two files from this page: in `road/` they import this package by its source.

```ts
// The wallet's own thread: reading, hashing and proving never hold up the page.
import { BrowserProver, parseProverManifest } from "@hisoka/prover/browser";
import {
  type LocalPool,
  networkFor,
  openBrowserWallet,
  serveWallet,
} from "@hisoka/wallet-runtime/browser";
import { borrowTransport } from "@hisoka/nox-transport";

declare const __PROVER_MANIFEST__: unknown;
declare const __HOWL_LOCAL_POOL__: LocalPool | null;

const prover = new BrowserProver({
  files: `${location.origin}/prover`,
  manifest: parseProverManifest(__PROVER_MANIFEST__),
});
const rows = async () => (await fetch("/howl-rows.json")).json();

serveWallet(async (ask) => {
  const { nodes, submitter } = await borrowTransport(self);
  return openBrowserWallet({
    network: networkFor(__HOWL_LOCAL_POOL__),
    prover,
    rows,
    nodes,
    submitter,
    ...ask,
  });
}, self);
```

Then, on the page:

```ts
const opened = await openWallet(
  {
    mode: "nox", // or "direct"
    relayerUrl: "https://relay-sepolia.hisoka.io",
    rpcUrls: HOWL_SEPOLIA.rpcUrls, // from @hisoka/wallet-runtime/page
  },
  (now) => render(now),
);
await firstVisit(
  opened,
  new NonceManager(new Wallet(key, opened.transport().account)),
  payee,
);
opened.flip("direct"); // the switch, while no action runs; the wallet stays open
```

After a flip, `connect` an account that stands on `transport().account` again, since the old one closed with its transport.

The simplest first visit uses a fresh account that the page makes, as here. With a browser wallet, pass `withFees(signer, opened.transport().account)` as `account`. Its app still picks the server; left to itself it would also ask for a tip that test money cannot pay. The wallet's calls, errors and progress steps are in `packages/wallet-runtime`.

### Private lookups

`borrowTransport` also gives the worker a `fetch` that follows the switch; hand it to the private lookup client. After a flip the client must start with a new key, or its server could tie the visitor's address to the questions that now come from an exit. For the switch's off side add the lookup server to `connect-src`. Through Nox one request carries up to 64 KB, or 48 KB of JSON.

```ts
// in the worker
const { nodes, submitter, fetch: lookup } = await borrowTransport(self);
const history = new RavenHistorySource({ url, wasm, wasmBytes, fetch: lookup });
self.addEventListener("message", ({ data }) => {
  if (data?.to === "new-lookup-key") history.close(); // the next read makes one
});

// on the page, as the last line of `flip`
worker.postMessage({ to: "new-lookup-key" });
```

| It gives you          | For                                                                                                                                                                                      |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `providers`           | one ethers provider per RPC URL, in order. The wallet decides when to use the spare; the transport never does                                                                            |
| `account`             | an ethers provider for the visitor's own public account: its balance, its signer. Switched on, its connections are its own, so a server cannot tie the account to the pool reads by them |
| `rpc`                 | raw JSON-RPC to the first URL. A node's error keeps its `code` and `data`                                                                                                                |
| `relayer`             | the wallet's `SubmitterPort`, plus `info()`, `drip(address)`, `status(hash)` and `outcome(hash)`                                                                                         |
| `fetch`               | a `fetch` for the private lookup client                                                                                                                                                  |
| `status`, `subscribe` | what to show, below                                                                                                                                                                      |
| `close()`             | ends everything. To flip the switch, close and open again in the other mode                                                                                                              |

## Paying an exit

`meshExits` hands the wallet the mesh's paid exits: a payment or a cash out is then landed by an exit that a note of the
wallet pays. The page brings `@hisoka-io/nox-client`, connects its client where the wallet runs, and passes the route to
`openBrowserWallet`; `wallet.payWithFee` and `wallet.cashOutWithFee` use it.

```js
import { executePaid, NoxClient, rpcChainReader } from "@hisoka-io/nox-client";
import { meshExits } from "@hisoka/nox-transport/paid"; // without the transport, for a worker

const paid = {
  exits: meshExits({
    executePaid,
    client: await NoxClient.connect(mesh),
    chainId: network.config.chainId,
    entryPoint, // the NoxEntryPoint of this pool's deployment
    preflight: rpcChainReader((method, params) =>
      nodes[0].send(method, params),
    ),
  }),
  adapter, // the pool's HowlPaymentAdapter
  feeToken, // one of the wallet's tokens
};
```

## Rules it keeps

- On, no request ever leaves by the page's own `fetch`, whatever fails. Going direct is a new `openTransport` that the visitor chose.
- When every exit has stopped answering, the transport starts a fresh worker and runs the waiting requests on it: they had not left. A spend made meanwhile waits for up to 20 s.
- Each spend is led by a question to the relayer, which opens the way. A spend that never left ends as `not-sent`, and the wallet is free at once.
- The transport tries a read at most twice. A spend and a signed transaction leave once. A spend whose answer is lost is looked up at the relayer by the hash of its call data.
- Switched on, reads, lookups, spends and the visitor's public account use separate connections.

## What to show

| Status                                | In plain words                                                                                                                                                                                                                                                                                                 |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `network: "connecting"`               | Connecting to the mixnet. A first connection took 2 to 7 s in our runs. It shows again for a few seconds when the exits stopped answering and the transport opens the road anew                                                                                                                                |
| `network: "ready"`                    | On. Requests leave through Nox                                                                                                                                                                                                                                                                                 |
| `network: "no-entry"`                 | No entry node has answered for 20 s. Some networks carry no UDP. Offer "go direct"; it still turns `ready` if one answers                                                                                                                                                                                      |
| `network: "no-exit"`                  | An entry node answers and no exit does. Each new request tries again; fresh workers start at once, then after 15 s, 30 s and each minute. Offer "go direct"                                                                                                                                                    |
| `network: "failed"`                   | Before the first `ready`: this browser cannot open the mixnet here. Say "go direct, or open this page in Chrome or Firefox on a computer" and leave the wallet's own error out. Later: The mixnet worker ended, or its file is not where the page said. The next request starts a fresh one. Offer "go direct" |
| `network: "direct"`                   | Off. Requests leave from this browser                                                                                                                                                                                                                                                                          |
| `rpc[i]: "slow"`                      | The server has not answered for 12 s; the request goes on                                                                                                                                                                                                                                                      |
| `rpc[i]: "refusing"`, `"unreachable"` | The server turned the request down, or gave no answer. The wallet can use the spare                                                                                                                                                                                                                            |
| `relayer: "paused"`                   | The relayer is resting and comes back by itself; `relayer.info()` asks again. Reads work. To spend meanwhile, open the wallet again with `relayerUrl: null`: the visitor's own account then sends, and shows as the sender. Say so before                                                                      |
| `relayer: "unreachable"`              | The relayer gives no answer. While `rpc[i]` is `ok` the road is fine, and the visitor can choose their own account as above. A spend whose outcome stayed `unknown` is the wallet's `pending()`: `sendPending()` lands it from the visitor's own account                                                       |
| `spend: "sending"`, `"landing"`       | Handed to the relayer; waiting for a block                                                                                                                                                                                                                                                                     |
| `spend: "checking"`                   | The answer was lost. Asking the relayer what became of it; nothing is sent twice                                                                                                                                                                                                                               |

`relayer.submit` ends in one of four ways: `included`; `reverted`; `not-sent` with the pool's error name when it gave one; `unknown`, when the answer was lost and the relayer could not be asked. `relayer.outcome(hash)` asks again later, by the transaction's hash or the keccak-256 of the call data. `drip` answers `already-given` when the address had its test money, also when only the first answer was lost: read the balance.

## Who sees what

| Watcher                                                  | Switch off                                                                                                                          | Switch on                                                                                               |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| RPC provider                                             | the visitor's network address, every read, and the public account with its shields                                                  | the reads and, on separate connections, the public account with its shields, all from an exit's address |
| A browser wallet's own server, when the visitor uses one | the visitor's network address, the public account and its shields                                                                   | the same                                                                                                |
| Relayer                                                  | the visitor's network address, the spend, and the account that asks for test money                                                  | the spend and the account that asks for test money, from an exit's address                              |
| Lookup server                                            | the visitor's network address and sealed questions                                                                                  | sealed questions, from an exit's address                                                                |
| Entry node                                               | nothing                                                                                                                             | the visitor's address, and that they use Nox                                                            |
| Exit node                                                | nothing                                                                                                                             | the server names, sizes and times; no content, no visitor                                               |
| The chain                                                | shield: wallet, token, amount. Private send: the relayer and two sealed notes. Withdraw: the relayer, the payee, the amount         | the same                                                                                                |
| The chain, for a call an exit lands for a fee            | as above with the exit in the relayer's place, and the fee's token and amount. Two notes spent together, so seen to be one wallet's | the same                                                                                                |
| Whoever holds the testnet compliance key                 | can open every note, cannot spend                                                                                                   | the same                                                                                                |

Time and amount can link a shield to a withdraw while few people use the pool, and a withdraw to the wallet that shielded links the two: offer a fresh address. Browsers send only their own requests; cover traffic from browsers is a later milestone. 10 live nodes run by the Hisoka team; operator onboarding open with a public kit.

## What the page must serve

- Two headers, for the threaded prover: `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`.
  The commands below run in your page's folder.

- The mixnet worker's file at `/anon-rpc-worker.js` on the page's own origin, or at the `workerUrl` you pass. Its hash is pinned in this package; with another file, or none, `network` turns `failed` at once.

  ```bash
  mkdir -p public
  cp ../nox-transport/node_modules/@hisoka-io/anon-rpc-worker/dist/anon-rpc-worker.js ../nox-transport/frame/mixnet-frame.html public/
  ```

- For Safari and every browser on an iPhone or iPad: `mixnet-frame.html` from the line above, at `/mixnet-frame.html` or at the `frameUrl` you pass, with these headers of its own: `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: cross-origin` and `Content-Security-Policy: default-src 'none'; script-src 'wasm-unsafe-eval' blob: data: 'sha256-VdkZzr1zDg7liL4kVJjyOXqz5CcCzdpAsN1MhA+W+XU='`. Checked in Playwright's WebKit; try it on a real iPhone and a Mac.
- The prover's files at `/prover` on its own origin: its programs, and for every circuit the witness calculator, the verifying key and the key bundle. `packages/prover/scripts/browser-site.mjs` writes the folder and its `manifest.json`; the build puts the manifest into the page, and the prover checks every file against it:

  ```bash
  node ../prover/scripts/browser-site.mjs public/prover
  ```

- The pool's older rows at `/howl-rows.json`, made anew each morning: `node ../wallet-runtime/scripts/pool-rows.mjs public/howl-rows.json`. The wallet checks them against the chain and reads the newest blocks itself. With them the first read through Nox took 16 s in our runs, and about 30 s without.
- Under a content security policy: `script-src 'self' 'wasm-unsafe-eval' blob: 'sha256-Ym3P8QZAOfAK6j+zXubnGqDWrzVmA+sAoh1BfdRj0+s='`. The hash is the start script of the worker's hidden frame, from `@anon-rpc/browser-harness` 0.4.0. `connect-src` needs `'self' data:`; for the switch's off side add the RPC, relayer and lookup servers. The page check serves its page under this policy.
- For Vite, take `define`, `optimizeDeps` and `worker` from `road/vite.config.ts`: `__PROVER_MANIFEST__` is the manifest of the folder `PROVER_SITE` names, `__HOWL_LOCAL_POOL__` is `null` unless the build names a pool on the local development chain (see Checks), so `networkFor` gives `HOWL_SEPOLIA`. The dev server reloads the page once on its first start. Your page's `package.json` names `@hisoka/nox-transport`, `@hisoka/wallet-runtime`, `@hisoka/prover` and `@hisoka/wallets` as `workspace:*`, and `ethers` 6.16.0.

ethers' `waitForTransaction` can wait for ever after a failed read; give it a timeout.

## Checks

After the build above. The browser checks run Playwright's Chromium, or the engine that `ENGINE` names (`firefox`, `webkit`), and take the prover's files from the folder `PROVER_SITE` names, such as the one the line above fills. With `HOWL_DEPLOYMENT` (the record `deploy.ts` wrote), `HOWL_LOCAL_RPC` (the node on this machine) and `HOWL_LOCAL_TOKENS` (`symbol:address:decimals`, commas between) set for the build and the run, the wallet page, `road/sync.mjs` and the relayer's check scripts open that pool on the local development chain in place of Sepolia's.

```bash
pnpm exec playwright-core install chromium   # once
pnpm test                       # one test per rule
pnpm exec vite build road
node road/sync.mjs              # ten live syncs, each equal to a direct one; run it again if a public server drops a read
node road/break.mjs             # no entry, a refusing server, no relayer
node road/close.mjs             # a quick close leaves nothing running
node road/many.mjs              # two visitors at once; agree a time before asking for more
```

The visitor's whole path in a browser, from `packages/relayer`:

```bash
pnpm exec tsx scripts/page-check.ts          # on a local fork, switched off: test money, shield, cash outs
READ=1 pnpm exec tsx scripts/page-check.ts   # live: opens and reads, switched on, off and on again; sends nothing
RELAYER_URL=https://relay-sepolia.hisoka.io pnpm exec tsx scripts/page-check.ts   # live and switched on: sends
```
