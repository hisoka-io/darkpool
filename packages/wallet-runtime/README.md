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

`HowlClient` is a whole wallet on one pool that keeps no state of its own: each action reads the pool's history,
restores the wallet from the seed against it (every keystore the pool trusted included), assembles the action with
`@hisoka/wallets`, proves it with the injected `ClientProver` and lands it through `DirectSubmitter`. `runUserPath`
runs deposit, a transfer to a diversified address, split, join, withdraw and a keystore-account spend, then opens a
second client from the seed alone and checks the restore against every note the run minted.
`@hisoka/wallet-runtime/browser` is the same client for a page: `scripts/browser-bundle.mjs` bundles it for a browser
target with the shims of `packages/wallets/browser-shims`, and `@hisoka/prover/browser` is the prover that goes with it.
`browser-check/` runs both in a real Chromium (`npm ci`, then `node check.mjs prover`, `store` or `live`): its
`vite.config.js` holds the bundler settings a page needs. `live` shields, pays and withdraws on the deployed Sepolia pool
(testnet only) over a local anvil fork with fresh keys; `run-live.mjs` lists its settings. The command line is its own entry,
`@hisoka/wallet-runtime/cli`; `packages/evm-contracts/scripts/howl-client.ts` runs it (`status`, `path`) with
`@hisoka/prover` proving locally; the local deploy rehearsal runs it before and after a keystore failover. The command line acts on any chain
other than the local development chain (31337) only when `--chain-id` names the pool config's chain. New keystore
accounts go on the pool's own keystore, which its spends read again when a failover ends. An action whose state another
user's transaction moved is rebuilt on a fresh sync, up to `RACE_ATTEMPTS` times.
