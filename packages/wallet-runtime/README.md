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
