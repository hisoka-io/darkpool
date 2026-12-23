# @hisoka/relayer

A small service that lands private spends on the Howl test pool, pays their gas, and gives each new visitor test
money once. The wallet proves a spend and hands it over; the relayer is the sender on chain. The proof fixes who is
paid and how much, so the relayer can only land the spend as it is.

It is for testnet: it checks every RPC server at start and runs on Ethereum Sepolia (chain 11155111). With
`RELAYER_CHAIN_ID=31337` it runs on a local development chain, and only when every RPC server is this machine
(`localhost`, `127.0.0.0/8` or `::1`), as a rehearsal on a local fork needs.

## Routes

Answers are JSON. A refusal is `{"error": "...", "detail": "..."}`, and a refused spend was never sent: when a server's
answer leaves that open, the spend counts as sent. `error` is the pool's own error name or one of the relayer's words:

- For any request: `paused`, `busy`, `trouble` (the RPC servers are out of reach).
- For a spend: `ends-too-soon` (its proof must hold for two minutes more), `payee-is-a-contract` (the relayer pays plain
  accounts), `note-on-its-way`, `reverted-twice`, `too-much-gas` (a call may use 3,000,000).
- For test money: `already-given`, `holds-money` (the address has both), `used-up-today`, `used-up`.

| Route                   | What it does                                                                         |
| ----------------------- | ------------------------------------------------------------------------------------ |
| `GET /v1/info`          | The relayer's address, its limits, why it is paused (or `null`), and test money left |
| `POST /v1/submit`       | Lands a withdraw, private send, split, join or checkpoint; answers with the hash     |
| `GET /v1/status/<hash>` | `pending`, `included`, `reverted`, `refused` or `unknown`                            |
| `POST /v1/drip`         | Gives an address 100 hUSD and some Sepolia ETH, or the one it lacks, once            |

```bash
curl https://relayer.example/v1/info

curl https://relayer.example/v1/submit -H 'content-type: application/json' \
  -d '{"to": "0x17621323035148285F78638da2E28312f92D6250", "data": "0x..."}'
# {"txHash": "0x..."}

curl https://relayer.example/v1/status/0x...
# {"state": "included", "txHash": "0x...", "blockNumber": 12384670}

curl https://relayer.example/v1/drip -H 'content-type: application/json' -d '{"address": "0x..."}'
# {"txHashes": ["0x...", "0x..."]}
```

The same note sent twice gets the same hash. A note whose transaction reverted gets one more try. `status` takes a transaction hash or the keccak-256 of the call data, so
a caller whose answer was lost can still ask.

## Run it

`compose.example.yml` starts one container with a read-only file system, a volume for its state, and no published
port. A reverse proxy on the same network adds TLS and must limit requests per caller: each submitted call costs the
relayer a simulation. From this folder:

```bash
export COMPOSE_FILE=compose.example.yml
docker network create proxy
docker compose build
docker compose run --rm relayer address   # makes the key, prints the address to fund
docker compose up -d
```

Send Sepolia ETH and the test token to that address. `/v1/info` shows `paused` until the gas money arrives.

## Settings

Environment variables:

| Name                          | Default     | Meaning                                                                      |
| ----------------------------- | ----------- | ---------------------------------------------------------------------------- |
| `RELAYER_RPC_URLS`            | required    | Sepolia RPC servers, comma separated; the spare is asked when one fails      |
| `RELAYER_POOL`                | required    | The pool's address                                                           |
| `RELAYER_CHAIN_ID`            | `11155111`  | The chain; `31337` is taken only when every RPC server is this machine       |
| `RELAYER_STATE_DIR`           | required    | Folder for the key and the record; the image sets `/state`                   |
| `RELAYER_HOST`                | `127.0.0.1` | Address to listen on; the image sets `0.0.0.0`                               |
| `RELAYER_PORT`                | `18950`     | Port to listen on                                                            |
| `RELAYER_MAX_GAS_PRICE_GWEI`  | `1`         | The most it pays for one unit of gas                                         |
| `RELAYER_MAX_ETH_PER_DAY`     | `0.01`      | The most gas money any 24 hours may cost                                     |
| `RELAYER_MAX_SPENDS_PER_HOUR` | `60`        | Spends in any hour                                                           |
| `RELAYER_DRIP_TOKEN`          | empty       | The test token's address; empty turns test money off                         |
| `RELAYER_DRIP_TOKEN_UNITS`    | `100000000` | Token units per visitor (100 hUSD, which has 6 decimals)                     |
| `RELAYER_DRIP_ETH`            | `0.0002`    | The least ETH per visitor                                                    |
| `RELAYER_DRIP_MAX_ETH`        | `0.001`     | The most: between the two the gift follows the base fee, 8,000,000 gas of it |
| `RELAYER_DRIPS_PER_DAY`       | `50`        | Visitors served in any 24 hours                                              |
| `RELAYER_DRIP_KEEP_ETH`       | `0.005`     | ETH kept back for landing spends                                             |

Past a gas or spend limit the relayer answers `paused` and goes on by itself once there is room again. The daily limit
counts each transaction at the highest price it was signed for until it lands, then at what it cost; test money comes on
top. A transaction that has waited for an hour, or for ten minutes at a price below the base fee, gives way to a transfer
of nothing at its nonce, so the ones behind it land.

A gift that reverted can be asked for once more.

## Operate it

```bash
docker compose stop                                  # stop
docker compose up -d                                 # start
docker compose exec relayer touch /state/pause       # pause: spends and test money wait, /v1/info still answers
docker compose exec relayer rm /state/pause          # resume
docker compose run --rm relayer address              # show the address

# counts by event and result
docker compose logs --no-log-prefix relayer | grep -o '"event":"[^"]*","result":"[^"]*"' | sort | uniq -c
```

**New key.** The old key file stays in the volume until its leftover money is moved.

```bash
docker compose stop
docker compose run --rm relayer new-key              # prints where the old key went: /state/key.retired-<time>
docker compose run --rm relayer address              # makes the new key, prints its address
docker compose up -d
```

**Move the leftover money** from the old key. It runs inside the container, so the key stays on the server:

```bash
docker compose run --rm -T --entrypoint node \
  -e OLD=/state/key.retired-<time> -e TO=<address> relayer --input-type=module - <<'EOF'
import { readFileSync } from "node:fs";
import { Contract, JsonRpcProvider, Wallet } from "ethers";
const { RELAYER_RPC_URLS, RELAYER_DRIP_TOKEN, OLD, TO } = process.env;
const rpc = new JsonRpcProvider(RELAYER_RPC_URLS.split(",")[0], 11155111, { cacheTimeout: -1 });
const old = new Wallet(readFileSync(OLD, "utf8").trim(), rpc);
const abi = ["function balanceOf(address) view returns (uint256)", "function transfer(address,uint256)"];
const token = new Contract(RELAYER_DRIP_TOKEN, abi, old);
const units = await token.balanceOf(old.address);
if (units > 0n) await (await token.transfer(TO, units)).wait();
const { maxFeePerGas, maxPriorityFeePerGas } = await rpc.getFeeData();
// A first payment to a new address costs far more than the 21,000 gas of old.
const gasLimit = ((await rpc.estimateGas({ from: old.address, to: TO, value: 1n })) * 5n) / 4n;
const fees = { gasLimit, maxFeePerGas, maxPriorityFeePerGas };
const value = (await rpc.getBalance(old.address)) - fees.gasLimit * maxFeePerGas;
if (value > 0n) await (await old.sendTransaction({ to: TO, value, ...fees })).wait();
console.log(`moved ${units} token units and ${value} wei`);
process.exit(0);
EOF
```

Then remove the old file: `docker compose run --rm --entrypoint rm relayer /state/key.retired-<time>`.

## Check it

From this folder, after a build (`packages/nox-transport/README.md` has the commands):

```bash
pnpm test
pnpm exec tsx scripts/live-gift.ts     # live, sends nothing: would a gift land at Sepolia's present gas prices?
pnpm exec tsx scripts/fork-check.ts    # on a local fork: every kind of spend, repeats, junk, each ceiling
pnpm exec tsx scripts/break-check.ts   # on a local fork: a lost answer, a relayer that dies, a pause
```

## What it keeps

- **Logs** hold the time, the event and its result, such as `{"event":"drip","result":"given"}`, a count of the hour's
  spends, and the relayer's own address at start. Callers' addresses, transaction hashes and call data stay out.
- **State** (`/state`, readable by its owner alone) holds the relayer's key and `state.json`: the hash, time and cost
  of each transaction it sent, its signed bytes until two minutes after it lands, the hashes and nullifiers that let a
  repeat get the same answer, and a salted hash of each address that had test money, with the time. Landed transactions
  older than 7 days leave the record when the next one is sent. Keep the volume private: the chain shows whom a listed withdraw or
  gift of test money paid, and the salt in the file lets its reader test an address against the list.
- **Network addresses** of callers reach the reverse proxy; the relayer reads none of them. Turn off the proxy's access
  log, and check that its error log leaves them out too.
