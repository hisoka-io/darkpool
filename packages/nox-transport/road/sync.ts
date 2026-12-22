// The wallet's sync by both roads: the pool's whole history and the account it restores, read `n` times with the switch
// on and compared with a direct read at the same block. Query: ?rpc=&pool=&keystore=&from=&n=10&span=50000
import "./globals.js";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  poolHistoryToJson,
  readPoolHistory,
  restoreAccount,
} from "@hisoka/wallets/state";
import { Contract, type JsonRpcProvider } from "ethers";
import { openTransport, type Transport } from "../src/index.js";

const q = new URLSearchParams(location.search);
const need = (name: string): string => {
  const value = q.get(name);
  if (value === null) throw new Error(`missing ?${name}=`);
  return value;
};
const open = (mode: "nox" | "direct"): Transport =>
  openTransport({
    mode,
    relayerUrl: null,
    rpcUrls: [need("rpc"), need("spare")],
  });

let spared = 0;
/** A public server drops a read now and then; the wallet asks again, and so does this check. */
const twice = <T>(ask: () => Promise<T>): Promise<T> => ask().catch(ask);

/** What a wallet does with two servers: a log read the first cannot serve goes to the spare, which takes less a call. */
function reader({ providers }: Transport): JsonRpcProvider {
  const [first, spare] = providers as [JsonRpcProvider, JsonRpcProvider];
  const span = 10_000;
  const getLogs: JsonRpcProvider["getLogs"] = async (filter) => {
    try {
      return await first.getLogs(filter);
    } catch (cause) {
      const { fromBlock, toBlock } = filter as {
        fromBlock: number;
        toBlock: number;
      };
      if (typeof fromBlock !== "number") throw cause;
      spared++;
      const logs = [];
      for (let from = fromBlock; from <= toBlock; from += span)
        logs.push(
          ...(await twice(() =>
            spare.getLogs({
              ...filter,
              fromBlock: from,
              toBlock: Math.min(toBlock, from + span - 1),
            }),
          )),
        );
      return logs;
    }
  };
  return new Proxy(first, {
    get: (target, key) => {
      if (key === "getLogs") return getLogs;
      const value: unknown = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

// A phrase from the public BIP-39 test vectors: an account nobody pays.
const PHRASE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";

async function sync(provider: JsonRpcProvider, block: number): Promise<string> {
  const from = Number(need("from"));
  const rootAt = async (keystore: string) =>
    BigInt(
      (await new Contract(
        keystore,
        ["function currentRoot() view returns (bytes32)"],
        provider,
      ).getFunction("currentRoot")({ blockTag: block })) as string,
    );
  const history = await readPoolHistory(provider, {
    chainId: (await provider.getNetwork()).chainId,
    pool: need("pool"),
    keystore: need("keystore"),
    fromBlock: from,
    keystoreFromBlock: from,
    toBlock: block,
    keystoreRoot: await rootAt(need("keystore")),
    maxBlockSpan: Number(q.get("span") ?? "50000"),
    failoverKeystoreRoot: rootAt,
  });
  const spending = await (
    await SeedRoot.fromMnemonic(PHRASE)
  ).account(0n, null);
  const { throughLeaf, notes } = await restoreAccount(spending, history);
  return JSON.stringify([
    poolHistoryToJson(history),
    String(throughLeaf),
    notes.length,
  ]);
}

async function run() {
  const nox = open("nox");
  const direct = open("direct");
  const states: string[] = [];
  nox.subscribe((s) => states.push(`${s.network}/${s.rpc[0]}`));
  await nox.ready;
  const rounds = [];
  for (let i = 0; i < Number(q.get("n") ?? "10"); i++) {
    const block = Number(await direct.rpc("eth_blockNumber", [])) - 2;
    const t0 = performance.now();
    const mixed = await sync(reader(nox), block);
    const ms = Math.round(performance.now() - t0);
    const plain = await sync(reader(direct), block);
    rounds.push({ block, ms, bytes: plain.length, equal: mixed === plain });
  }
  nox.close();
  direct.close();
  return { rounds, states, spared, closed: nox.status.network };
}

declare global {
  interface Window {
    syncResult: Promise<unknown>;
  }
}
window.syncResult = run().catch((e: unknown) => ({
  error: e instanceof Error ? `${e.message}\n${e.stack ?? ""}` : String(e),
}));
