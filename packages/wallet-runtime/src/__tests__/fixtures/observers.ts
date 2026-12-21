/**
 * What each party around a wallet can work out by itself. Every function here takes only what that party has: the
 * public chain, or the requests one connection sent to a node plus the public chain. None is handed a wallet, a key or a
 * note.
 */
import { getAddress, type JsonRpcPayload, type JsonRpcResult } from "ethers";
import { POOL_EVENTS, POOL_PASSIVE_EVENTS } from "@hisoka/wallets/state";
import { DARK_POOL_INTERFACE } from "../../abi.js";
import { ACTION_LIFETIME_S } from "../../client/config.js";
import { SIM_POOL, SIM_QUEUE, type SimChain, SimNode } from "./simPool.js";

export interface PublicEvent {
  readonly name: string;
  readonly args: Record<string, unknown>;
  readonly block: number;
  readonly txHash: string;
}

/** The pool's events, as anyone reads them. */
export async function eventsOf(chain: SimChain): Promise<PublicEvent[]> {
  const rows = (await chain.rpc("eth_getLogs", [
    { address: [SIM_POOL], fromBlock: "0x0", toBlock: "0xffffffff" },
  ])) as {
    topics: string[];
    data: string;
    blockNumber: string;
    transactionHash: string;
  }[];
  return rows.flatMap((r) => {
    const e = POOL_EVENTS.parseLog(r) ?? POOL_PASSIVE_EVENTS.parseLog(r);
    return e === null
      ? []
      : [
          {
            name: e.name,
            args: e.args.toObject(),
            block: Number(r.blockNumber),
            txHash: r.transactionHash,
          },
        ];
  });
}

const PROOF_CALLS = ["deposit", "withdraw", "privateTransfer", "split", "join"];
/** Where a statement carries its first nullifier and the root it proves against. */
const PLACES: Record<string, { nullifier: number; root: number }> = {
  withdraw: { nullifier: 8, root: 9 },
  privateTransfer: { nullifier: 6, root: 7 },
  join: { nullifier: 6, root: 8 },
  split: { nullifier: 6, root: 7 },
};

export interface PublicSpend {
  readonly call: string;
  readonly root: string;
  readonly expiry: bigint;
  readonly txHash: string;
  readonly block: number;
}

/** The pool's spends with the public words of their calls, in the order they landed. */
export async function spendsOf(chain: SimChain): Promise<PublicSpend[]> {
  const events = await eventsOf(chain);
  return chain.sent.flatMap(({ data }) => {
    const call = DARK_POOL_INTERFACE.parseTransaction({ data });
    if (call === null || !PROOF_CALLS.includes(call.name)) return [];
    const at = PLACES[call.name];
    if (at === undefined) return [];
    const words = call.args[1] as string[];
    const landed = events.find(
      (e) =>
        e.name === "NullifierSpent" &&
        e.args.nullifierHash === words[at.nullifier],
    );
    return landed === undefined
      ? []
      : [
          {
            call: call.name,
            root: words[at.root],
            expiry: (call.args[2] as { expiry: bigint }).expiry,
            txHash: landed.txHash,
            block: landed.block,
          },
        ];
  });
}

/** The address each cash out paid, by its transaction. */
export async function payouts(chain: SimChain): Promise<Map<string, string>> {
  return new Map(
    (await eventsOf(chain))
      .filter((e) => e.name === "Withdrawal")
      .map((e) => [e.txHash, e.args.recipient as string]),
  );
}

/**
 * Anyone with a block explorer. A root saved by a call of its own, between two actions, was asked for by a wallet whose
 * note was too new for the last one, so the next spend under that root spends one of the few leaves it added. Returns
 * the transactions that minted them: one means the spend is tied to it.
 */
export async function originsOf(
  chain: SimChain,
  spend: PublicSpend,
): Promise<PublicEvent[] | null> {
  const events = await eventsOf(chain);
  const saves = events.filter((e) => e.name === "CheckpointSaved");
  const at = saves.findIndex((e) => e.args.root === spend.root);
  const alone = !events.some(
    (e) => e.block === saves[at].block && e.name === "SenderRecord",
  );
  if (!alone || at === 0) return null;
  const from = saves[at - 1].args.leafCount as bigint;
  const to = saves[at].args.leafCount as bigint;
  const minted = events.filter(
    (e) =>
      (e.name === "NewNote" || e.name === "NewPrivateMemo") &&
      (e.args.leafIndex as bigint) >= from &&
      (e.args.leafIndex as bigint) < to,
  );
  return minted.filter(
    (e, i) => minted.findIndex((x) => x.txHash === e.txHash) === i,
  );
}

/** The public account behind a shield, or null when the transaction is none. */
export async function shielderOf(
  chain: SimChain,
  txHash: string,
): Promise<string | null> {
  const e = (await eventsOf(chain)).find(
    (x) => x.name === "Deposited" && x.txHash === txHash,
  );
  return e === undefined ? null : (e.args.depositor as string);
}

export interface Asked {
  readonly method: string;
  readonly params: readonly unknown[];
}
interface AskedLogs {
  readonly address: string[];
  readonly from: number;
  readonly to: number;
}
const logReads = (seen: readonly Asked[]): AskedLogs[] =>
  seen
    .filter((r) => r.method === "eth_getLogs")
    .map((r) => {
      const f = r.params[0] as {
        address: string | string[];
        fromBlock: string;
        toBlock: string;
      };
      return {
        address: [f.address].flat().map((a) => getAddress(a)),
        from: Number(f.fromBlock),
        to: Number(f.toBlock),
      };
    });

/** The operator of a read node: a log read of one block of the pool and its payout queue is a wallet looking up its own
 *  cash out. Returns the addresses paid in those blocks. */
export async function cashOutsNamedBy(
  seen: readonly Asked[],
  chain: SimChain,
): Promise<string[]> {
  const blocks = new Set(
    logReads(seen)
      .filter((r) => r.from === r.to && r.address.includes(SIM_QUEUE))
      .map((r) => r.from),
  );
  return (await eventsOf(chain))
    .filter((e) => e.name === "Withdrawal" && blocks.has(e.block))
    .map((e) => e.args.recipient as string);
}

/** The operator of a read node: a wallet that waits for its own action asks for the pool's newest rows again and again,
 *  and stops as soon as it sees it. Returns the payments that landed between its last two looks. */
export async function paymentsNamedBy(
  seen: readonly Asked[],
  chain: SimChain,
): Promise<string[]> {
  const looks = logReads(seen).filter(
    (r) => r.address.length === 1 && r.address[0] === SIM_POOL,
  );
  const last = looks.at(-1);
  if (last === undefined) return [];
  const before = Math.max(
    last.from - 1,
    ...looks.filter((r) => r.to < last.to).map((r) => r.to),
  );
  return (await eventsOf(chain))
    .filter(
      (e) =>
        e.name === "NewPrivateMemo" && e.block > before && e.block <= last.to,
    )
    .map((e) => e.txHash);
}

/** The operator of a read node: a relayed call says until when it is good, which is half an hour after the block its
 *  wallet had read. Returns the connections that asked for that very block's time. */
export async function connectionsBehind(
  connections: ReadonlyMap<string, readonly Asked[]>,
  chain: SimChain,
  spend: PublicSpend,
): Promise<string[]> {
  const read = spend.expiry - ACTION_LIFETIME_S;
  const out: string[] = [];
  for (const [who, seen] of connections)
    for (const { method, params } of seen) {
      if (method !== "eth_getBlockByNumber" || params[0] === "finalized")
        continue;
      const b = (await chain.rpc(method, params)) as { timestamp: string };
      if (BigInt(b.timestamp) === read && !out.includes(who)) out.push(who);
    }
  return out;
}

/** The first block of the first log read of a session. */
export const firstLogBlock = (seen: readonly Asked[]): number =>
  logReads(seen)[0].from;

/** A read node that answers some requests its own way. */
export class LyingNode extends SimNode {
  /** Returns the answer to give, or undefined for the honest one. */
  lie: (
    method: string,
    params: readonly unknown[],
    honest: unknown,
  ) => unknown = () => undefined;

  override async _send(
    payload: JsonRpcPayload | JsonRpcPayload[],
  ): Promise<JsonRpcResult[]> {
    const asked = [payload].flat();
    return (await super._send(payload)).map((r, i) => {
      if (!("result" in r)) return r;
      const said = this.lie(
        asked[i].method,
        asked[i].params as readonly unknown[],
        r.result,
      );
      return said === undefined ? r : { ...r, result: said };
    });
  }
}
