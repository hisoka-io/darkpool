import { Contract, getAddress } from "ethers";
import {
  type ChainLog,
  KEYSTORE_EVENTS,
  KEYSTORE_OP_REGISTER,
  type LogSource,
  noteTreeFromHistory,
  type PoolHistory,
  PoolHistoryError,
  readPoolHistory,
} from "@hisoka/wallets/state";
import { DARK_POOL_INTERFACE, EVENT_TOPICS } from "../abi.js";
import type { RuntimeStore } from "../store/runtimeStore.js";
import { type PoolConfig, STORED_GRID } from "./config.js";
import { ClientError } from "./errors.js";
import type { PlacedLog } from "./landing.js";
import { nodeReason } from "../errors.js";
import { isRangeRefusal, type ReadNodes } from "./nodes.js";

/**
 * Where a sync can get the pool's history besides plain logs, for example a server that answers without learning which
 * notes a wallet looks for. The wallet hands over its own reader (`build`, with its checks against the chain) and its
 * own restore, so a source only decides which rows reach them.
 */
export interface HistorySource<
  H,
  R extends {
    heldApart: readonly { leafIndex: bigint; reason: string }[];
  },
> {
  // minBlock: where the wallet's last transaction landed. build: the wallet's reader and its chain checks; throws on a mismatch, may run again as rows fill in.
  read(ask: {
    minBlock: number;
    build(logs: LogSource, toBlock: number): Promise<H>;
    restore(history: H): Promise<R>;
  }): Promise<{ history: H; restored: R; block: number }>; // throws a short reason when it cannot serve
}

export type NoteTree = Awaited<ReturnType<typeof noteTreeFromHistory>>;

/** The pool's history to one block and the tree over it, checked against the chain at that block. */
export interface CheckedHistory {
  readonly history: PoolHistory;
  readonly tree: NoteTree;
  /** The pool's last saved root at that block. */
  readonly saved: { readonly root: bigint; readonly leafCount: number };
  /** Every keystore registration among the rows, by `registrationKey`. */
  readonly registrations: ReadonlyMap<string, RegistrationRow>;
  /** The block the rows put each spent nullifier in. */
  readonly spentAt: ReadonlyMap<bigint, number>;
}

/** Where the rows put a keystore registration. A source can name any block, so whoever relies on the block asks the
 *  node for that block's own rows (`registrationIn`). */
export interface RegistrationRow {
  readonly blockNumber: number;
  /** The leaf the registration wrote, which tells it from another account's at the same slot. */
  readonly leaf: bigint;
}

export const registrationKey = (keystore: string, slot: bigint): string =>
  `${getAddress(keystore)}:${slot}`;

const LEAF_WRITTEN = KEYSTORE_EVENTS.getEvent("LeafWritten")?.topicHash;

/** The registration `row` holds, or null when it is no keystore registration. */
function registrationOf(
  row: Pick<ChainLog, "address" | "topics" | "data" | "blockNumber">,
): { readonly key: string; readonly at: RegistrationRow } | null {
  if (row.topics[0] !== LEAF_WRITTEN) return null;
  const event = KEYSTORE_EVENTS.parseLog({
    topics: [...row.topics],
    data: row.data,
  });
  if (event === null || Number(event.args.op) !== KEYSTORE_OP_REGISTER)
    return null;
  return {
    key: registrationKey(row.address, BigInt(event.args.slot)),
    at: { blockNumber: row.blockNumber, leaf: BigInt(event.args.leaf) },
  };
}

/** The hash of the block in which `rows`, one block's own rows from a node, hold the registration `wanted` under `key`;
 *  null when they do not hold it. */
export function registrationIn(
  rows: readonly (ChainLog & { readonly blockHash: string })[],
  key: string,
  wanted: RegistrationRow,
): string | null {
  for (const row of rows) {
    const found = registrationOf(row);
    if (
      found !== null &&
      found.key === key &&
      found.at.blockNumber === wanted.blockNumber &&
      found.at.leaf === wanted.leaf
    )
      return row.blockHash;
  }
  return null;
}

const KEYSTORE_ABI = ["function currentRoot() view returns (bytes32)"];

/** What the chain says about the pool at one block. */
interface ChainFacts {
  readonly leafCount: number;
  readonly savedRoot: bigint;
  readonly savedLeafCount: number;
  readonly keystoreRoot: bigint;
  readonly complianceKey: { readonly x: bigint; readonly y: bigint };
}

/** Reads the pool's history from any log source and holds it to the chain: the leaf count and the last saved root at
 *  that block must be the rebuilt tree's, so a source that leaves rows off is caught and not believed. */
export class CheckedReader {
  #facts: { block: number; read: Promise<ChainFacts> } | null = null;

  constructor(
    private readonly nodes: ReadNodes,
    private readonly config: PoolConfig,
  ) {}

  keystoreRoot(keystore: string, block: number): Promise<bigint> {
    return this.nodes.ask("the keystore root", async (node) =>
      BigInt(
        await new Contract(keystore, KEYSTORE_ABI, node).getFunction(
          "currentRoot",
        )({ blockTag: block }),
      ),
    );
  }

  /** The chain's values at `block`, read once however often a source builds at it. */
  #at(block: number): Promise<ChainFacts> {
    if (this.#facts?.block !== block) {
      const read = this.#read(block);
      this.#facts = { block, read };
      read.catch(() => {
        if (this.#facts?.read === read) this.#facts = null;
      });
    }
    return this.#facts.read;
  }

  async #read(block: number): Promise<ChainFacts> {
    const view = <T>(name: string) =>
      this.nodes.ask(
        name,
        (node) =>
          new Contract(this.config.pool, DARK_POOL_INTERFACE, node).getFunction(
            name,
          )({ blockTag: block }) as Promise<T>,
      );
    const [leafCount, [savedRoot, savedLeafCount], keystoreRoot, [x, y]] =
      await Promise.all([
        view<bigint>("getNextLeafIndex"),
        view<[string, bigint, bigint]>("latestCheckpoint"),
        this.keystoreRoot(this.config.keystore, block),
        view<[bigint, bigint, bigint]>("complianceKey"),
      ]);
    return {
      leafCount: Number(leafCount),
      savedRoot: BigInt(savedRoot),
      savedLeafCount: Number(savedLeafCount),
      keystoreRoot,
      complianceKey: { x, y },
    };
  }

  /** The key new notes are encrypted to is the one that opens them, so a node must not get to choose it: the first is
   *  the one the app names, and a later one is the one every node names. */
  async #checkComplianceKeys(
    keys: PoolHistory["complianceKeys"],
    facts: ChainFacts,
    block: number,
  ): Promise<void> {
    const refuse = (what: string): never => {
      throw new ClientError(
        "NODE_INCOMPLETE",
        `the pool's compliance key at block ${block} is not certain (${what}); read again, or read from another node`,
        { block: block.toString() },
      );
    };
    const [first] = keys;
    const last = keys.at(-1);
    const named = this.config.complianceKey;
    if (named !== undefined && !samePoint(first?.key, named))
      refuse("the log names another first key than this app");
    if (!samePoint(last?.key, facts.complianceKey))
      refuse("the log and the pool's own view name different keys");
    if (named === undefined || keys.length === 1) return;
    const said = await this.nodes.everyone(
      (node) =>
        new Contract(this.config.pool, DARK_POOL_INTERFACE, node).getFunction(
          "complianceKey",
        )() as Promise<[bigint, bigint, bigint]>,
    );
    if (said.some(([x, y]) => !samePoint(last?.key, { x, y })))
      refuse("the nodes name different keys");
  }

  /** Forgets the chain's values, so the next build reads them again. */
  refresh(): void {
    this.#facts = null;
  }

  readonly build = async (
    logs: LogSource,
    toBlock: number,
  ): Promise<CheckedHistory> => {
    const { config } = this;
    const facts = await this.#at(toBlock);
    let history: PoolHistory;
    let tree: NoteTree;
    // The last root the log says was saved: an older one offered in its place would narrow down which note is spent.
    let logged: ChainLog | undefined;
    const registrations = new Map<string, RegistrationRow>();
    const spentAt = new Map<bigint, number>();
    const watched: LogSource = {
      getLogs: async (filter) => {
        const rows = await logs.getLogs(filter);
        for (const row of rows) {
          if (
            row.topics[0] === EVENT_TOPICS.CheckpointSaved &&
            !(logged && after(logged, row))
          )
            logged = row;
          if (row.topics[0] === EVENT_TOPICS.NullifierSpent)
            spentAt.set(BigInt(row.topics[1] ?? 0), row.blockNumber);
          const registration = registrationOf(row);
          if (registration !== null)
            registrations.set(registration.key, registration.at);
        }
        return rows;
      },
    };
    try {
      history = await readPoolHistory(watched, {
        chainId: config.chainId,
        pool: config.pool,
        keystore: config.keystore,
        fromBlock: config.startBlock,
        keystoreFromBlock: config.startBlock,
        toBlock,
        keystoreRoot: facts.keystoreRoot,
        maxBlockSpan: toBlock - config.startBlock + 1,
        failoverKeystoreRoot: (keystore) =>
          this.keystoreRoot(keystore, toBlock),
      });
      tree = await noteTreeFromHistory(history);
    } catch (cause) {
      if (!(cause instanceof PoolHistoryError)) throw cause;
      throw new ClientError(
        "NODE_INCOMPLETE",
        `the log rows to block ${toBlock} do not add up (${cause.message}); read again, or read from another node`,
        { block: toBlock.toString() },
        cause,
      );
    }
    const mismatch = (what: string, read: string, chain: string): never => {
      throw new ClientError(
        "NODE_INCOMPLETE",
        `${what} at block ${toBlock} is ${read} from the log rows and ${chain} on chain: rows are missing or changed; read again, or read from another node`,
        { block: toBlock.toString(), read, chain },
      );
    };
    if (tree.nextLeafIndex !== facts.leafCount)
      mismatch(
        "the pool's leaf count",
        String(tree.nextLeafIndex),
        String(facts.leafCount),
      );
    const root = (await tree.getRootAt(facts.savedLeafCount)).toBigInt();
    if (root !== facts.savedRoot)
      mismatch(
        `the pool's saved root over ${facts.savedLeafCount} leaves`,
        `0x${root.toString(16)}`,
        `0x${facts.savedRoot.toString(16)}`,
      );
    if (logged !== undefined && BigInt(logged.topics[1] ?? 0) !== root)
      mismatch(
        "the pool's last saved root",
        logged.topics[1] ?? "none",
        `0x${facts.savedRoot.toString(16)}`,
      );
    await this.#checkComplianceKeys(history.complianceKeys, facts, toBlock);
    return {
      history,
      tree,
      saved: { root: facts.savedRoot, leafCount: facts.savedLeafCount },
      registrations,
      spentAt,
    };
  };
}

const samePoint = (
  a: { readonly x: bigint; readonly y: bigint } | undefined,
  b: { readonly x: bigint; readonly y: bigint },
): boolean => a?.x === b.x && a.y === b.y;

const after = (a: ChainLog, b: ChainLog): boolean =>
  a.blockNumber > b.blockNumber ||
  (a.blockNumber === b.blockNumber && a.index > b.index);

interface StoredRange {
  /** Every row up to this block is stored; the chain has finalized it. */
  readonly through: number;
  /** How many chunks of rows are stored. */
  readonly chunks: number;
}

interface PendingRows {
  readonly key: string;
  readonly held: StoredRange;
  readonly rows: readonly ChainLog[];
}

const plain = (l: ChainLog): ChainLog => ({
  address: l.address,
  blockNumber: l.blockNumber,
  index: l.index,
  removed: l.removed,
  topics: [...l.topics],
  data: l.data,
});

/** A row as a node serves it, with the transaction and the block it came in. */
export type NodeRow = ChainLog & PlacedLog & { readonly blockHash: string };

/** The pool's finalized rows as a store keeps them, to hand a new visitor: public, and the same for everyone. */
export type PoolRows = readonly (readonly [key: string, value: string])[];

const ROWS = "logs.";

/** The pool's rows in everything a store holds. Nothing of the wallet that read them is among them. */
export const poolRowsIn = (
  held: Iterable<readonly [string, string]>,
): PoolRows =>
  [...held].flatMap(([key, value]) => {
    const at = key.indexOf(`.${ROWS}`);
    return at < 0 ? [] : [[key.slice(at + 1), value] as const];
  });

/**
 * The pool's plain logs from the read nodes, asked for by contract address and block range alone: tags, leaves and
 * nullifiers are indexed topics, and a filter naming one would tell the node which notes are this wallet's. Rows up to
 * the finalized block are kept in `store` and never asked for again; `keep` writes them, and the caller calls it only
 * after the history built from them passed its checks.
 */
export class NodeLogs implements LogSource {
  readonly #spans: number[];
  #finalized: Promise<number | null> | null = null;
  #pending = new Map<string, PendingRows>();
  readonly #touched = new Set<string>();

  constructor(
    private readonly nodes: ReadNodes,
    private readonly config: PoolConfig,
    span: number,
    private readonly store: RuntimeStore | null,
  ) {
    this.#spans = Array.from({ length: nodes.count }, () => span);
  }

  /** Takes over rows someone else read, unless the store has some. They are held to the chain like any other. */
  async take(rows: PoolRows): Promise<void> {
    const { store } = this;
    const given = rows.filter(([key]) => key.startsWith(ROWS));
    if (store === null || given.length === 0) return;
    for (const [key] of given) if ((await store.get(key)) !== null) return;
    await store.setMany(given);
  }

  /** Starts a read: the finalized block is asked for afresh, and rows not yet kept are dropped. */
  begin(): void {
    this.#finalized = null;
    this.#pending = new Map();
  }

  #finalizedBlock(): Promise<number | null> {
    this.#finalized ??= this.nodes
      .ask("the finalized block", async (node) => {
        const block = (await node.send("eth_getBlockByNumber", [
          "finalized",
          false,
        ])) as { number?: unknown } | null;
        return typeof block?.number === "string" ? Number(block.number) : null;
      })
      .catch(() => null);
    return this.#finalized;
  }

  async getLogs(filter: {
    address: string[];
    fromBlock: number;
    toBlock: number;
  }): Promise<readonly ChainLog[]> {
    const { store } = this;
    if (store === null || filter.fromBlock !== this.config.startBlock)
      return this.#fetch(filter);
    const key = `${ROWS}${filter.address.map((a) => a.toLowerCase()).join("+")}`;
    this.#touched.add(key);
    let held: StoredRange = { through: filter.fromBlock - 1, chunks: 0 };
    const kept: ChainLog[] = [];
    try {
      const index = await store.get(key);
      if (index !== null) held = JSON.parse(index) as StoredRange;
      for (let i = 0; i < held.chunks; i++) {
        const chunk = await store.get(`${key}.${i}`);
        if (chunk === null) throw new Error("a stored chunk is gone");
        kept.push(...(JSON.parse(chunk) as ChainLog[]));
      }
    } catch {
      // What is stored is not whole: read from the chain alone, and store it anew.
      await this.forget().catch(() => undefined);
      return this.#fetch(filter);
    }
    if (held.through >= filter.toBlock)
      return kept.filter((l) => l.blockNumber <= filter.toBlock);
    const tail = await this.#fetch({ ...filter, fromBlock: held.through + 1 });
    this.#pending.set(key, { key, held, rows: tail });
    return [...kept, ...tail];
  }

  /** Stores the finalized rows of the last read. */
  async keep(toBlock: number): Promise<void> {
    const { store } = this;
    if (store === null || this.#pending.size === 0) return;
    const finalized = await this.#finalizedBlock();
    if (finalized === null) return;
    const through =
      Math.floor((Math.min(finalized, toBlock) + 1) / STORED_GRID) *
        STORED_GRID -
      1;
    const entries: [string, string][] = [];
    for (const { key, held, rows } of this.#pending.values()) {
      if (through <= held.through) continue;
      const final = rows.filter((l) => l.blockNumber <= through).map(plain);
      if (final.length > 0)
        entries.push([`${key}.${held.chunks}`, JSON.stringify(final)]);
      entries.push([
        key,
        JSON.stringify({
          through,
          chunks: held.chunks + (final.length > 0 ? 1 : 0),
        } satisfies StoredRange),
      ]);
    }
    this.#pending = new Map();
    await store.setMany(entries);
  }

  /** Drops the stored rows: the next read asks for everything again. */
  async forget(): Promise<void> {
    if (this.store === null || this.#touched.size === 0) return;
    await this.store.setMany([...this.#touched].map((key) => [key, null]));
  }

  /** The rows with the transactions they came in, straight from the node. */
  placed(filter: {
    address: string[];
    fromBlock: number;
    toBlock: number;
  }): Promise<NodeRow[]> {
    return this.#fetch(filter);
  }

  async #fetch(filter: {
    address: string[];
    fromBlock: number;
    toBlock: number;
  }): Promise<NodeRow[]> {
    const rows: NodeRow[] = [];
    for (let from = filter.fromBlock; from <= filter.toBlock; ) {
      const span = this.#spans[this.nodes.at] as number;
      const to = Math.min(from + span - 1, filter.toBlock);
      try {
        rows.push(
          ...(await this.nodes.ask(
            "the pool's logs",
            (node) =>
              node.getLogs({
                address: filter.address,
                fromBlock: from,
                toBlock: to,
              }),
            (cause) => span > 1 && isRangeRefusal(cause),
          )),
        );
      } catch (cause) {
        if (!isRangeRefusal(cause) || span <= 1) throw cause;
        this.#spans[this.nodes.at] = Math.ceil(span / 2);
        continue;
      }
      from = to + 1;
    }
    return rows;
  }
}

/** Why a source could not serve, in one line for the wallet's status. */
export const shortReason = (cause: unknown): string =>
  nodeReason(cause).slice(0, 200);
