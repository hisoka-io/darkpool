import { getAddress } from "ethers";
import { beforeAll, describe, expect, it } from "vitest";
import { keyCommit, leafHash, nextLeaf } from "../keystore/leaf";
import { KeystoreTree } from "../keystore/tree";
import { EMPTY_ROOT, KeystoreOp } from "../keystore/constants";
import { registerKeystoreAccount, SeedRoot, type SpendingKey } from "../keys";
import {
  baseKeystore,
  type ChainLog,
  type FailoverKeystore,
  KEYSTORE_EVENTS,
  KEYSTORE_OP_REGISTER,
  keystoreTreeOf,
  type KeystoreLeafWritten,
  POOL_EVENTS,
  type PoolHistory,
  PoolHistoryError,
  poolHistoryFromJson,
  poolHistoryToJson,
  readPoolHistory,
  restoreAccount,
  trustedKeystores,
  viewKeystoreAccounts,
} from "../state";
import type { KeystoreLeaf } from "../keystore/leaf";
import {
  historyLogs,
  KEYSTORE_BLOCK,
  logSource,
  POOL,
  POOL_BLOCK,
} from "./helpers/chainLogs";
import { KEYSTORE, SimulatedPool } from "./helpers/pool";

const CHAIN = 31337n;
const SUCCESSOR = getAddress("0x00000000000000000000000000000000000000a6");
const PLAIN = getAddress("0x00000000000000000000000000000000000000a7");
const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";

/** One keystore deployment's tree and the LeafWritten events it emitted itself, as Keystore.sol writes them. */
class SimKeystore {
  readonly events: KeystoreLeafWritten[] = [];

  private constructor(
    readonly address: string,
    private readonly tree: KeystoreTree,
  ) {}

  static async empty(address: string): Promise<SimKeystore> {
    return new SimKeystore(address, await KeystoreTree.create());
  }

  /** A SeededKeystore: the predecessor's tree at `prefix`'s last root, then its own writes. */
  static async seeded(
    address: string,
    prefix: readonly KeystoreLeafWritten[],
  ): Promise<SimKeystore> {
    return new SimKeystore(
      address,
      await KeystoreTree.fromEvents(
        prefix,
        prefix.at(-1)?.newRoot ?? EMPTY_ROOT,
      ),
    );
  }

  root(): bigint {
    return this.tree.root();
  }

  async write(slot: bigint, op: number, leaf: KeystoreLeaf): Promise<void> {
    const hash = await leafHash(leaf);
    this.events.push({
      slot,
      op,
      leaf: hash,
      version: leaf.version,
      spendCommit: leaf.spendCommit,
      recoveryCommit: leaf.recoveryCommit,
      pendingCommit: leaf.pendingCommit,
      pendingEta: leaf.pendingEta,
      newRoot: await this.tree.set(slot, hash),
    });
  }

  async register(
    spending: SpendingKey,
    n: bigint,
    slot: bigint,
  ): Promise<KeystoreLeaf> {
    const reg = await registerKeystoreAccount(
      spending,
      { chainId: CHAIN, keystore: this.address, n, slot },
      n === 0n ? null : n - 1n,
    );
    await this.write(slot, KEYSTORE_OP_REGISTER, reg.leaf);
    return reg.leaf;
  }
}

interface Scenario {
  readonly alice: SpendingKey;
  readonly bob: SpendingKey;
  readonly history: PoolHistory;
  readonly base: SimKeystore;
  readonly successor: SimKeystore;
  readonly seedRoot: bigint;
  readonly leaves: {
    readonly aliceBase: KeystoreLeaf;
    readonly aliceRotated: KeystoreLeaf;
    readonly aliceLate: KeystoreLeaf;
    readonly aliceOnSuccessor: KeystoreLeaf;
  };
}

/**
 * Alice registers slot 3 and Bob slot 5 on the base keystore; a SeededKeystore is seeded from that root and the pool
 * fails over to it. Alice then registers slot 7 on the base (absent from the successor), schedules a new key for slot
 * 3 on the successor only, and registers slot 9 on the successor (its `acc_secret` absorbs the successor's address).
 */
async function scenario(): Promise<Scenario> {
  const alice = await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null);
  const bob = await (await SeedRoot.fromMnemonic(BOB)).account(0n, null);
  const base = await SimKeystore.empty(KEYSTORE);
  const aliceBase = await base.register(alice, 0n, 3n);
  await base.register(bob, 0n, 5n);
  const seedRoot = base.root();
  const successor = await SimKeystore.seeded(SUCCESSOR, base.events);
  const aliceLate = await base.register(alice, 1n, 7n);
  const aliceRotated = nextLeaf(
    KeystoreOp.Schedule,
    aliceBase,
    1_000n,
    await keyCommit(aliceBase.accountId, bob.fullViewingKey.AK),
  );
  await successor.write(3n, KeystoreOp.Schedule, aliceRotated);
  const aliceOnSuccessor = await successor.register(alice, 0n, 9n);
  const pool = await SimulatedPool.create(CHAIN, 0xc0ffeen);
  const history: PoolHistory = {
    ...pool.history(),
    keystore: { address: KEYSTORE, root: base.root(), events: base.events },
    failoverKeystores: [
      {
        address: SUCCESSOR,
        until: [99n],
        seededFrom: { predecessor: KEYSTORE, root: seedRoot },
        root: successor.root(),
        events: successor.events,
      },
    ],
  };
  return {
    alice,
    bob,
    history,
    base,
    successor,
    seedRoot,
    leaves: { aliceBase, aliceRotated, aliceLate, aliceOnSuccessor },
  };
}

const failover = (h: PoolHistory): FailoverKeystore => {
  const k = h.failoverKeystores?.[0];
  if (k === undefined) throw new Error("no failover keystore");
  return k;
};

describe("restore after a keystore failover", () => {
  let s: Scenario;

  beforeAll(async () => {
    s = await scenario();
  });

  it("finds every account in every keystore the pool trusted, with each tree's leaf", async () => {
    const found = await restoreAccount(s.alice, s.history);
    expect(
      found.keystoreAccounts.map((a) => ({
        keystore: a.keystore,
        heldIn: a.heldIn,
        n: a.n,
        slot: a.slot,
        leaf: a.leaf,
      })),
    ).toEqual([
      {
        keystore: KEYSTORE,
        heldIn: KEYSTORE,
        n: 0n,
        slot: 3n,
        leaf: s.leaves.aliceBase,
      },
      {
        keystore: KEYSTORE,
        heldIn: SUCCESSOR,
        n: 0n,
        slot: 3n,
        leaf: s.leaves.aliceRotated,
      },
      {
        keystore: KEYSTORE,
        heldIn: KEYSTORE,
        n: 1n,
        slot: 7n,
        leaf: s.leaves.aliceLate,
      },
      {
        keystore: SUCCESSOR,
        heldIn: SUCCESSOR,
        n: 0n,
        slot: 9n,
        leaf: s.leaves.aliceOnSuccessor,
      },
    ]);
    expect(found.keystoreAccounts[1].seedKey).toEqual({
      stored: true,
      scheduled: false,
    });
    const bob = await restoreAccount(s.bob, s.history);
    expect(bob.keystoreAccounts.map((a) => [a.heldIn, a.slot])).toEqual([
      [KEYSTORE, 5n],
      [SUCCESSOR, 5n],
    ]);
  });

  it("rebuilds from a full viewing export's claims the same rows the seed restore finds, in every trusted tree", async () => {
    const found = await restoreAccount(s.alice, s.history);
    const claims = [
      ...new Map(
        found.keystoreAccounts.map((a) => [
          `${a.keystore}:${a.n}`,
          { keystore: a.keystore, n: a.n, accountId: a.leaf.accountId },
        ]),
      ).values(),
    ];
    expect(claims).toHaveLength(3);
    expect(
      await viewKeystoreAccounts(s.alice.fullViewingKey.AK, claims, s.history),
    ).toEqual(found.keystoreAccounts);
    const elsewhere = getAddress("0x00000000000000000000000000000000000000a8");
    expect(
      await viewKeystoreAccounts(
        s.alice.fullViewingKey.AK,
        claims.map((c) => ({ ...c, keystore: elsewhere })),
        s.history,
      ),
    ).toEqual([]);
  });

  it("builds the successor's tree as the predecessor's prefix up to the seed root, then its own events", async () => {
    const trusted = trustedKeystores(s.history);
    expect(trusted.map((t) => [t.address, t.ownFrom])).toEqual([
      [KEYSTORE, 0],
      [SUCCESSOR, 2],
    ]);
    expect(trusted[1].emitters).toEqual([
      KEYSTORE,
      KEYSTORE,
      SUCCESSOR,
      SUCCESSOR,
    ]);
    const tree = await keystoreTreeOf(s.history, SUCCESSOR);
    expect(tree.root()).toBe(s.successor.root());
    expect(tree.leaf(3n)).toBe(await leafHash(s.leaves.aliceRotated));
    expect(tree.leaf(7n)).toBe(0n);
    await expect(keystoreTreeOf(s.history, PLAIN)).rejects.toThrow(
      /is none the pool's spends read/,
    );
  });

  it("finds accounts on a failover keystore that was not seeded", async () => {
    const plain = await SimKeystore.empty(PLAIN);
    const leaf = await plain.register(s.alice, 0n, 3n);
    const found = await restoreAccount(s.alice, {
      ...s.history,
      failoverKeystores: [
        {
          address: PLAIN,
          until: [99n],
          seededFrom: null,
          root: plain.root(),
          events: plain.events,
        },
      ],
    });
    expect(
      found.keystoreAccounts
        .filter((a) => a.heldIn === PLAIN)
        .map((a) => [a.keystore, a.slot, a.leaf]),
    ).toEqual([[PLAIN, 3n, leaf]]);
  });

  it("refuses a successor seeded from a root its predecessor never wrote, or from a keystore never trusted", async () => {
    const k = failover(s.history);
    const withSeed = (seededFrom: FailoverKeystore["seededFrom"]) => ({
      ...s.history,
      failoverKeystores: [{ ...k, seededFrom }],
    });
    await expect(
      restoreAccount(s.alice, withSeed({ predecessor: KEYSTORE, root: 77n })),
    ).rejects.toThrow(/seeded from root 0x4d, which 0x0+[aA]5 never wrote/);
    expect(() =>
      trustedKeystores(withSeed({ predecessor: PLAIN, root: s.seedRoot })),
    ).toThrow(/a keystore the pool never named before it/);
  });

  it("refuses a failover keystore whose events do not replay to its root", async () => {
    const k = failover(s.history);
    await expect(
      restoreAccount(s.alice, {
        ...s.history,
        failoverKeystores: [{ ...k, events: k.events.slice(1) }],
      }),
    ).rejects.toThrow(PoolHistoryError);
    await expect(
      restoreAccount(s.alice, {
        ...s.history,
        failoverKeystores: [{ ...k, root: s.base.root() }],
      }),
    ).rejects.toThrow(/0x0+[aA]6: its events do not replay/);
  });

  it("round-trips the failover keystores through JSON and refuses a malformed entry", () => {
    expect(poolHistoryFromJson(poolHistoryToJson(s.history))).toEqual(
      s.history,
    );
    const k = failover(s.history);
    expect(() =>
      poolHistoryToJson({
        ...s.history,
        failoverKeystores: [{ ...k, address: KEYSTORE }],
      }),
    ).toThrow(/is named twice/);
    expect(() =>
      poolHistoryToJson({
        ...s.history,
        failoverKeystores: [{ ...k, until: [] }],
      }),
    ).toThrow(/carries no failover and was never adopted/);
    expect(() =>
      poolHistoryToJson({
        ...s.history,
        failoverKeystores: [
          { ...k, seededFrom: { predecessor: PLAIN, root: s.seedRoot } },
        ],
      }),
    ).toThrow(/which the history names nowhere before it/);
  });
});

describe("the chain reader follows a keystore failover", () => {
  let s: Scenario;
  let logs: ChainLog[];
  let last: number;

  const hex32 = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;

  beforeAll(async () => {
    s = await scenario();
    const { failoverKeystores: _, ...withoutFailover } = s.history;
    logs = await historyLogs(withoutFailover);
    last = Math.max(...logs.map((l) => l.blockNumber));
    const block = last + 1;
    const at = (
      address: string,
      index: number,
      e: { topics: string[]; data: string },
    ): ChainLog => ({
      address,
      blockNumber: block,
      index,
      removed: false,
      ...e,
    });
    logs.push(
      at(
        SUCCESSOR,
        0,
        KEYSTORE_EVENTS.encodeEventLog("SeededFrom", [
          KEYSTORE,
          hex32(s.seedRoot),
        ]),
      ),
      at(
        POOL,
        1,
        POOL_EVENTS.encodeEventLog("KeystoreFailover", [SUCCESSOR, 99n]),
      ),
      ...s.successor.events.map((e, i) =>
        at(
          SUCCESSOR,
          2 + i,
          KEYSTORE_EVENTS.encodeEventLog("LeafWritten", [
            e.slot,
            e.op,
            hex32(e.leaf),
            e.version,
            hex32(e.spendCommit),
            hex32(e.recoveryCommit),
            hex32(e.pendingCommit),
            e.pendingEta,
            hex32(e.newRoot),
          ]),
        ),
      ),
    );
    last = block;
  });

  const range = (failoverKeystoreRoot?: (k: string) => Promise<bigint>) => ({
    chainId: s.history.chainId,
    pool: POOL,
    keystore: KEYSTORE,
    fromBlock: POOL_BLOCK,
    keystoreFromBlock: KEYSTORE_BLOCK,
    toBlock: last,
    keystoreRoot: s.base.root(),
    maxBlockSpan: 1_000,
    ...(failoverKeystoreRoot === undefined ? {} : { failoverKeystoreRoot }),
  });

  it("reads the successor's seed and events and checks them against its current root", async () => {
    const asked: string[] = [];
    const read = await readPoolHistory(
      logSource(logs, 1_000),
      range(async (k) => {
        asked.push(k);
        return s.successor.root();
      }),
    );
    expect(asked).toEqual([SUCCESSOR]);
    expect(read.failoverKeystores).toEqual(s.history.failoverKeystores);
    expect(read.keystore).toEqual(s.history.keystore);
  });

  it("refuses without a way to read the successor's root, or when its root is not where its events lead", async () => {
    await expect(
      readPoolHistory(logSource(logs, 1_000), range()),
    ).rejects.toThrow(/pass failoverKeystoreRoot/);
    await expect(
      readPoolHistory(
        logSource(logs, 1_000),
        range(async () => s.base.root()),
      ),
    ).rejects.toThrow(/0x0+[aA]6: its events do not replay/);
  });

  it("refuses a SeededFrom after the successor's first event", async () => {
    const moved = logs.map((l) =>
      getAddress(l.address) === SUCCESSOR &&
      KEYSTORE_EVENTS.parseLog(l)?.name === "SeededFrom"
        ? { ...l, index: 99 }
        : l,
    );
    await expect(
      readPoolHistory(
        logSource(moved, 1_000),
        range(async () => s.successor.root()),
      ),
    ).rejects.toThrow(/logs a SeededFrom at .* after its first event/);
  });

  it("reads a failover back to the keystore set at initialize as no new keystore", async () => {
    const back: ChainLog = {
      address: POOL,
      blockNumber: last + 1,
      index: 0,
      removed: false,
      ...POOL_EVENTS.encodeEventLog("KeystoreFailover", [KEYSTORE, 5n]),
    };
    const base = logs.filter(
      (l) =>
        getAddress(l.address) !== SUCCESSOR &&
        POOL_EVENTS.parseLog(l)?.name !== "KeystoreFailover",
    );
    const read = await readPoolHistory(logSource([...base, back], 1_000), {
      ...range(),
      toBlock: last + 1,
    });
    expect(read.failoverKeystores).toBeUndefined();
  });
});

describe("the chain reader follows a keystore adoption", () => {
  let s: Scenario;
  let base: ChainLog[];
  let last: number;

  const hex32 = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;

  // The successor's own logs and the pool's adoption (and, when `failover` holds a closure end, a failover to it
  // first) in one block after the base history.
  const successorLogs = (failover: bigint | null): ChainLog[] => {
    const block = last + 1;
    const out: ChainLog[] = [];
    const at = (address: string, e: { topics: string[]; data: string }) =>
      out.push({
        address,
        blockNumber: block,
        index: out.length,
        removed: false,
        ...e,
      });
    at(
      SUCCESSOR,
      KEYSTORE_EVENTS.encodeEventLog("SeededFrom", [
        KEYSTORE,
        hex32(s.seedRoot),
      ]),
    );
    if (failover !== null)
      at(
        POOL,
        POOL_EVENTS.encodeEventLog("KeystoreFailover", [SUCCESSOR, failover]),
      );
    for (const e of s.successor.events)
      at(
        SUCCESSOR,
        KEYSTORE_EVENTS.encodeEventLog("LeafWritten", [
          e.slot,
          e.op,
          hex32(e.leaf),
          e.version,
          hex32(e.spendCommit),
          hex32(e.recoveryCommit),
          hex32(e.pendingCommit),
          e.pendingEta,
          hex32(e.newRoot),
        ]),
      );
    at(POOL, POOL_EVENTS.encodeEventLog("KeystoreAdopted", [SUCCESSOR]));
    return out;
  };

  const read = (logs: ChainLog[], roots = true) =>
    readPoolHistory(logSource(logs, 1_000), {
      chainId: s.history.chainId,
      pool: POOL,
      keystore: KEYSTORE,
      fromBlock: POOL_BLOCK,
      keystoreFromBlock: KEYSTORE_BLOCK,
      toBlock: last + 1,
      keystoreRoot: s.base.root(),
      maxBlockSpan: 1_000,
      ...(roots
        ? { failoverKeystoreRoot: async () => s.successor.root() }
        : {}),
    });

  beforeAll(async () => {
    s = await scenario();
    const { failoverKeystores: _, ...withoutFailover } = s.history;
    base = await historyLogs(withoutFailover);
    last = Math.max(...base.map((l) => l.blockNumber));
  });

  it("reads an adopted keystore's seed and events, and the restore finds the accounts registered there", async () => {
    const history = await read([...base, ...successorLogs(null)]);
    expect(history.adoptedKeystores).toEqual([SUCCESSOR]);
    expect(history.failoverKeystores).toEqual([
      { ...failover(s.history), until: [] },
    ]);
    expect(baseKeystore(history)).toBe(SUCCESSOR);
    const found = await restoreAccount(s.alice, history);
    expect(
      found.keystoreAccounts
        .filter((a) => a.heldIn === SUCCESSOR)
        .map((a) => [a.keystore, a.slot, a.leaf]),
    ).toEqual([
      [KEYSTORE, 3n, s.leaves.aliceRotated],
      [SUCCESSOR, 9n, s.leaves.aliceOnSuccessor],
    ]);
    expect((await keystoreTreeOf(history, SUCCESSOR)).root()).toBe(
      s.successor.root(),
    );
  });

  it("reads a failover followed by the adoption of the same keystore as one entry", async () => {
    const history = await read([...base, ...successorLogs(99n)]);
    expect(history.failoverKeystores).toEqual(s.history.failoverKeystores);
    expect(history.adoptedKeystores).toEqual([SUCCESSOR]);
    expect(baseKeystore(history)).toBe(SUCCESSOR);
    expect(baseKeystore(s.history)).toBe(KEYSTORE);
  });

  it("names the last adoption as the base keystore, a later adoption back to the initialize keystore included", async () => {
    const adopted = successorLogs(null);
    const back: ChainLog = {
      address: POOL,
      blockNumber: last + 1,
      index: adopted.length,
      removed: false,
      ...POOL_EVENTS.encodeEventLog("KeystoreAdopted", [KEYSTORE]),
    };
    const history = await read([...base, ...adopted, back]);
    expect(history.adoptedKeystores).toEqual([SUCCESSOR, KEYSTORE]);
    expect(baseKeystore(history)).toBe(KEYSTORE);
    expect(
      baseKeystore({ ...history, adoptedKeystores: [KEYSTORE, SUCCESSOR] }),
    ).toBe(SUCCESSOR);
  });

  it("refuses an adoption without a way to read the adopted keystore's root", async () => {
    await expect(
      read([...base, ...successorLogs(null)], false),
    ).rejects.toThrow(
      /failed over to or adopted keystore 0x0+[aA]6; pass failoverKeystoreRoot/,
    );
  });

  it("round-trips the adoptions through JSON and refuses an adoption the history cannot rebuild", async () => {
    const history = await read([...base, ...successorLogs(null)]);
    expect(poolHistoryFromJson(poolHistoryToJson(history))).toEqual(history);
    expect(() =>
      poolHistoryToJson({ ...history, adoptedKeystores: [SUCCESSOR, PLAIN] }),
    ).toThrow(/adopted keystore 1 0x0+[aA]7 is neither the keystore set/);
    expect(() =>
      poolHistoryToJson({ ...history, adoptedKeystores: undefined }),
    ).toThrow(/carries no failover and was never adopted/);
  });
});
