import { beforeAll, describe, expect, it } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import {
  leaf,
  LEAF_BLOCK_SIZE,
  newSeededTree,
  TREE_DEPTH,
  type LeanIMT,
} from "@hisoka/wallets";
import { foldPath } from "@hisoka/wallets/tx";
import {
  emptyStatePayload,
  PAD_TIERS,
  parseStatePayload,
  serializeStatePayload,
  type UnspentNote,
} from "@hisoka/pss-client";
import {
  blockNode,
  pathStub,
  PathStubError,
  STUB_BYTES,
  STUB_LEVELS,
  stubBase64,
  stubJsonHex,
  upperSiblings,
} from "../../experimental/pathStub.js";
import {
  capacity,
  NOTE_SPEND_KEY,
  payloadBytes,
  withNotes,
  type NoteSpendRecord,
} from "../../experimental/pssStubLayout.js";
import { CHAIN_ID, note } from "../fixtures/tree.js";

const FULL_BLOCKS = 2;
const PARTIAL_TAIL = 300;
const LATER_LEAVES = 900;

const hex = (fs: readonly Fr[]): string[] => fs.map((f) => f.toString());

function blockOf(tree: LeanIMT, b: number): Fr[] {
  return (tree.levels[0] ?? []).slice(
    b * LEAF_BLOCK_SIZE,
    (b + 1) * LEAF_BLOCK_SIZE,
  );
}

async function blockNodes(tree: LeanIMT): Promise<Fr[]> {
  const nodes: Fr[] = [];
  const count = tree.nextLeafIndex;
  for (let b = 0; b * LEAF_BLOCK_SIZE < count; b++)
    nodes.push(await blockNode(blockOf(tree, b)));
  return nodes;
}

async function grow(tree: LeanIMT, from: number, count: number): Promise<void> {
  for (let i = from; i < from + count; i++)
    await tree.insert(await leaf(note(BigInt(i))));
}

describe("path stub", () => {
  let tree: LeanIMT;
  const probes = [
    1,
    5,
    LEAF_BLOCK_SIZE - 1,
    LEAF_BLOCK_SIZE + 77,
    2 * LEAF_BLOCK_SIZE - 1,
  ];
  const stubs = new Map<number, Fr[]>();

  beforeAll(async () => {
    tree = await newSeededTree(CHAIN_ID);
    await grow(tree, 1, FULL_BLOCKS * LEAF_BLOCK_SIZE + PARTIAL_TAIL - 1);
    for (const i of probes) {
      const b = Math.floor(i / LEAF_BLOCK_SIZE);
      stubs.set(i, await pathStub(blockOf(tree, b), i % LEAF_BLOCK_SIZE));
    }
  }, 120_000);

  it("equals the pool path's low levels, and stays equal after the pool grows", async () => {
    for (const i of probes) {
      expect(hex(tree.getMerklePath(i).slice(0, STUB_LEVELS))).toEqual(
        hex(stubs.get(i) ?? []),
      );
    }
    await grow(tree, tree.nextLeafIndex, LATER_LEAVES);
    for (const i of probes) {
      expect(hex(tree.getMerklePath(i).slice(0, STUB_LEVELS))).toEqual(
        hex(stubs.get(i) ?? []),
      );
    }
  }, 120_000);

  it("folds to the pool root with upper levels from level-10 nodes alone", async () => {
    const nodes = await blockNodes(tree);
    expect(nodes.length).toBe(Math.ceil(tree.nextLeafIndex / LEAF_BLOCK_SIZE));
    for (const i of probes) {
      const stub = stubs.get(i) ?? [];
      const upper = await upperSiblings(nodes, Math.floor(i / LEAF_BLOCK_SIZE));
      const path = [...stub, ...upper];
      expect(path.length).toBe(TREE_DEPTH);
      expect(hex(path)).toEqual(hex(tree.getMerklePath(i)));
      const own = (tree.levels[0] ?? [])[i] ?? new Fr(0n);
      expect((await foldPath(own, i, path)).toString()).toBe(
        tree.getRoot().toString(),
      );
    }
  }, 120_000);

  it("is refused for a block that is not full yet", async () => {
    const newest = Math.floor((tree.nextLeafIndex - 1) / LEAF_BLOCK_SIZE);
    await expect(pathStub(blockOf(tree, newest), 0)).rejects.toThrow(
      PathStubError,
    );
    await expect(pathStub(blockOf(tree, 0), LEAF_BLOCK_SIZE)).rejects.toThrow(
      /OFFSET_OUT_OF_BLOCK/,
    );
  });

  it("measures 320 B binary, 428 B base64, 691 B as PSS JSON hex", () => {
    const stub = stubs.get(5) ?? [];
    expect(STUB_BYTES).toBe(320);
    expect(stubBase64(stub).length).toBe(428);
    expect(JSON.stringify(stubJsonHex(stub)).length).toBe(691);
  });
});

const NOTE_AMOUNT = 1_234_567_890_123_456_789n;
const FIRST_LEAF = 1_000_000;
const FIRST_BLOCK = 21_000_000;
const SEARCH_BOUND = 20_000;

const word = (seed: number, salt: number): string =>
  `0x${((BigInt(seed) << 32n) | BigInt(salt)).toString(16).padStart(64, "9")}`;

function unspent(i: number): UnspentNote {
  return {
    leafIndex: FIRST_LEAF + i,
    assetId: `0x${(0xa0b86991n + BigInt(i % 7)).toString(16).padStart(40, "c")}`,
    amount: (NOTE_AMOUNT + BigInt(i)).toString(),
    nullifier: word(i, 1),
    block: FIRST_BLOCK + i,
    blockHash: word(i, 2),
  };
}

const SENTINEL_PARENTS = word(0, 3);

describe("PSS capacity with the spend set and path stub", () => {
  const base = emptyStatePayload(`0x${"ab".repeat(16)}`, "web", 1_700_000_000);
  let stubHex: string[] = [];
  let stub64 = "";

  beforeAll(async () => {
    const tree = await newSeededTree(CHAIN_ID);
    await grow(tree, 1, LEAF_BLOCK_SIZE - 1);
    const stub = await pathStub(blockOf(tree, 0), 5);
    stubHex = stubJsonHex(stub);
    stub64 = stubBase64(stub);
  }, 120_000);

  const memoSpend = (n: UnspentNote): NoteSpendRecord => ({
    parents: SENTINEL_PARENTS,
    noteType: 1,
    conditionsHash: "0x0",
    cek: {
      kind: "memo",
      address: n.leafIndex % 50,
      ephX: word(n.leafIndex, 4),
      cekWrap: word(n.leafIndex, 5),
    },
  });
  const selfSpend = (n: UnspentNote): NoteSpendRecord => ({
    parents: String(n.leafIndex - 3),
    noteType: 1,
    conditionsHash: "0x0",
    cek: { kind: "self", index: n.leafIndex % 4096 },
  });
  const layouts: Record<string, (n: number) => ReturnType<typeof withNotes>> = {
    today: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
      ),
    memoSpendSet: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
        memoSpend,
      ),
    selfSpendSet: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
        selfSpend,
      ),
    stubHex: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
        () => ({ stub: stubHex }),
      ),
    stub64: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
        () => ({ stub: stub64 }),
      ),
    memoStubHex: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
        (u) => ({ ...memoSpend(u), stub: stubHex }),
      ),
    memoStub64: (n) =>
      withNotes(
        base,
        Array.from({ length: n }, (_, i) => unspent(i)),
        (u) => ({ ...memoSpend(u), stub: stub64 }),
      ),
  };

  it("pins bytes per note for each layout", () => {
    const perNote = Object.fromEntries(
      Object.entries(layouts).map(([name, layout]) => [
        name,
        payloadBytes(layout(101)) - payloadBytes(layout(100)),
      ]),
    );
    expect(perNote).toEqual({
      today: 287,
      memoSpendSet: 603,
      selfSpendSet: 389,
      stubHex: 998,
      stub64: 737,
      memoStubHex: 1302,
      memoStub64: 1041,
    });
  });

  it("pins the note capacity of every padding tier", () => {
    const measured = Object.fromEntries(
      Object.entries(layouts).map(([name, layout]) => [
        name,
        PAD_TIERS.map((tier) => capacity(layout, tier, SEARCH_BOUND)),
      ]),
    );
    expect(measured).toEqual({
      today: [56, 455, 3652],
      memoSpendSet: [26, 216, 1736],
      selfSpendSet: [41, 336, 2688],
      stubHex: [16, 131, 1050],
      stub64: [21, 177, 1422],
      memoStubHex: [12, 100, 804],
      memoStub64: [15, 125, 1006],
    });
  });

  it("round-trips through today's parser with the spend data kept verbatim", () => {
    const payload = layouts.memoStub64?.(3);
    if (payload === undefined) throw new Error("layout missing");
    const parsed = parseStatePayload(
      JSON.parse(serializeStatePayload(payload)),
    );
    expect(parsed.known.unspentNotes.length).toBe(3);
    expect(parsed.extra[NOTE_SPEND_KEY]).toEqual(payload.extra[NOTE_SPEND_KEY]);
  });
});
