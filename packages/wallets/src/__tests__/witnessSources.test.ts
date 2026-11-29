import { describe, it, expect } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { toFr } from "../crypto/fields.js";
import { newSeededTree } from "../merkle/genesis.js";
import {
  LocalTreeWitnessSource,
  IndexerWitnessSource,
  WitnessSourceError,
  foldPath,
} from "../tx/witnessSources.js";

const CHAIN = 31337n;

async function treeWith(leaves: Fr[]) {
  const t = await newSeededTree(CHAIN);
  for (const l of leaves) await t.insert(l);
  return t;
}

/** A chain whose latest checkpoint covers `count` leaves. */
const checkpointAt = (count: number) => ({
  latestCheckpointCount: async () => count,
});

/** A source over `tree` whose latest checkpoint covers every synced leaf. */
const fullySaved = (tree: Awaited<ReturnType<typeof treeWith>>) =>
  new LocalTreeWitnessSource(tree, checkpointAt(tree.nextLeafIndex));

describe("LocalTreeWitnessSource", () => {
  it("returns a witness that folds back to the tree root", async () => {
    const leaves = [toFr(11n), toFr(22n), toFr(33n)];
    const tree = await treeWith(leaves);
    const src = fullySaved(tree);

    // Genesis occupies index 0, so the second inserted note sits at index 2.
    const w = await src.witnessFor(toFr(22n), 2);
    expect(w.leafIndex).toBe(2);
    expect(await foldPath(toFr(22n), w.leafIndex, w.siblings)).toStrictEqual(
      w.root,
    );
    expect(w.root).toStrictEqual(tree.getRoot());
  });

  it("fails CLOSED for an index it has not synced", async () => {
    const src = fullySaved(await treeWith([toFr(11n)]));
    await expect(src.witnessFor(toFr(999n), 2)).rejects.toMatchObject({
      name: "WitnessSourceError",
      reason: "LEAF_NOT_FOUND",
    });
  });

  it("serves each copy of a duplicated leaf at the index the caller expects", async () => {
    const tree = await treeWith([toFr(11n), toFr(22n), toFr(22n)]);
    const src = fullySaved(tree);
    for (const index of [2, 3]) {
      const w = await src.witnessFor(toFr(22n), index);
      expect(w.leafIndex).toBe(index);
      expect(await foldPath(toFr(22n), index, w.siblings)).toStrictEqual(
        tree.getRoot(),
      );
    }
  });

  it("refuses an expected index that holds a different leaf", async () => {
    const src = fullySaved(await treeWith([toFr(11n), toFr(22n)]));
    await expect(src.witnessFor(toFr(22n), 1)).rejects.toMatchObject({
      reason: "LEAF_INDEX_MISMATCH",
    });
  });

  it("refuses an expected index that is not a non-negative integer", async () => {
    const src = fullySaved(await treeWith([toFr(11n)]));
    for (const index of [-1, 1.5, Number.NaN]) {
      await expect(src.witnessFor(toFr(11n), index)).rejects.toThrow(
        WitnessSourceError,
      );
      await expect(src.witnessFor(toFr(11n), index)).rejects.toMatchObject({
        reason: "INVALID_LEAF_INDEX",
      });
    }
  });
});

describe("LocalTreeWitnessSource at the latest checkpoint", () => {
  const leaves = [toFr(11n), toFr(22n), toFr(33n), toFr(44n), toFr(55n)];

  it("builds the path and root at the checkpoint count, not the synced count", async () => {
    const tree = await treeWith(leaves);
    const src = new LocalTreeWitnessSource(tree, checkpointAt(4));
    const w = await src.witnessFor(toFr(22n), 2);
    const savedAtFour = await treeWith(leaves.slice(0, 3));
    expect(w.root).toStrictEqual(savedAtFour.getRoot());
    expect(w.root.equals(tree.getRoot())).toBe(false);
    expect(await foldPath(toFr(22n), 2, w.siblings)).toStrictEqual(w.root);
  });

  it("refuses a leaf the latest checkpoint does not cover", async () => {
    const src = new LocalTreeWitnessSource(
      await treeWith(leaves),
      checkpointAt(4),
    );
    await expect(src.witnessFor(toFr(44n), 4)).rejects.toMatchObject({
      reason: "LEAF_NOT_CHECKPOINTED",
    });
  });

  it("refuses a checkpoint beyond the synced tree", async () => {
    const src = new LocalTreeWitnessSource(
      await treeWith(leaves.slice(0, 2)),
      checkpointAt(5),
    );
    await expect(src.witnessFor(toFr(11n), 1)).rejects.toMatchObject({
      reason: "TREE_BEHIND_CHECKPOINT",
    });
  });

  it("refuses a malformed checkpoint count and reports a failed read", async () => {
    const tree = await treeWith(leaves);
    for (const bad of [0, -1, 2.5, Number.NaN]) {
      await expect(
        new LocalTreeWitnessSource(tree, checkpointAt(bad)).witnessFor(
          toFr(11n),
          1,
        ),
      ).rejects.toMatchObject({ reason: "MALFORMED_RESPONSE" });
    }
    const failing = {
      latestCheckpointCount: async (): Promise<number> => {
        throw new Error("rpc down");
      },
    };
    await expect(
      new LocalTreeWitnessSource(tree, failing).witnessFor(toFr(11n), 1),
    ).rejects.toMatchObject({ reason: "TRANSPORT" });
  });
});

describe("IndexerWitnessSource", () => {
  /** Serve honest witnesses out of a real local tree, as a correct indexer would. */
  async function honestTransport(leaves: Fr[]) {
    const tree = await treeWith(leaves);
    const local = fullySaved(tree);
    return async (leafHex: string, leafIndex: number) => {
      const w = await local.witnessFor(Fr.fromString(leafHex), leafIndex);
      return {
        leafIndex: w.leafIndex,
        siblings: w.siblings.map((s) => s.toString()),
        root: w.root.toString(),
      };
    };
  }

  it("accepts an honest witness", async () => {
    const src = new IndexerWitnessSource(
      await honestTransport([toFr(11n), toFr(22n)]),
    );
    const w = await src.witnessFor(toFr(22n), 2);
    expect(w.leafIndex).toBe(2);
    expect(await foldPath(toFr(22n), w.leafIndex, w.siblings)).toStrictEqual(
      w.root,
    );
  });

  it("asks the transport for the expected copy of a duplicated leaf", async () => {
    const requested: number[] = [];
    const honest = await honestTransport([toFr(11n), toFr(22n), toFr(22n)]);
    const src = new IndexerWitnessSource(async (leafHex, leafIndex) => {
      requested.push(leafIndex);
      return honest(leafHex, leafIndex);
    });
    const w = await src.witnessFor(toFr(22n), 3);
    expect(requested).toEqual([3]);
    expect(w.leafIndex).toBe(3);
  });

  it("REJECTS a server that answers with the first copy instead of the expected one", async () => {
    const honest = await honestTransport([toFr(11n), toFr(22n), toFr(22n)]);
    const firstMatch = async (leafHex: string) => honest(leafHex, 2);
    const src = new IndexerWitnessSource(firstMatch);
    await expect(src.witnessFor(toFr(22n), 3)).rejects.toMatchObject({
      reason: "LEAF_INDEX_MISMATCH",
    });
  });

  // The property the whole untrusted-source design rests on. A hostile indexer can refuse to answer; what it
  // must not be able to do is hand back a witness the wallet builds a proof on.
  it("REJECTS a witness whose siblings do not reproduce its own claimed root", async () => {
    const honest = await honestTransport([toFr(11n), toFr(22n)]);
    const hostile = async (leafHex: string, leafIndex: number) => {
      const w = await honest(leafHex, leafIndex);
      // Tamper with one sibling while keeping the advertised root.
      const siblings = [...w.siblings];
      siblings[0] = toFr(0xdeadn).toString();
      return { ...w, siblings };
    };
    const src = new IndexerWitnessSource(hostile);
    await expect(src.witnessFor(toFr(22n), 2)).rejects.toMatchObject({
      reason: "ROOT_MISMATCH",
    });
  });

  it("rejects siblings relocated to another index, so one note cannot fold to a second index", async () => {
    const honest = await honestTransport([toFr(11n), toFr(22n)]);
    const relocating = async (leafHex: string, leafIndex: number) => {
      // The real copy's siblings, served for an index four places away. Before the level was absorbed into
      // the tree hash this reproduced the identical root and minted a second nullifier for one note.
      const w = await honest(leafHex, leafIndex - 4);
      return { ...w, leafIndex };
    };
    const src = new IndexerWitnessSource(relocating);
    await expect(src.witnessFor(toFr(22n), 6)).rejects.toMatchObject({
      reason: expect.stringMatching(/ROOT_MISMATCH|MALFORMED_RESPONSE/),
    });
  });

  it("rejects a malformed response rather than passing it on", async () => {
    const src = new IndexerWitnessSource(async () => ({
      leafIndex: 1,
      siblings: ["0x1"],
      root: "0x2",
    }));
    await expect(src.witnessFor(toFr(1n), 1)).rejects.toMatchObject({
      reason: "MALFORMED_RESPONSE",
    });
  });

  it("surfaces a transport failure as a typed error", async () => {
    const src = new IndexerWitnessSource(async () => {
      throw new Error("connection reset");
    });
    await expect(src.witnessFor(toFr(1n), 1)).rejects.toMatchObject({
      reason: "TRANSPORT",
    });
  });
});
