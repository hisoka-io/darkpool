import { Fr } from "@aztec/foundation/fields";
import { describe, expect, it } from "vitest";
import { LeanIMT } from "../merkle/LeanIMT";
import { genesisLeaf } from "../merkle/genesis";
import { deriveAddress } from "../keys/account";
import { SeedRoot } from "../keys";
import {
  foldPath,
  NoteTreeError,
  noteTreeFromHistory,
  PoolHistoryError,
  restoreAccount,
} from "../state";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";

const CHAIN = 31337n;
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const fr = (v: bigint) => new Fr(v);

async function treeOf(n: number): Promise<LeanIMT> {
  const t = new LeanIMT(32);
  for (let i = 1; i <= n; i++) await t.insert(fr(BigInt(i)));
  return t;
}

describe("note tree", () => {
  it("folds a path exactly as the Noir inclusion proof KAT does", async () => {
    const siblings = [
      3n,
      0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383n,
      0x232400b3cca0da78d26295f345d21e9bf8949238bee02b285140ebf183119982n,
      0n,
      0n,
      0n,
      0n,
      0n,
    ].map(fr);
    expect((await foldPath(fr(4n), 3n, siblings)).toBigInt()).toBe(
      0x0738cba9a9f3e94b55b9a591c0f0dbd3567358ec0c204e21f565c9d3a744fc3cn,
    );
    await expect(foldPath(fr(4n), 3n + 256n, siblings)).rejects.toThrow(
      NoteTreeError,
    );
    await expect(foldPath(fr(4n), 3n + (1n << 4n), siblings)).rejects.toThrow(
      /right of empty level 4/,
    );
  });

  it("every path at every past count folds to that count's root", async () => {
    const t = await treeOf(23);
    for (let c = 1; c <= 23; c++) {
      const root = await t.getRootAt(c);
      for (let i = 0; i < c; i++) {
        const path = await t.getMerklePathAt(i, c);
        expect(path.length).toBe(32);
        expect(
          (await foldPath(fr(BigInt(i + 1)), BigInt(i), path)).equals(root),
          `leaf ${i} at count ${c}`,
        ).toBe(true);
      }
    }
  });

  it("rebuilds the pool's tree from its history: genesis first, each restored note at its index", async () => {
    const pool = await SimulatedPool.create(CHAIN, 0xc0ffeen);
    const w = await LiveWallet.of(
      await (
        await SeedRoot.fromMnemonic(
          "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
      ).account(0n, null),
    );
    const a0 = await deriveAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const n = await pool.deposit(w, a0, 0n, 50n, ASSET);
    await pool.split(w, n, 20n);
    const history = pool.history();
    const tree = await noteTreeFromHistory(history);
    expect(tree.nextLeafIndex).toBe(4);
    expect(tree.levels[0][0].equals(await genesisLeaf(CHAIN))).toBe(true);
    const restored = await restoreAccount(w.spending, history);
    for (const note of restored.notes) {
      const path = tree.getMerklePath(Number(note.leafIndex));
      expect(
        (await foldPath(fr(note.leaf), note.leafIndex, path)).equals(
          tree.getRoot(),
        ),
      ).toBe(true);
    }
    const [, split] = history.actions;
    const gapped = {
      ...history,
      actions: [
        history.actions[0],
        {
          ...split,
          outputs: split.outputs.map((o) => ({
            ...o,
            leafIndex: o.leafIndex + 1n,
          })),
        },
      ],
    };
    await expect(noteTreeFromHistory(gapped)).rejects.toBeInstanceOf(
      PoolHistoryError,
    );
    const grown = new LeanIMT(32);
    await grown.insert(await genesisLeaf(CHAIN));
    const outputs: (typeof split.outputs)[number][] = [];
    for (let i = 1n; i <= 18n; i++) {
      const rebuilt = await noteTreeFromHistory({
        ...history,
        actions: [{ ...split, outputs }],
      });
      expect(rebuilt.nextLeafIndex).toBe(grown.nextLeafIndex);
      expect(rebuilt.levels, `${i} leaves`).toEqual(grown.levels);
      expect(rebuilt.getRoot().equals(grown.getRoot())).toBe(true);
      outputs.push({ ...split.outputs[0], leafIndex: i, leaf: 1000n + i });
      await grown.insert(fr(1000n + i));
    }
  });
});
