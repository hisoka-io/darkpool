import { Fr } from "@aztec/foundation/fields";
import type { Point } from "@zk-kit/baby-jubjub";
import {
  DarkAccount,
  demEncrypt,
  genesisLeaf,
  LeanIMT,
  publicKey,
  TREE_DEPTH,
  type MintedNote,
  type SentMemoNote,
} from "@hisoka/wallets";
import { configFor, FakeChain } from "./chain.js";
import type { ChainConfig } from "../../config.js";

export const MNEMONIC =
  "test test test test test test test test test test test junk";
export const OTHER_MNEMONIC =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
export const DEPLOY = 5;
export const CHAIN_ID = 31337n;

/** Compliance keys by version: v1, v2, v3. */
export const COMPLIANCE_SK = [101n, 202n, 303n].map((s) => new Fr(s));
export const COMPLIANCE_PK: Point<bigint>[] = COMPLIANCE_SK.map((sk) =>
  publicKey(sk),
);

function word(f: Fr): string {
  return `0x${f.toBigInt().toString(16).padStart(64, "0")}`;
}

/** The seven transmitted ciphertext words a note event carries. */
export async function packedCiphertext(
  m: Pick<MintedNote, "cek" | "note">,
): Promise<Fr[]> {
  const n = m.note;
  return demEncrypt(m.cek, [
    n.noteVersion,
    n.assetId,
    n.noteType,
    n.conditionsHash,
    n.value,
    n.owner,
    n.parents,
  ]);
}

interface PoolLeaf {
  readonly leaf: Fr;
  readonly block: number;
}

interface SavedCheckpoint {
  readonly block: number;
  readonly leafCount: number;
  readonly root: Fr;
}

/**
 * A pool on a `FakeChain` that behaves like DarkPool: one LeanIMT with the genesis leaf, the note event per insert,
 * `CheckpointSaved` with the real root, `isKnownRoot` over every root a checkpoint saved, and the state the pool held
 * at any block. With `checkpointEveryInsert` (the default) every insert is followed by a checkpoint, as in a pool
 * busy enough that every action fires the trigger; without it only `checkpoint` saves a root. A chain reorg drops
 * the leaves and checkpoints of the replaced blocks.
 */
export class SimPool {
  readonly chain: FakeChain;
  readonly config: ChainConfig;
  leaves: PoolLeaf[] = [];
  checkpoints: SavedCheckpoint[] = [];
  checkpointEveryInsert = true;
  complianceVersion = 1;
  rotations: {
    block: number;
    version: number;
    pk: Point<bigint>;
  }[] = [];

  constructor(height: number) {
    this.chain = new FakeChain(height);
    this.config = configFor(DEPLOY);
    this.chain.compliance = (n) => {
      if (n < DEPLOY) return { x: 0n, y: 0n, version: 0 };
      const live = this.rotations.filter((r) => r.block <= n);
      const last = live[live.length - 1];
      const pk = last === undefined ? COMPLIANCE_PK[0]! : last.pk;
      return { x: pk[0], y: pk[1], version: last?.version ?? 1 };
    };
    this.chain.poolCall = (name, args, block) => {
      const at = this.leaves.filter((l) => l.block <= block);
      const saved = this.checkpoints.filter((c) => c.block <= block);
      const latest = saved[saved.length - 1];
      if (name === "getNextLeafIndex") return [BigInt(at.length)];
      if (name === "getCurrentRoot") return [word(latest?.root ?? Fr.ZERO)];
      if (name === "latestCheckpoint") {
        return latest === undefined
          ? [word(Fr.ZERO), 0n, 0n]
          : [
              word(latest.root),
              BigInt(latest.leafCount),
              BigInt(this.chain.timestampOf(latest.block)),
            ];
      }
      if (name === "isKnownRoot") {
        const asked = BigInt(args[0] as string);
        return [saved.some((c) => c.root.toBigInt() === asked)];
      }
      throw new Error(`unscripted pool call ${name}`);
    };
  }

  #roots = new Map<string, Fr>();

  #rootOf(leaves: readonly PoolLeaf[]): Fr {
    const key = leaves.map((l) => l.leaf.toString()).join(",");
    const known = this.#roots.get(key);
    if (known === undefined) throw new Error("root of an unseen prefix");
    return known;
  }

  async #remember(leaves: readonly PoolLeaf[]): Promise<Fr> {
    const tree = new LeanIMT(TREE_DEPTH);
    for (const l of leaves) await tree.insert(l.leaf);
    const root = tree.getRoot();
    this.#roots.set(leaves.map((l) => l.leaf.toString()).join(","), root);
    return root;
  }

  static async create(height = 60): Promise<SimPool> {
    const pool = new SimPool(height);
    const pk = COMPLIANCE_PK[0]!;
    pool.chain.emit(DEPLOY, "ComplianceKeyRotated", [0n, 1n, pk[0], pk[1]]);
    const genesis = await genesisLeaf(CHAIN_ID);
    await pool.#append(DEPLOY, genesis);
    await pool.checkpoint(DEPLOY);
    pool.chain.emit(DEPLOY, "GenesisSeeded", [CHAIN_ID, word(genesis)]);
    return pool;
  }

  async #append(block: number, leaf: Fr): Promise<number> {
    const index = this.leaves.length;
    this.leaves.push({ leaf, block });
    await this.#remember(this.leaves);
    return index;
  }

  async #afterInsert(block: number): Promise<void> {
    if (this.checkpointEveryInsert) await this.checkpoint(block);
  }

  /** Saves a root over every leaf so far, as `checkpoint()` does; a no-op when nothing is pending. */
  async checkpoint(block: number): Promise<void> {
    const leafCount = this.leaves.length;
    const last = this.checkpoints[this.checkpoints.length - 1];
    if (last !== undefined && last.leafCount === leafCount) return;
    const root = this.#rootOf(this.leaves);
    this.checkpoints.push({ block, leafCount, root });
    this.chain.emit(block, "CheckpointSaved", [word(root), BigInt(leafCount)]);
  }

  /** Inserts a self note the way `_insertNote` does and returns its leaf index. */
  async insertSelf(block: number, minted: MintedNote): Promise<number> {
    const index = await this.#append(block, minted.commitment);
    this.chain.emit(block, "NewNote", [
      BigInt(index),
      word(minted.commitment),
      minted.ephPub[0],
      (await packedCiphertext(minted)).map(word),
    ]);
    await this.#afterInsert(block);
    return index;
  }

  /** Inserts a memo the way `_insertMemoAt` does. */
  async insertMemo(block: number, memo: SentMemoNote): Promise<number> {
    const index = await this.#append(block, memo.commitment);
    this.chain.emit(block, "NewPrivateMemo", [
      BigInt(index),
      word(memo.commitment),
      memo.inPub[0],
      memo.ephPub[0],
      memo.cekWrap.toBigInt(),
      (await packedCiphertext(memo)).map(word),
    ]);
    await this.#afterInsert(block);
    return index;
  }

  /** Inserts a note from raw public-input words, as `_insertNote` does with a proof's outputs. */
  async insertRaw(
    block: number,
    leaf: Fr,
    ephX: Fr,
    ct: readonly Fr[],
  ): Promise<number> {
    const index = await this.#append(block, leaf);
    this.chain.emit(block, "NewNote", [
      BigInt(index),
      word(leaf),
      ephX.toBigInt(),
      ct.map(word),
    ]);
    await this.#afterInsert(block);
    return index;
  }

  async insertRawMemo(
    block: number,
    leaf: Fr,
    tag: Fr,
    ephX: Fr,
    cekWrap: Fr,
    ct: readonly Fr[],
  ): Promise<number> {
    const index = await this.#append(block, leaf);
    this.chain.emit(block, "NewPrivateMemo", [
      BigInt(index),
      word(leaf),
      tag.toBigInt(),
      ephX.toBigInt(),
      cekWrap.toBigInt(),
      ct.map(word),
    ]);
    await this.#afterInsert(block);
    return index;
  }

  /** `pk` defaults to the fixture key for `version`; the pool, like DarkPool, takes any key it is given. */
  rotate(
    block: number,
    version: number,
    pk: Point<bigint> = COMPLIANCE_PK[version - 1]!,
  ): void {
    this.rotations.push({ block, version, pk });
    this.chain.emit(block, "ComplianceKeyRotated", [
      BigInt(version - 1),
      BigInt(version),
      pk[0],
      pk[1],
    ]);
  }

  spend(block: number, nullifier: Fr): void {
    this.chain.emit(block, "NullifierSpent", [word(nullifier)]);
  }

  /** Replaces every block from `height` (new hashes, logs dropped), as a real reorg does. */
  reorgFrom(height: number): void {
    this.chain.reorgFrom(height);
    this.leaves = this.leaves.filter((l) => l.block < height);
    this.checkpoints = this.checkpoints.filter((c) => c.block < height);
    this.rotations = this.rotations.filter((r) => r.block < height);
  }

  root(): Fr {
    return this.#rootOf(this.leaves);
  }
}

export async function accounts(): Promise<{
  readonly alice: DarkAccount;
  readonly bob: DarkAccount;
}> {
  return {
    alice: await DarkAccount.fromMnemonic(MNEMONIC),
    bob: await DarkAccount.fromMnemonic(OTHER_MNEMONIC),
  };
}
