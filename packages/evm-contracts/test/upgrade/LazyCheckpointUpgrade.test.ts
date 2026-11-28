import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { LeanIMT, toFr } from "@hisoka/wallets";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import type { DarkPool } from "../../typechain-types";
import { COMPLIANCE_PK, newSeededTree } from "../helpers/fixtures";
import {
  BN254_FR,
  b32,
  deployStubbedPool,
  type StubbedPool,
} from "../helpers/settlementFixtures";

// A pool upgraded in place from per-insert roots: every root it saved is stored as `true` (stamp 1), no checkpoint
// namespace exists, and the old walk left scratch writes at frontier levels the checkpoint fold never reads. That
// storage image is written directly here, from the roots and frontier a per-insert pool leaves, then the pool is
// switched to checkpoint roots.
const TREE_LOCATION =
  0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n;
const CHECKPOINTS_LOCATION =
  0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900n;
const LEGACY_LEAVES = 37;

const mappingSlot = (key: bigint, base: bigint): string =>
  ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint256", "uint256"],
      [key, base],
    ),
  );

async function setWord(addr: string, slot: string | bigint, value: bigint) {
  await ethers.provider.send("hardhat_setStorageAt", [
    addr,
    typeof slot === "bigint" ? ethers.toBeHex(slot, 32) : slot,
    ethers.toBeHex(value, 32),
  ]);
}

const word = async (addr: string, slot: string | bigint): Promise<bigint> =>
  BigInt(
    await ethers.provider.getStorage(
      addr,
      typeof slot === "bigint" ? ethers.toBeHex(slot, 32) : slot,
    ),
  );

const leafAt = (i: number): bigint =>
  (BigInt(ethers.keccak256(ethers.toBeHex(0x1a2e00n + BigInt(i), 32))) %
    (BN254_FR - 1n)) +
  1n;

async function depositLeaf(pool: StubbedPool, leaf: bigint) {
  const pi = new Array<string>(13).fill(b32(0n));
  pi[0] = b32(COMPLIANCE_PK[0]);
  pi[1] = b32(COMPLIANCE_PK[1]);
  pi[2] = b32(leaf);
  pi[4] = b32(1n);
  pi[5] = ethers.zeroPadValue(await pool.token.getAddress(), 32);
  return (await pool.darkPool.deposit("0x", pi)).wait();
}

/**
 * Inserts LEGACY_LEAVES leaves with a checkpoint after each (the per-insert root set), then rewrites storage into
 * the image a per-insert pool leaves: every root stamped `true`, the checkpoint word absent, scratch levels dirty.
 */
async function legacyPool() {
  const pool = await deployStubbedPool();
  const addr = await pool.darkPool.getAddress();
  const tree = await newSeededTree();
  const roots = [tree.getRoot().toString()];
  for (let i = 0; i < LEGACY_LEAVES; i++) {
    await depositLeaf(pool, leafAt(i));
    await pool.darkPool.checkpoint();
    roots.push((await tree.insert(toFr(leafAt(i)))).toString());
    expect(await pool.darkPool.getCurrentRoot()).to.equal(roots[i + 1]);
  }
  for (const root of roots) {
    await setWord(addr, mappingSlot(BigInt(root), TREE_LOCATION + 4n), 1n);
  }
  await setWord(addr, CHECKPOINTS_LOCATION, 0n);
  const n = BigInt(LEGACY_LEAVES + 1);
  for (let level = 0n; level <= 32n; level++) {
    if ((n >> level) & 1n) continue;
    await setWord(
      addr,
      mappingSlot(level, TREE_LOCATION + 1n),
      0xdead00n + level,
    );
  }
  return { pool, addr, tree, roots };
}

async function expectRootParity(darkPool: DarkPool, tree: LeanIMT) {
  expect(await darkPool.getCurrentRoot()).to.equal(tree.getRoot().toString());
  expect(await darkPool.isKnownRoot(tree.getRoot().toString())).to.equal(true);
}

describe("Checkpoint roots on a pool upgraded in place from per-insert roots", function () {
  this.timeout(300_000);

  it("initializeLazy keeps every old root known, dates only the latest, and later checkpoints match the TS tree", async function () {
    const { pool, addr, tree, roots } = await legacyPool();
    const { darkPool, upgrader } = pool;
    const latest = roots[roots.length - 1];
    expect(await darkPool.getCurrentRoot()).to.equal(latest);

    const rc = await (await darkPool.connect(upgrader).initializeLazy()).wait();
    const at = BigInt(
      (await ethers.provider.getBlock(rc!.blockNumber))!.timestamp,
    );
    await expect(rc!.hash)
      .to.emit(darkPool, "CheckpointSaved")
      .withArgs(latest, BigInt(roots.length));

    const [root, leafCount, savedAt] = await darkPool.latestCheckpoint();
    expect(root).to.equal(latest);
    expect(leafCount).to.equal(BigInt(roots.length));
    expect(savedAt).to.equal(at);
    expect(await darkPool.rootStamp(latest)).to.deep.equal([at, true]);
    for (const old of roots.slice(0, -1)) {
      expect(await darkPool.isKnownRoot(old), old).to.equal(true);
      expect(await darkPool.rootStamp(old), old).to.deep.equal([0n, false]);
      expect(
        await word(addr, mappingSlot(BigInt(old), TREE_LOCATION + 4n)),
      ).to.equal(1n);
    }

    for (let i = 0; i < 30; i++) {
      const leaf = leafAt(1000 + i);
      await depositLeaf(pool, leaf);
      await tree.insert(toFr(leaf));
      if (i % 7 === 6) {
        await darkPool.checkpoint();
        await expectRootParity(darkPool, tree);
      }
    }
    await darkPool.checkpoint();
    await expectRootParity(darkPool, tree);
    for (const old of roots) {
      expect(await darkPool.isKnownRoot(old)).to.equal(true);
    }
  });

  it("initializeLazy runs once, only for the upgrader, and refuses a frontier that does not fold to the latest root", async function () {
    const { pool, addr, roots } = await legacyPool();
    const { darkPool, upgrader, user } = pool;
    await expect(darkPool.connect(user).initializeLazy())
      .to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      )
      .withArgs(user.address, await darkPool.UPGRADER_ROLE());

    const n = BigInt(roots.length);
    let lowest = 0n;
    while (((n >> lowest) & 1n) === 0n) lowest++;
    const slot = mappingSlot(lowest, TREE_LOCATION + 1n);
    const honest = await word(addr, slot);
    await setWord(addr, slot, honest + 1n);
    await expect(
      darkPool.connect(upgrader).initializeLazy(),
    ).to.be.revertedWithCustomError(darkPool, "FrontierMismatch");
    await setWord(addr, slot, honest);

    await darkPool.connect(upgrader).initializeLazy();
    await expect(
      darkPool.connect(upgrader).initializeLazy(),
    ).to.be.revertedWithCustomError(darkPool, "InvalidInitialization");
  });

  it("without initializeLazy the first due action checkpoints every leaf, and initializeLazy then refuses", async function () {
    const { pool, tree, roots } = await legacyPool();
    const { darkPool, upgrader } = pool;
    expect(await darkPool.checkpointDue()).to.equal(true);
    const leaf = leafAt(5000);
    await depositLeaf(pool, leaf);
    await tree.insert(toFr(leaf));
    await expectRootParity(darkPool, tree);
    const [, leafCount] = await darkPool.latestCheckpoint();
    expect(leafCount).to.equal(BigInt(roots.length + 1));
    const [, anchor] = await darkPool.rootStamp(tree.getRoot().toString());
    expect(anchor).to.equal(true);
    await expect(
      darkPool.connect(upgrader).initializeLazy(),
    ).to.be.revertedWithCustomError(darkPool, "CheckpointsAlreadyActive");
  });

  it("a fresh pool refuses initializeLazy: its genesis checkpoint already dated every root it has", async function () {
    const pool = await deployStubbedPool();
    await expect(
      pool.darkPool.connect(pool.upgrader).initializeLazy(),
    ).to.be.revertedWithCustomError(pool.darkPool, "CheckpointsAlreadyActive");
    const genesis = await pool.darkPool.getCurrentRoot();
    const [savedAt, anchor] = await pool.darkPool.rootStamp(genesis);
    expect(savedAt > 0n).to.equal(true);
    expect(anchor).to.equal(true);
    expect(BigInt(await time.latest()) >= savedAt).to.equal(true);
  });

  it("the wallet gas headroom covers the pool's checkpoint at every popcount up to the depth-32 worst case", async function () {
    const pool = await deployStubbedPool();
    const addr = await pool.darkPool.getAddress();
    for (const n of [
      1n << 20n,
      (1n << 20n) | 1023n,
      (1n << 21n) - 1n,
      (1n << 32n) - 1n,
    ]) {
      await setWord(addr, TREE_LOCATION + 2n, n);
      for (let level = 0n; level <= 32n; level++) {
        await setWord(
          addr,
          mappingSlot(level, TREE_LOCATION + 1n),
          leafAt(Number(level) + 7000),
        );
      }
      const now = BigInt(await time.latest());
      await setWord(addr, CHECKPOINTS_LOCATION, (now << 64n) | (n - 1n));
      const rc = await (await pool.darkPool.checkpoint()).wait();
      const execution = rc!.gasUsed - 21_000n;
      expect(execution <= checkpointGasHeadroom(n), `count ${n}`).to.equal(
        true,
      );
    }
  });
});
