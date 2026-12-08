import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { OPEN_CONTEXT, depositStatement } from "../helpers/statement";
import {
  BN254_FR,
  b32,
  deployStubbedPool,
} from "../helpers/settlementFixtures";

const TREE_LOCATION =
  0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n;
const CHECKPOINTS_LOCATION =
  0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900n;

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

const leafAt = (i: number): bigint =>
  (BigInt(ethers.keccak256(ethers.toBeHex(0x1a2e00n + BigInt(i), 32))) %
    (BN254_FR - 1n)) +
  1n;

describe("Checkpoint roots", function () {
  this.timeout(300_000);

  it("every root the pool saves carries the block time it was saved at, the genesis root included", async function () {
    const pool = await deployStubbedPool();
    const { darkPool } = pool;
    const genesis = await darkPool.getCurrentRoot();
    const [genesisAt, genesisAnchor] = await darkPool.rootStamp(genesis);
    expect(genesisAt > 0n).to.equal(true);
    expect(genesisAnchor).to.equal(true);
    expect(BigInt(await time.latest()) >= genesisAt).to.equal(true);

    for (let i = 0; i < 6; i++) {
      await time.increase(97);
      const pi = await depositStatement(
        darkPool,
        await pool.token.getAddress(),
        1n,
        b32(leafAt(i)),
      );
      await (await darkPool.deposit("0x", pi, OPEN_CONTEXT)).wait();
      const rc = await (await darkPool.checkpoint()).wait();
      const at = BigInt(
        (await ethers.provider.getBlock(rc!.blockNumber))!.timestamp,
      );
      const [savedAt] = await darkPool.rootStamp(
        await darkPool.getCurrentRoot(),
      );
      expect(savedAt, `checkpoint ${i}`).to.equal(at);
    }
    const [unknownAt] = await darkPool.rootStamp(b32(leafAt(999)));
    expect(unknownAt).to.equal(0n);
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
