import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  b32,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";
import type { BundleExecutor } from "../../typechain-types";

// A field word read as an address must fit in 160 bits. A word with any higher bit set is still a canonical
// field element, so the field guard passes it, and a bare uint160 cast would silently pay or move the
// truncated address. An asset word is an asset id: token in bits 0..159, chain id in 160..223, kind in 224..231,
// nothing above; a flip in each region must be refused by the decoder, never read as another token.

const BIT_160 = 1n << 160n;
const BIT_253 = 1n << 253n;
const HIGH_BITS = [BIT_160, BIT_253];

/** Each asset-id region a flipped bit lands in, with the error that region owes. */
const ASSET_FLIPS = [
  [BIT_160, "AssetChainMismatch"],
  [1n << 224n, "AssetKindUnsupported"],
  [1n << 232n, "AssetIdOutOfRange"],
  [BIT_253, "AssetIdOutOfRange"],
] as const;

const lift = (word: string, high: bigint): string => b32(BigInt(word) | high);
const flip = (word: string, bit: bigint): string => b32(BigInt(word) ^ bit);
const bitName = (bit: bigint): string => `2^${bit.toString(2).length - 1}`;

async function fixture() {
  const pool = await deployStubbedPool();
  const tokenAddr = await pool.token.getAddress();
  await pool.darkPool.deposit(
    "0x",
    await depositStatement(pool.darkPool, tokenAddr, 100n),
    OPEN_CONTEXT,
  );
  await pool.darkPool.checkpoint();
  const executor = (await (
    await ethers.getContractFactory("BundleExecutor")
  ).deploy(await pool.darkPool.getAddress())) as unknown as BundleExecutor;
  const poseidon2 = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  const adaptor = await (
    await ethers.getContractFactory("UniswapIntentHarness", {
      libraries: { Poseidon2: await poseidon2.getAddress() },
    })
  ).deploy(await pool.darkPool.getAddress(), tokenAddr);
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { ...pool, executor, adaptor, asset: assetId(tokenAddr, chainId) };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

async function withdrawVector(
  f: Fixture,
  recipient: string,
  value: bigint,
  intent: string,
): Promise<string[]> {
  return spendStatement(
    CIRCUIT.WITHDRAW,
    await currentSpendWords(f.darkPool, f.keystore),
    { recipient, value, asset: f.asset, intent },
  );
}

describe("address words above 160 bits are refused, never truncated", function () {
  it("deposit: an asset word flipped in any region above the token reverts in the asset-id decoder", async function () {
    const { darkPool, token } = await loadFixture(fixture);
    const base = await depositStatement(darkPool, await token.getAddress(), 1n);
    for (const [bit, error] of ASSET_FLIPS) {
      const pi = [...base];
      pi[6] = flip(base[6], bit);
      await expect(
        darkPool.deposit("0x", pi, OPEN_CONTEXT),
        `asset ^ ${bitName(bit)}`,
      ).to.be.revertedWithCustomError(darkPool, error);
    }
    await expect(darkPool.deposit("0x", base, OPEN_CONTEXT)).to.not.be.reverted;
  });

  it("withdraw: a recipient word with a high bit set reverts NonCanonicalRecipient, an asset word in the asset-id decoder", async function () {
    const f = await loadFixture(fixture);
    // The user is an EOA, so the pool requires a zero intent hash.
    const base = await withdrawVector(f, f.user.address, 1n, ethers.ZeroHash);
    // The recipient width is checked before the proof is verified, so its word owes the earlier error.
    for (const high of HIGH_BITS) {
      const pi = [...base];
      pi[6] = lift(base[6], high);
      await expect(
        f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash),
        `withdraw recipient | ${bitName(high)}`,
      ).to.be.revertedWithCustomError(f.darkPool, "NonCanonicalRecipient");
    }
    for (const [bit, error] of ASSET_FLIPS) {
      const pi = [...base];
      pi[10] = flip(base[10], bit);
      await expect(
        f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash),
        `withdraw asset ^ ${bitName(bit)}`,
      ).to.be.revertedWithCustomError(f.darkPool, error);
    }
    await expect(f.darkPool.withdraw("0x", base, OPEN_CONTEXT, ethers.ZeroHash))
      .to.not.be.reverted;
  });

  it("BundleExecutor: a lifted recipient word reverts NonCanonicalAddress, a flipped withdrawn-asset word in the asset-id decoder", async function () {
    const f = await loadFixture(fixture);
    const { executor, token } = f;
    const executorAddr = await executor.getAddress();
    const tokenAddr = await token.getAddress();
    const deadline = (await time.latest()) + 600;
    const intent = await executor.intentHashOf([], deadline, [tokenAddr], []);
    // Value 0 keeps the tracked balance unchanged, so the positive control runs the whole bundle.
    const base = await withdrawVector(f, executorAddr, 0n, b32(intent));
    const run = (pi: string[]) =>
      executor.execute("0x", pi, OPEN_CONTEXT, [], deadline, [tokenAddr], []);
    {
      const pi = [...base];
      pi[6] = lift(base[6], BIT_160);
      await expect(run(pi), "executor recipient").to.be.revertedWithCustomError(
        executor,
        "NonCanonicalAddress",
      );
    }
    for (const [bit, error] of ASSET_FLIPS) {
      const pi = [...base];
      pi[10] = flip(base[10], bit);
      await expect(
        run(pi),
        `executor asset ^ ${bitName(bit)}`,
      ).to.be.revertedWithCustomError(executor, error);
    }
    await expect(run(base)).to.not.be.reverted;
  });

  it("UniswapAdaptor: a lifted proof-recipient word reverts NonCanonicalAddress", async function () {
    const f = await loadFixture(fixture);
    const { adaptor, token } = f;
    const pi = await withdrawVector(
      f,
      await adaptor.getAddress(),
      1n,
      ethers.ZeroHash,
    );
    pi[6] = lift(pi[6], BIT_160);
    const params = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "tuple(address assetIn,address assetOut,uint24 fee,tuple(uint256 ownerX,uint256 ownerY) recipient,uint256 amountOutMin,uint256 salt)",
      ],
      [
        [
          await token.getAddress(),
          "0x2222222222222222222222222222222222222222",
          3000,
          [111n, 222n],
          1000n,
          42n,
        ],
      ],
    );
    await expect(
      adaptor.executeSwap(
        "0x",
        pi,
        OPEN_CONTEXT,
        0,
        params,
        (await time.latest()) + 600,
      ),
    ).to.be.revertedWithCustomError(adaptor, "NonCanonicalAddress");
  });
});
