import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import { b32, deployStubbedPool } from "../helpers/settlementFixtures";
import type { BundleExecutor, DarkPool } from "../../typechain-types";

// A field word read as an address must fit in 160 bits. A word with any higher bit set is still a canonical
// field element, so the field guard passes it, and a bare uint160 cast would silently pay or move the
// truncated address.

const BIT_160 = 1n << 160n;
const BIT_253 = 1n << 253n;
const HIGH_BITS = [BIT_160, BIT_253];

const lift = (word: string, high: bigint): string => b32(BigInt(word) | high);
const addressWord = (addr: string): string => ethers.zeroPadValue(addr, 32);

async function fixture() {
  const pool = await deployStubbedPool();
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
  ).deploy(await pool.darkPool.getAddress(), await pool.token.getAddress());
  return { ...pool, executor, adaptor };
}

function depositVector(tokenAddr: string): string[] {
  const pi = Array.from({ length: 13 }, (_, i) => b32(0x6000n + BigInt(i)));
  pi[0] = b32(COMPLIANCE_PK[0]);
  pi[1] = b32(COMPLIANCE_PK[1]);
  pi[4] = b32(1n);
  pi[5] = addressWord(tokenAddr);
  return pi;
}

async function withdrawVector(
  darkPool: DarkPool,
  recipient: string,
  tokenAddr: string,
): Promise<string[]> {
  const pi = Array.from({ length: 17 }, (_, i) => b32(0x6100n + BigInt(i)));
  pi[0] = b32(0n);
  pi[1] = addressWord(recipient);
  pi[3] = b32(COMPLIANCE_PK[0]);
  pi[4] = b32(COMPLIANCE_PK[1]);
  pi[6] = await darkPool.getCurrentRoot();
  pi[7] = addressWord(tokenAddr);
  return pi;
}

describe("address words above 160 bits are refused, never truncated", function () {
  it("deposit: an asset word with a high bit set reverts NonCanonicalAddress", async function () {
    const { darkPool, token } = await loadFixture(fixture);
    const base = depositVector(await token.getAddress());
    for (const high of HIGH_BITS) {
      const pi = [...base];
      pi[5] = lift(base[5], high);
      await expect(
        darkPool.deposit("0x", pi),
        `asset | 2^${high.toString(2).length - 1}`,
      ).to.be.revertedWithCustomError(darkPool, "NonCanonicalAddress");
    }
    await expect(darkPool.deposit("0x", base)).to.not.be.reverted;
  });

  for (const entry of ["withdraw", "withdrawMultisig"] as const) {
    it(`${entry}: a recipient word with a high bit set reverts NonCanonicalRecipient, an asset word NonCanonicalAddress`, async function () {
      const { darkPool, token, user } = await loadFixture(fixture);
      const base = await withdrawVector(
        darkPool,
        user.address,
        await token.getAddress(),
      );
      // The user is an EOA, so the pool requires a zero intent hash.
      base[2] = b32(0n);
      // The recipient width is checked before the proof is verified, so its word owes the earlier error.
      for (const [word, error] of [
        [1, "NonCanonicalRecipient"],
        [7, "NonCanonicalAddress"],
      ] as const) {
        for (const high of HIGH_BITS) {
          const pi = [...base];
          pi[word] = lift(base[word], high);
          await expect(
            darkPool[entry]("0x", pi),
            `${entry} word ${word} | 2^${high.toString(2).length - 1}`,
          ).to.be.revertedWithCustomError(darkPool, error);
        }
      }
      await expect(darkPool[entry]("0x", base)).to.not.be.reverted;
    });
  }

  it("BundleExecutor: a lifted recipient or withdrawn-asset word reverts NonCanonicalAddress", async function () {
    const { darkPool, token, executor } = await loadFixture(fixture);
    const executorAddr = await executor.getAddress();
    const tokenAddr = await token.getAddress();
    const base = await withdrawVector(darkPool, executorAddr, tokenAddr);
    const deadline = (await time.latest()) + 600;
    for (const word of [1, 7]) {
      const pi = [...base];
      pi[word] = lift(base[word], BIT_160);
      await expect(
        executor.execute("0x", pi, [], deadline, [tokenAddr], []),
        `executor word ${word}`,
      ).to.be.revertedWithCustomError(executor, "NonCanonicalAddress");
    }
    await expect(executor.execute("0x", base, [], deadline, [tokenAddr], [])).to
      .not.be.reverted;
  });

  it("UniswapAdaptor: a lifted proof-recipient word reverts NonCanonicalAddress", async function () {
    const { darkPool, token, adaptor } = await loadFixture(fixture);
    const adaptorAddr = await adaptor.getAddress();
    const pi = await withdrawVector(
      darkPool,
      adaptorAddr,
      await token.getAddress(),
    );
    pi[1] = lift(pi[1], BIT_160);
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
      adaptor.executeSwap("0x", pi, 0, params, (await time.latest()) + 600),
    ).to.be.revertedWithCustomError(adaptor, "NonCanonicalAddress");
  });
});
