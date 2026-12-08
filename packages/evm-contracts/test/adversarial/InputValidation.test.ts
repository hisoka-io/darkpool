import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { deployStubbedPool, StubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  STATEMENT_LENGTH,
  SpendWords,
  assetId,
  b32,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";

const NO_PROOF = "0x";
const randomWords = (n: number): string[] =>
  Array.from({ length: n }, () => ethers.hexlify(ethers.randomBytes(32)));

interface Fixture extends StubbedPool {
  asset: bigint;
}

async function fixture(): Promise<Fixture> {
  const f = await deployStubbedPool();
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    NO_PROOF,
    await depositStatement(f.darkPool, token, 100n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { ...f, asset: assetId(token, chainId) };
}

async function words(f: Fixture): Promise<SpendWords> {
  return currentSpendWords(f.darkPool, f.keystore);
}

function withdrawStatement(f: Fixture, w: SpendWords): string[] {
  return spendStatement(CIRCUIT.WITHDRAW, w, {
    recipient: f.user.address,
    value: 1n,
    asset: f.asset,
    intent: ethers.ZeroHash,
  });
}

describe("Adversarial: Input Validation & Pre-checks", function () {
  describe("Input Array Lengths", function () {
    it("should reject Deposit with invalid input length", async function () {
      const { darkPool, user } = await loadFixture(fixture);
      const n = STATEMENT_LENGTH[CIRCUIT.DEPOSIT];

      await expect(
        darkPool
          .connect(user)
          .deposit(NO_PROOF, randomWords(n - 1), OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");

      await expect(
        darkPool
          .connect(user)
          .deposit(NO_PROOF, randomWords(n + 1), OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
    });

    it("should reject Withdraw with invalid input length", async function () {
      const { darkPool, user } = await loadFixture(fixture);
      const tooShort = randomWords(STATEMENT_LENGTH[CIRCUIT.WITHDRAW] - 1);

      await expect(
        darkPool
          .connect(user)
          .withdraw(NO_PROOF, tooShort, OPEN_CONTEXT, ethers.ZeroHash),
      ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
    });

    it("should reject Private Transfer with invalid input length", async function () {
      const { darkPool, user } = await loadFixture(fixture);
      const tooShort = randomWords(STATEMENT_LENGTH[CIRCUIT.TRANSFER] - 1);

      await expect(
        darkPool
          .connect(user)
          .privateTransfer(NO_PROOF, tooShort, OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
    });

    it("should reject Join with invalid input length", async function () {
      const { darkPool, user } = await loadFixture(fixture);
      await expect(
        darkPool.connect(user).join(NO_PROOF, [], OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
    });

    it("should reject Split with invalid input length", async function () {
      const { darkPool, user } = await loadFixture(fixture);
      await expect(
        darkPool.connect(user).split(NO_PROOF, [], OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
    });
  });

  describe("Compliance Key Binding", function () {
    it("Deposit: should reject invalid Compliance Key X", async function () {
      const { darkPool, user, token } = await loadFixture(fixture);
      const inputs = await depositStatement(
        darkPool,
        await token.getAddress(),
        1n,
      );
      inputs[1] = ethers.ZeroHash;

      await expect(
        darkPool.connect(user).deposit(NO_PROOF, inputs, OPEN_CONTEXT),
      ).to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale");
    });

    it("Withdraw: should reject invalid Compliance Key Y", async function () {
      const f = await loadFixture(fixture);
      const w = await words(f);
      w.compliance = [w.compliance[0], 0n];

      await expect(
        f.darkPool
          .connect(f.user)
          .withdraw(
            NO_PROOF,
            withdrawStatement(f, w),
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      ).to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale");
    });

    it("Transfer: should reject invalid Compliance Key", async function () {
      const f = await loadFixture(fixture);
      const w = await words(f);
      w.compliance = [0n, w.compliance[1]];

      await expect(
        f.darkPool
          .connect(f.user)
          .privateTransfer(
            NO_PROOF,
            spendStatement(CIRCUIT.TRANSFER, w),
            OPEN_CONTEXT,
          ),
      ).to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyStale");
    });
  });

  describe("Merkle Root Verification", function () {
    it("should reject unknown Merkle Roots", async function () {
      const f = await loadFixture(fixture);
      const w = await words(f);
      w.root = b32(BigInt(ethers.hexlify(ethers.randomBytes(31))));

      await expect(
        f.darkPool
          .connect(f.user)
          .withdraw(
            NO_PROOF,
            withdrawStatement(f, w),
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidRoot");
    });
  });
});
