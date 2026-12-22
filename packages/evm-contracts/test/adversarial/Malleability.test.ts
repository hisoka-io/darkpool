import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import {
  PROOF_ELEMENTS,
  elementOffset,
  flipByte,
  negatedA,
  negatedAAndB,
  swappedAAndC,
} from "../helpers/groth16";
import { OPEN_CONTEXT, assetId, b32 } from "../helpers/statement";

const C_SECRET = 0xc0ffee77n;

describe("Adversarial: Malleability & Integrity", function () {
  async function fixture() {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const owner = await keySpender(0xa11cen, 0x8a11cen);
    const amount = 100n;
    const { proof: proofData } = await rp.depositProof(owner, amount);
    return { darkPool: rp.pool, admin, proofData };
  }

  async function expectRefused(
    proof: string,
    publicInputs: readonly string[],
    what: string,
  ): Promise<void> {
    const { darkPool, admin } = await loadFixture(fixture);
    await expect(
      darkPool
        .connect(admin)
        .deposit.staticCall(proof, [...publicInputs], OPEN_CONTEXT),
      what,
    ).to.be.revertedWithCustomError(darkPool, "InvalidProof");
  }

  describe("Proof Integrity", function () {
    it("accepts the untampered proof, so every rejection below is the tamper's", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);
      await expect(
        darkPool
          .connect(admin)
          .deposit(proofData.proof, proofData.publicInputs, OPEN_CONTEXT),
      ).to.emit(darkPool, "NewNote");
    });

    it("rejects a proof with one flipped bit in any of its elements", async function () {
      const { proofData } = await loadFixture(fixture);
      const proof = ethers.hexlify(proofData.proof);
      for (const element of PROOF_ELEMENTS)
        await expectRefused(
          flipByte(proof, elementOffset(element) + 63),
          proofData.publicInputs,
          element,
        );
    });

    it("rejects -A, and A and C exchanged", async function () {
      const { proofData } = await loadFixture(fixture);
      const proof = ethers.hexlify(proofData.proof);
      await expectRefused(negatedA(proof), proofData.publicInputs, "-A");
      await expectRefused(
        swappedAAndC(proof),
        proofData.publicInputs,
        "A <-> C",
      );
    });

    it("rejects a truncated proof", async function () {
      const { proofData } = await loadFixture(fixture);
      const proof = ethers.hexlify(proofData.proof);
      await expectRefused(
        ethers.dataSlice(proof, 0, ethers.dataLength(proof) - 32),
        proofData.publicInputs,
        "32 bytes short",
      );
    });

    it("accepts the twin proof (-A, -B, C), which carries the same statement word for word", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);
      const twin = negatedAAndB(ethers.hexlify(proofData.proof));
      await expect(
        darkPool
          .connect(admin)
          .deposit(twin, proofData.publicInputs, OPEN_CONTEXT),
      )
        .to.emit(darkPool, "NewNote")
        .withArgs(
          1,
          proofData.publicInputs[3],
          BigInt(proofData.publicInputs[4]),
          proofData.publicInputs.slice(7, 12),
        );
    });
  });

  describe("Input Integrity (Binding)", function () {
    // Deposit layout: [0] bound_params_hash, [1,2] compliance, [3] leaf, [4] eph_pub.x, [5] value, [6] asset_id,
    // [7..11] ciphertext.
    it("should reject if Public Input 'Value' is modified", async function () {
      const { proofData } = await loadFixture(fixture);
      const tamperedInputs = [...proofData.publicInputs];
      tamperedInputs[5] = b32(200n);
      await expectRefused(
        ethers.hexlify(proofData.proof),
        tamperedInputs,
        "changed word",
      );
    });

    it("should reject if Public Input 'Asset ID' is modified", async function () {
      const { proofData } = await loadFixture(fixture);
      const tamperedInputs = [...proofData.publicInputs];
      const chainId = (await ethers.provider.getNetwork()).chainId;
      tamperedInputs[6] = b32(
        assetId("0x000000000000000000000000000000000000dEaD", chainId),
      );
      await expectRefused(
        ethers.hexlify(proofData.proof),
        tamperedInputs,
        "changed word",
      );
    });

    it("should reject if Public Input 'Ciphertext' is modified", async function () {
      const { proofData } = await loadFixture(fixture);
      const tamperedInputs = [...proofData.publicInputs];
      tamperedInputs[7] = ethers.zeroPadValue("0xdeadbeef", 32);
      await expectRefused(
        ethers.hexlify(proofData.proof),
        tamperedInputs,
        "changed word",
      );
    });
  });
});
