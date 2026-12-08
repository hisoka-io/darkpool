import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT, assetId, b32 } from "../helpers/statement";

const C_SECRET = 0xc0ffee77n;

// Selectors of the generated Honk verifier's assembly reverts (contracts/verifiers/DepositVerifier.sol).
const VALUE_GE_FIELD_ORDER = "0x20a33589";
const PROOF_LENGTH_WRONG_WITH_LOG_N = "0x59895a53";
const SUMCHECK_FAILED = "0x9fc3a218";

async function revertSelector(call: Promise<unknown>): Promise<string> {
  try {
    await call;
  } catch (e) {
    const data = (e as { data?: string }).data ?? "0x";
    return data.slice(0, 10);
  }
  throw new Error("call did not revert");
}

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
    return { darkPool: rp.pool, admin, proofData, amount };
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

    it("should reject a proof with a single flipped bit", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);

      const tamperedProof = new Uint8Array(proofData.proof);
      const mid = Math.floor(tamperedProof.length / 2);
      tamperedProof[mid] ^= 0xff;

      const proofHex = "0x" + Buffer.from(tamperedProof).toString("hex");

      expect(
        await revertSelector(
          darkPool
            .connect(admin)
            .deposit.staticCall(proofHex, proofData.publicInputs, OPEN_CONTEXT),
        ),
      ).to.equal(VALUE_GE_FIELD_ORDER);
    });

    it("should reject a truncated proof", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);

      const truncated = proofData.proof.slice(0, proofData.proof.length - 32);
      const proofHex = "0x" + Buffer.from(truncated).toString("hex");

      expect(
        await revertSelector(
          darkPool
            .connect(admin)
            .deposit.staticCall(proofHex, proofData.publicInputs, OPEN_CONTEXT),
        ),
      ).to.equal(PROOF_LENGTH_WRONG_WITH_LOG_N);
    });
  });

  describe("Input Integrity (Binding)", function () {
    // Deposit layout: [0] bound_params_hash, [1,2] compliance, [3] leaf, [4] eph_pub.x, [5] value, [6] asset_id,
    // [7..11] ciphertext.
    it("should reject if Public Input 'Value' is modified", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);

      const tamperedInputs = [...proofData.publicInputs];
      tamperedInputs[5] = b32(200n);

      expect(
        await revertSelector(
          darkPool
            .connect(admin)
            .deposit.staticCall(proofData.proof, tamperedInputs, OPEN_CONTEXT),
        ),
      ).to.equal(SUMCHECK_FAILED);
    });

    it("should reject if Public Input 'Asset ID' is modified", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);

      const tamperedInputs = [...proofData.publicInputs];
      const chainId = (await ethers.provider.getNetwork()).chainId;
      tamperedInputs[6] = b32(
        assetId("0x000000000000000000000000000000000000dEaD", chainId),
      );

      expect(
        await revertSelector(
          darkPool
            .connect(admin)
            .deposit.staticCall(proofData.proof, tamperedInputs, OPEN_CONTEXT),
        ),
      ).to.equal(SUMCHECK_FAILED);
    });

    it("should reject if Public Input 'Ciphertext' is modified", async function () {
      const { darkPool, admin, proofData } = await loadFixture(fixture);

      const tamperedInputs = [...proofData.publicInputs];
      tamperedInputs[7] = ethers.zeroPadValue("0xdeadbeef", 32);

      expect(
        await revertSelector(
          darkPool
            .connect(admin)
            .deposit.staticCall(proofData.proof, tamperedInputs, OPEN_CONTEXT),
        ),
      ).to.equal(SUMCHECK_FAILED);
    });
  });
});
