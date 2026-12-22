import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { writeVerifierSlot } from "../helpers/fixtures";
import { RealProofPool } from "../helpers/realProofPool";
import { deployVerifierAddress } from "../helpers/verifiers";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const CIRCUIT_WITHDRAW = 1;
const NULLIFIER = 8;
const C_SECRET = 0x9e9a7n;

async function newPool() {
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  const owner = await keySpender(0x9e9an, 0x09e9an);
  return { rp, admin, upgrader, owner };
}

describe("Adversarial: DarkPool refuses what its verifier refuses, and changes nothing", function () {
  this.timeout(600_000);

  async function withdrawFixture() {
    const { rp, admin, upgrader, owner } = await newPool();
    const input = await rp.landDeposit("deposit", owner, 100n);
    const { proof } = await rp.withdrawProof({
      input,
      value: 40n,
      recipient: admin.address,
    });
    const otherKey = await deployVerifierAddress("DepositVerifier");
    return {
      darkPool: rp.pool,
      token: rp.token,
      alice: admin,
      registry: upgrader,
      proof,
      otherKey,
    };
  }

  const withdraw = (
    ctx: Awaited<ReturnType<typeof withdrawFixture>>,
    proof: string | Uint8Array,
  ) =>
    ctx.darkPool
      .connect(ctx.alice)
      .withdraw.staticCall(
        proof,
        ctx.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      );

  async function snapshot(
    ctx: Awaited<ReturnType<typeof withdrawFixture>>,
  ): Promise<[string, bigint, boolean, bigint]> {
    const { darkPool, token, alice, proof } = ctx;
    return [
      await darkPool.getCurrentRoot(),
      await darkPool.getNextLeafIndex(),
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
      await token.balanceOf(alice.address),
    ];
  }

  it("an all-zero withdraw proof is refused", async function () {
    const ctx = await loadFixture(withdrawFixture);
    const before = await snapshot(ctx);
    const zeroProof = ethers.hexlify(new Uint8Array(ctx.proof.proof.length));
    await expect(withdraw(ctx, zeroProof)).to.be.revertedWithCustomError(
      ctx.darkPool,
      "InvalidProof",
    );
    expect(await snapshot(ctx)).to.deep.equal(before);
  });

  it("after the withdraw key rotates, a proof under the old key is refused until it rotates back", async function () {
    const ctx = await loadFixture(withdrawFixture);
    const { darkPool, registry, alice, proof, otherKey } = ctx;
    const oldKey = await darkPool.verifier(CIRCUIT_WITHDRAW);
    await (
      await writeVerifierSlot(darkPool, registry, CIRCUIT_WITHDRAW, otherKey)
    ).wait();
    const before = await snapshot(ctx);
    await expect(withdraw(ctx, proof.proof)).to.be.revertedWithCustomError(
      darkPool,
      "InvalidProof",
    );
    expect(await snapshot(ctx)).to.deep.equal(before);

    await (
      await writeVerifierSlot(darkPool, registry, CIRCUIT_WITHDRAW, oldKey)
    ).wait();
    await darkPool
      .connect(alice)
      .withdraw(proof.proof, proof.publicInputs, OPEN_CONTEXT, ethers.ZeroHash);
    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(true);
  });
});
