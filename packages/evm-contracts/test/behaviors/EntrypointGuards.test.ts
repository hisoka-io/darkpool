import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { fixedBase } from "@hisoka/wallets/note";
import { deployStubbedPool } from "../helpers/settlementFixtures";

describe("DarkPool: entrypoint input + access guards", function () {
  it("publicTransfer rejects zero and over-uint128 value", async function () {
    const { darkPool, token, admin } = await loadFixture(deployStubbedPool);
    const asset = await token.getAddress();
    await expect(
      darkPool.connect(admin).publicTransfer(1n, 2n, asset, 0n, 0n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "ValueZero");
    await expect(
      darkPool.connect(admin).publicTransfer(1n, 2n, asset, 2n ** 128n, 0n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "ValueTooLarge");
  });

  it("publicTransfer rejects a timelock above uint64 max", async function () {
    const { darkPool, token, admin } = await loadFixture(deployStubbedPool);
    const asset = await token.getAddress();
    // A timelock read as u64 would truncate 2**64 to 0 and void the lock; the contract bounds it.
    await expect(
      darkPool
        .connect(admin)
        .publicTransfer(1n, 2n, asset, 100n, 2n ** 64n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "TimelockTooLarge");
  });

  // An off-curve or identity destination is unclaimable by anyone, so the escrow burns with no recovery.
  it("publicTransfer rejects an owner point that is not on the Grumpkin curve", async function () {
    const { darkPool, token, admin } = await loadFixture(deployStubbedPool);
    const asset = await token.getAddress();
    // (1,2) does not satisfy y^2 == x^3 - 17.
    await expect(
      darkPool.connect(admin).publicTransfer(1n, 2n, asset, 100n, 0n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "InvalidMemoOwnerPoint");
  });

  it("publicTransfer rejects the identity point and out-of-field coordinates", async function () {
    const { darkPool, token, admin } = await loadFixture(deployStubbedPool);
    const asset = await token.getAddress();
    const BN254_FR =
      21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    await expect(
      darkPool.connect(admin).publicTransfer(0n, 1n, asset, 100n, 0n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "InvalidMemoOwnerPoint");
    await expect(
      darkPool.connect(admin).publicTransfer(BN254_FR, 1n, asset, 100n, 0n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "InvalidMemoOwnerPoint");
  });

  it("publicTransfer accepts a real derived key (the guard is a bound, not a blanket reject)", async function () {
    const { darkPool, token, admin } = await loadFixture(deployStubbedPool);
    const pk = await fixedBase(0x2a2an);
    await expect(
      darkPool
        .connect(admin)
        .publicTransfer(pk.x, pk.y, await token.getAddress(), 100n, 0n, 777n),
    ).to.emit(darkPool, "NewPublicMemo");
  });

  it("setVerifier rejects a caller without the verifier-registry role", async function () {
    const { darkPool, user } = await loadFixture(deployStubbedPool);
    await expect(darkPool.connect(user).setVerifier(0, user.address))
      .to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      )
      .withArgs(user.address, ethers.id("VERIFIER_REGISTRY_ROLE"));
  });

  it("publicTransfer rejects a second escrow under a live memoId", async function () {
    const { darkPool, token, admin } = await loadFixture(deployStubbedPool);
    const owner = await fixedBase(42n);
    const post = async () =>
      darkPool
        .connect(admin)
        .publicTransfer(
          owner.x,
          owner.y,
          await token.getAddress(),
          100n,
          0n,
          777n,
        );
    await post();
    // Without this guard the same memoId is funded twice while only one claim can redeem it, so the second
    // payer's tokens are stranded in the pool.
    await expect(post()).to.be.revertedWithCustomError(
      darkPool,
      "MemoCollision",
    );
  });
});
