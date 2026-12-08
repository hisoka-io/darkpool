import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { deployStubbedPool } from "../helpers/settlementFixtures";

describe("DarkPool: entrypoint input + access guards", function () {
  it("setVerifier rejects a caller without the verifier-registry role", async function () {
    const { darkPool, user } = await loadFixture(deployStubbedPool);
    await expect(darkPool.connect(user).setVerifier(0, user.address))
      .to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      )
      .withArgs(user.address, ethers.id("VERIFIER_REGISTRY_ROLE"));
  });
});
