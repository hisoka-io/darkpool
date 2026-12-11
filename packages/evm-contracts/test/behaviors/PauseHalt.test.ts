import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { BytesLike } from "ethers";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { OPEN_CONTEXT } from "../helpers/statement";

// whenNotPaused runs before proof verification, so dropping it from one entrypoint silently defeats the halt there.
describe("DarkPool: soft pause halts every money entrypoint except the hatch (withdraw, withdrawFee)", function () {
  it("reverts EnforcedPause on all spend/claim paths while paused", async function () {
    const { darkPool, admin, pauser, user, token } =
      await loadFixture(deployStubbedPool);
    await darkPool.connect(pauser).pause();

    const p = "0x";
    const pi: BytesLike[] = [];
    const ctx = OPEN_CONTEXT;
    const proofCalls: Array<() => Promise<unknown>> = [
      () => darkPool.connect(user).deposit(p, pi, ctx),
      () => darkPool.connect(user).privateTransfer(p, pi, ctx),
      () => darkPool.connect(user).split(p, pi, ctx),
      () => darkPool.connect(user).join(p, pi, ctx),
      () => darkPool.connect(user).settle(p, pi),
    ];
    for (const call of proofCalls) {
      await expect(call()).to.be.revertedWithCustomError(
        darkPool,
        "EnforcedPause",
      );
    }
    await expect(
      darkPool.connect(user).payPosting(
        {
          core: 1n,
          assetId: BigInt(await token.getAddress()),
          minValue: 0n,
          refundTo: user.address,
          expiry: 2n ** 63n,
        },
        100n,
      ),
    ).to.be.revertedWithCustomError(darkPool, "EnforcedPause");

    // The hatch passes the pause check and fails later: withdraw on the empty input array, withdrawFee on the
    // missing paired action it reads before the inputs.
    await expect(
      darkPool.connect(user).withdraw(p, pi, ctx, ethers.ZeroHash),
    ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
    await expect(
      darkPool.connect(user).withdrawFee(p, pi, ctx, ethers.ZeroHash),
    ).to.be.revertedWithCustomError(darkPool, "FeeNotPaired");

    await darkPool.connect(admin).unpause();
    expect(await darkPool.paused()).to.equal(false);
  });
});
