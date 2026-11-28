import { expect } from "chai";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { BytesLike } from "ethers";
import { deployDarkPoolFixture } from "../helpers/fixtures";

// whenNotPaused runs before proof verification, so dropping it from one entrypoint silently defeats the halt there.
describe("DarkPool: soft pause halts every money entrypoint except the hatch (withdraw, memo claim)", function () {
  it("reverts EnforcedPause on all spend/claim paths while paused", async function () {
    const { darkPool, deployer, alice } = await loadFixture(
      deployDarkPoolFixture,
    );
    await darkPool.connect(deployer).pause();

    const p = "0x";
    const pi: BytesLike[] = [];
    const proofCalls: Array<() => Promise<unknown>> = [
      () => darkPool.connect(alice).deposit(p, pi),
      () => darkPool.connect(alice).privateTransfer(p, pi),
      () => darkPool.connect(alice).split(p, pi),
      () => darkPool.connect(alice).join(p, pi),
      () => darkPool.connect(alice).transferMultisig(p, pi),
      () => darkPool.connect(alice).splitMultisig(p, pi),
      () => darkPool.connect(alice).joinMultisig(p, pi),
      () => darkPool.connect(alice).settle(p, pi),
    ];
    for (const call of proofCalls) {
      await expect(call()).to.be.revertedWithCustomError(
        darkPool,
        "EnforcedPause",
      );
    }
    await expect(
      darkPool
        .connect(alice)
        .publicTransfer(1n, 2n, await darkPool.getAddress(), 100n, 0n, 0n),
    ).to.be.revertedWithCustomError(darkPool, "EnforcedPause");

    // The hatch passes the pause check and fails later, on the empty input array.
    for (const call of [
      () => darkPool.connect(alice).withdraw(p, pi),
      () => darkPool.connect(alice).withdrawMultisig(p, pi),
      () => darkPool.connect(alice).publicClaim(p, pi),
    ]) {
      await expect(call()).to.be.revertedWithCustomError(
        darkPool,
        "InvalidInputsLength",
      );
    }

    await darkPool.connect(deployer).unpause();
    expect(await darkPool.paused()).to.equal(false);
  });
});
