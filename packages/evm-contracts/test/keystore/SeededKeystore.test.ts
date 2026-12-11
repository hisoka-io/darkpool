import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { EMPTY_ROOT } from "@hisoka/wallets/keystore";

const WINDOW = 6 * 3600;
const word = (v: bigint | number): string => ethers.toBeHex(BigInt(v), 32);

function registerInputs(oldRoot: string, newRoot: bigint): string[] {
  return [word(5), oldRoot, word(newRoot), word(0xa1), word(0xa2), word(0xa3)];
}

async function deploy() {
  const Toggle = await ethers.getContractFactory("ToggleVerifier");
  const regV = await (await Toggle.deploy()).getAddress();
  const rotV = await (await Toggle.deploy()).getAddress();
  const live = await (
    await ethers.getContractFactory("Keystore")
  ).deploy(regV, rotV, WINDOW);
  const Seeded = await ethers.getContractFactory("SeededKeystore");
  return { live, regV, rotV, Seeded };
}

describe("SeededKeystore", function () {
  it("starts at the root it was seeded from and names its predecessor", async function () {
    const { live, regV, rotV, Seeded } = await loadFixture(deploy);
    await live.register("0x", registerInputs(word(EMPTY_ROOT), 0x1234n));
    const root = await live.currentRoot();
    const seeded = await Seeded.deploy(
      regV,
      rotV,
      WINDOW,
      await live.getAddress(),
      root,
    );
    expect(await seeded.currentRoot()).to.equal(root);
    expect(await seeded.seedRoot()).to.equal(root);
    expect(await seeded.predecessor()).to.equal(await live.getAddress());
    await expect(seeded.deploymentTransaction())
      .to.emit(seeded, "SeededFrom")
      .withArgs(await live.getAddress(), root);
    expect(await seeded.isRecentRoot(root)).to.equal(true);
  });

  it("continues the tree: the next mutation rewrites the seed root", async function () {
    const { live, regV, rotV, Seeded } = await loadFixture(deploy);
    const seeded = await Seeded.deploy(
      regV,
      rotV,
      WINDOW,
      await live.getAddress(),
      word(EMPTY_ROOT),
    );
    await expect(
      seeded.register("0x", registerInputs(word(0x77), 0x99n)),
    ).to.be.revertedWithCustomError(seeded, "StaleKeystoreRoot");
    await seeded.register("0x", registerInputs(word(EMPTY_ROOT), 0x99n));
    expect(await seeded.currentRoot()).to.equal(word(0x99));
    expect(await live.currentRoot()).to.equal(word(EMPTY_ROOT));
  });

  it("accepts a root the predecessor superseded inside its window, refuses it after", async function () {
    const { live, regV, rotV, Seeded } = await loadFixture(deploy);
    await live.register("0x", registerInputs(word(EMPTY_ROOT), 0x1234n));
    const ks = await live.getAddress();
    await Seeded.deploy(regV, rotV, WINDOW, ks, word(EMPTY_ROOT));
    await time.increase(WINDOW);
    await expect(Seeded.deploy(regV, rotV, WINDOW, ks, word(EMPTY_ROOT)))
      .to.be.revertedWithCustomError(Seeded, "SeedRootNotRecent")
      .withArgs(ks, word(EMPTY_ROOT));
  });

  it("refuses a root the predecessor never wrote, and a zero predecessor", async function () {
    const { live, regV, rotV, Seeded } = await loadFixture(deploy);
    const ks = await live.getAddress();
    await expect(Seeded.deploy(regV, rotV, WINDOW, ks, word(0x1234)))
      .to.be.revertedWithCustomError(Seeded, "SeedRootNotRecent")
      .withArgs(ks, word(0x1234));
    await expect(
      Seeded.deploy(regV, rotV, WINDOW, ethers.ZeroAddress, word(EMPTY_ROOT)),
    ).to.be.revertedWithCustomError(Seeded, "ZeroPredecessor");
  });
});
