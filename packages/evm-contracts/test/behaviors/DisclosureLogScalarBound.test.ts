import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { BN254_FR } from "../helpers/settlementFixtures";

// A Chaum-Pedersen response is a Grumpkin scalar, so its range is Grumpkin's group order (the BN254 base field q),
// which is larger than BN254 r: r <= z < q is a valid response.
const GRUMPKIN_ORDER =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;

const partial = (z: bigint) => ({
  memberId: 1n,
  dX: 1n,
  dY: 2n,
  aX: 3n,
  aY: 4n,
  bX: 5n,
  bY: 6n,
  z,
});

async function deployLog() {
  const log = await (await ethers.getContractFactory("DisclosureLog")).deploy();
  return { log };
}

async function sealedPast(z: bigint) {
  const { log } = await loadFixture(deployLog);
  const orderHash = ethers.id("order");
  const salt = ethers.id("salt");
  const notes = [{ leafIndex: 1n, keyVersion: 1n, partials: [partial(z)] }];
  const commitment = await log.disclosureCommitment(orderHash, notes, salt);
  const sealedUntil = BigInt(await time.latest()) + 60n;
  await log.commit(commitment, sealedUntil);
  await time.increaseTo(sealedUntil);
  return { log, reveal: () => log.reveal(0n, orderHash, notes, salt) };
}

describe("DisclosureLog: the response scalar is bounded by Grumpkin's group order", function () {
  it("accepts z = q - 1", async function () {
    const { log, reveal } = await sealedPast(GRUMPKIN_ORDER - 1n);
    await expect(reveal()).to.emit(log, "DisclosureRevealed");
  });

  it("accepts z = r, which lies below q", async function () {
    const { log, reveal } = await sealedPast(BN254_FR);
    await expect(reveal()).to.emit(log, "DisclosureRevealed");
  });

  it("refuses z = q", async function () {
    const { log, reveal } = await sealedPast(GRUMPKIN_ORDER);
    await expect(reveal())
      .to.be.revertedWithCustomError(log, "NonCanonicalCoordinate")
      .withArgs(0n, 1n);
  });
});
