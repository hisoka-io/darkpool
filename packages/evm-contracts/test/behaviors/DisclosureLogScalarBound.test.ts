import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";

// The key curve is Jubjub over the BLS12-381 scalar field r, with a prime-order subgroup of order n < r. A
// coordinate is an element of the field; a Chaum-Pedersen response is a scalar of the subgroup, so n <= z < r is a
// canonical word and still no response.
const COORDINATE_FIELD =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const GROUP_ORDER =
  0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

const partial = (z: bigint, dX = 1n) => ({
  memberId: 1n,
  dX,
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

async function sealedPast(z: bigint, dX?: bigint) {
  const { log } = await loadFixture(deployLog);
  const orderHash = ethers.id("order");
  const salt = ethers.id("salt");
  const notes = [{ leafIndex: 1n, keyVersion: 1n, partials: [partial(z, dX)] }];
  const commitment = await log.disclosureCommitment(orderHash, notes, salt);
  const sealedUntil = BigInt(await time.latest()) + 60n;
  await log.commit(commitment, sealedUntil);
  await time.increaseTo(sealedUntil);
  return { log, reveal: () => log.reveal(0n, orderHash, notes, salt) };
}

describe("DisclosureLog: a coordinate is bounded by the field, the response scalar by the group order", function () {
  it("the constants these tests use: a 252-bit group order below a 255-bit field", function () {
    expect(COORDINATE_FIELD.toString(2).length).to.equal(255);
    expect(GROUP_ORDER.toString(2).length).to.equal(252);
    expect(8n * GROUP_ORDER < 2n * COORDINATE_FIELD).to.equal(true);
  });

  it("accepts z = n - 1", async function () {
    const { log, reveal } = await sealedPast(GROUP_ORDER - 1n);
    await expect(reveal()).to.emit(log, "DisclosureRevealed");
  });

  it("refuses z = n", async function () {
    const { log, reveal } = await sealedPast(GROUP_ORDER);
    await expect(reveal())
      .to.be.revertedWithCustomError(log, "NonCanonicalCoordinate")
      .withArgs(0n, 1n);
  });

  it("refuses z = r - 1, a field element that is no response", async function () {
    const { log, reveal } = await sealedPast(COORDINATE_FIELD - 1n);
    await expect(reveal())
      .to.be.revertedWithCustomError(log, "NonCanonicalCoordinate")
      .withArgs(0n, 1n);
  });

  it("accepts a coordinate of r - 1, which lies above n, and refuses r", async function () {
    const accepted = await sealedPast(1n, COORDINATE_FIELD - 1n);
    await expect(accepted.reveal()).to.emit(accepted.log, "DisclosureRevealed");
    const refused = await sealedPast(1n, COORDINATE_FIELD);
    await expect(refused.reveal())
      .to.be.revertedWithCustomError(refused.log, "NonCanonicalCoordinate")
      .withArgs(0n, 1n);
  });
});
