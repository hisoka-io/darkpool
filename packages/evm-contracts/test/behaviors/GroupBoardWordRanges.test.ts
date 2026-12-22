import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";

// The key curve is Jubjub over the BLS12-381 scalar field r, with a prime-order subgroup of order n < r. A
// coordinate, a hash and a sealed secret are elements of the field; a Schnorr response is a scalar of the subgroup.
const COORDINATE_FIELD =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const GROUP_ORDER =
  0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

const WORDS = [
  "gpkX",
  "gpkY",
  "transcriptDigest",
  "secretCommit",
  "nkX",
  "nkY",
  "vX",
  "vY",
  "sigRX",
  "sigRY",
] as const;

const creation = () => ({
  gpkX: 1n,
  gpkY: 2n,
  threshold: 2n,
  transcriptDigest: 3n,
  secretCommit: 4n,
  nkX: 5n,
  nkY: 6n,
  vX: 7n,
  vY: 8n,
  sigRX: 9n,
  sigRY: 10n,
  sigZ: 11n,
  copies: [12n, 13n, 14n, 15n],
  acks: [16n, 17n, 18n, 19n, 20n, 21n],
});

async function deployBoard() {
  return {
    board: await (await ethers.getContractFactory("GroupBoard")).deploy(),
  };
}

describe("GroupBoard: a word is bounded by the field, a response by the group order", function () {
  it("accepts every word at its bound less one", async function () {
    const { board } = await loadFixture(deployBoard);
    const top = creation();
    for (const word of WORDS) top[word] = COORDINATE_FIELD - 1n;
    top.sigZ = GROUP_ORDER - 1n;
    top.copies = top.copies.map(() => COORDINATE_FIELD - 1n);
    top.acks = top.acks.map((_, i) =>
      i % 3 === 2 ? GROUP_ORDER - 1n : COORDINATE_FIELD - 1n,
    );
    await expect(board.post(top)).to.emit(board, "GroupCreated");
  });

  it("refuses each coordinate, hash and copy word at r", async function () {
    const { board } = await loadFixture(deployBoard);
    for (const word of WORDS)
      await expect(
        board.post({ ...creation(), [word]: COORDINATE_FIELD }),
        word,
      ).to.be.revertedWithCustomError(board, "NonCanonicalWord");
    for (let i = 0; i < 4; i++) {
      const copies = creation().copies;
      copies[i] = COORDINATE_FIELD;
      await expect(board.post({ ...creation(), copies }))
        .to.be.revertedWithCustomError(board, "NonCanonicalWord")
        .withArgs(12 + i);
    }
    for (const i of [0, 1, 3, 4]) {
      const acks = creation().acks;
      acks[i] = COORDINATE_FIELD;
      await expect(board.post({ ...creation(), acks }))
        .to.be.revertedWithCustomError(board, "NonCanonicalWord")
        .withArgs(16 + i);
    }
  });

  it("refuses the signature's response and each acknowledgement's response at n", async function () {
    const { board } = await loadFixture(deployBoard);
    await expect(
      board.post({ ...creation(), sigZ: GROUP_ORDER }),
    ).to.be.revertedWithCustomError(board, "ResponseOutOfRange");
    for (const i of [2, 5]) {
      const acks = creation().acks;
      acks[i] = GROUP_ORDER;
      await expect(
        board.post({ ...creation(), acks }),
      ).to.be.revertedWithCustomError(board, "ResponseOutOfRange");
    }
  });
});
