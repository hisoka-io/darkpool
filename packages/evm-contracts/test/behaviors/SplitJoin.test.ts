import { expect } from "chai";
import { ethers } from "hardhat";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0x5b1171n;
// Join: [6] nullifier_a, [7] nullifier_b; split: [6] nullifier.
const JOIN_NULLIFIERS = [6, 7];
const SPLIT_NULLIFIER = 6;

// A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
// leave it ahead of the chain.
async function deploy() {
  const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  return {
    rp,
    darkPool: rp.pool,
    alice: admin,
    owner: await keySpender(0x5b11n, 0x05b11n),
  };
}

describe("DarkPool Behavior: Split & Join", function () {
  this.timeout(600_000);

  describe("Join (Merge 2 Notes)", function () {
    it("should merge two notes into one", async function () {
      const { rp, darkPool, alice, owner } = await deploy();

      const depA = await rp.landDeposit("depositA", owner, 100n);
      const depB = await rp.landDeposit("depositB", owner, 50n);

      const { proof, output } = await rp.joinProof(depA, depB);
      expect(output.note.value).to.equal(150n);

      await expect(
        darkPool
          .connect(alice)
          .join(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.emit(darkPool, "NewNote")
        .and.to.emit(darkPool, "NullifierSpent");

      for (const i of JOIN_NULLIFIERS)
        expect(await darkPool.isNullifierSpent(proof.publicInputs[i])).to.equal(
          true,
        );
    });
  });

  describe("Split (Split 1 Note)", function () {
    it("should split one note into two", async function () {
      const { rp, darkPool, alice, owner } = await deploy();

      const dep = await rp.landDeposit("deposit", owner, 100n);

      const { proof, outputs } = await rp.splitProof(dep, [40n, 60n]);
      expect(outputs.map((o) => o.note.value)).to.deep.equal([40n, 60n]);

      const before = await darkPool.getNextLeafIndex();
      await expect(
        darkPool
          .connect(alice)
          .split(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      )
        .to.emit(darkPool, "NewNote")
        .and.to.emit(darkPool, "NewNote");
      expect(await darkPool.getNextLeafIndex()).to.equal(before + 2n);

      expect(
        await darkPool.isNullifierSpent(proof.publicInputs[SPLIT_NULLIFIER]),
      ).to.equal(true);
    });
  });
});
