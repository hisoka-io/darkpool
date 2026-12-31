import { expect } from "chai";
import { ethers } from "hardhat";
import { openResidentTransfer } from "@hisoka/prover";
import { keySpender } from "../helpers/noteActions";
import { RealProofPool } from "../helpers/realProofPool";
import { OPEN_CONTEXT } from "../helpers/statement";

describe("Resident transfer on DarkPool", function () {
  this.timeout(300_000);

  it("settles two transfers from one session and checkpoints both sets of outputs", async function () {
    if (process.platform !== "linux") this.skip();
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: 987654321n,
    });
    const alice = await keySpender(0x7a6e4n, 0x87a6e4n);
    const bob = await keySpender(0x6d616b6n, 0x86d616b6n);
    const notes = [
      await rp.landDeposit("first funding", alice, 100n),
      await rp.landDeposit("second funding", alice, 100n),
    ];
    await rp.syncCheckpoint();
    const session = await openResidentTransfer();
    try {
      for (const note of notes) {
        const before = await rp.pool.getCurrentRoot();
        const { proof, payNote, change } = await rp.transferProof(
          note,
          bob,
          40n,
          session,
        );
        expect(proof.verified).to.equal(true);
        expect([payNote.value, change.note.value]).to.deep.equal([40n, 60n]);
        const outputs = await rp.land(
          "resident transfer",
          rp.pool.privateTransfer(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
          ),
        );
        expect(outputs).to.have.length(2);
        expect(await rp.pool.isNullifierSpent(proof.publicInputs[6])).to.equal(
          true,
        );
        await rp.syncCheckpoint();
        expect(await rp.pool.getCurrentRoot()).not.to.equal(before);
      }
      expect(await rp.token.balanceOf(await rp.pool.getAddress())).to.equal(
        200n,
      );
    } finally {
      await session.close();
    }
  });
});
