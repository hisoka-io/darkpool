import { expect } from "chai";
import { ethers } from "hardhat";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Owned, type Spender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0x4ea1n;

describe("Integration: The Real World Simulation", function () {
  this.timeout(1200000);

  it("should simulate a multi-hop economy: Alice -> Bob -> Charlie -> Withdraw", async function () {
    const [admin, pauser, upgrader, hardPauser, charlie] =
      await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const { pool: darkPool, token } = rp;
    const alice = admin;
    const aliceKey = await keySpender(0xa11ce4n, 0x0a11ce4n);
    const bobKey = await keySpender(0xb0b4n, 0x0b0b4n);
    const charlieKey = await keySpender(0xc4a4n, 0x0c4a4n);

    const AMOUNT_DEPOSIT = ethers.parseEther("100");
    const AMOUNT_TRANSFER_1 = ethers.parseEther("50");
    const AMOUNT_TRANSFER_2 = ethers.parseEther("25");
    const INITIAL_BALANCE = await token.balanceOf(alice.address);
    const charlieBefore = await token.balanceOf(charlie.address);

    /** Lands a transfer of `value` from `input` to `payee`; returns the payment and the payer's change. */
    const transfer = async (input: Owned, payee: Spender, value: bigint) => {
      const t = await rp.transferProof(input, payee, value);
      const [payAt, changeAt] = await rp.land(
        "transfer",
        darkPool.privateTransfer(
          t.proof.proof,
          t.proof.publicInputs,
          OPEN_CONTEXT,
        ),
      );
      const payment: Owned = {
        note: t.payNote,
        index: BigInt(payAt),
        owner: payee,
      };
      const change: Owned = {
        note: t.change.note,
        index: BigInt(changeAt),
        owner: input.owner,
      };
      expect(rp.mirror.getLeaf(payAt)?.ciphertext.length).to.equal(7);
      return { payment, change };
    };

    const dep = await rp.landDeposit("deposit", aliceKey, AMOUNT_DEPOSIT);
    expect(dep.note.value).to.equal(AMOUNT_DEPOSIT);
    expect(await token.balanceOf(alice.address)).to.equal(
      INITIAL_BALANCE - AMOUNT_DEPOSIT,
    );

    const trf1 = await transfer(dep, bobKey, AMOUNT_TRANSFER_1);
    expect(trf1.change.note.value).to.equal(AMOUNT_DEPOSIT - AMOUNT_TRANSFER_1);
    expect(trf1.payment.note.value).to.equal(AMOUNT_TRANSFER_1);
    expect(trf1.payment.note.owner).to.equal(bobKey.owner);

    const trf2 = await transfer(trf1.payment, charlieKey, AMOUNT_TRANSFER_2);
    expect(trf2.payment.note.value).to.equal(AMOUNT_TRANSFER_2);
    expect(trf2.change.note.value).to.equal(
      AMOUNT_TRANSFER_1 - AMOUNT_TRANSFER_2,
    );

    const wd = await rp.withdrawProof({
      input: trf2.payment,
      value: AMOUNT_TRANSFER_2,
      recipient: charlie.address,
    });
    expect(wd.change.note.value).to.equal(0n);
    await rp.land(
      "withdraw",
      darkPool
        .connect(charlie)
        .withdraw(
          wd.proof.proof,
          wd.proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    );

    expect(await token.balanceOf(charlie.address)).to.equal(
      charlieBefore + AMOUNT_TRANSFER_2,
    );
    expect(await token.balanceOf(await darkPool.getAddress())).to.equal(
      AMOUNT_DEPOSIT - AMOUNT_TRANSFER_2,
    );
  });
});
