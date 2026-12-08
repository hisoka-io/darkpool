import { expect } from "chai";
import { ethers } from "hardhat";
import {
  forwardTrace,
  localComplianceEcdh,
  openRow,
  type ComplianceView,
} from "@hisoka/wallets/threshold";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Owned } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0x7aceaben;
const PAYMENT_WORDS = 7;

describe("Compliance: Traceability & Auditing", function () {
  this.timeout(1200000);

  it("should reconstruct a circular flow: Alice -> Bob -> Charlie -> Alice", async function () {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const alice = await keySpender(0xa11cecn, 0x0a11cecn);
    const bob = await keySpender(0xb0bcn, 0x0b0bcn);
    const charlie = await keySpender(0xc4a1cn, 0x0c4a1cn);

    /** Pays `value` from `input` to `payee`; returns the payee's note and the payer's change as owned notes. */
    const pay = async (input: Owned, payee: typeof bob, value: bigint) => {
      const t = await rp.transferProof(input, payee, value);
      const [payAt, changeAt] = await rp.land(
        "transfer",
        rp.pool.privateTransfer(
          t.proof.proof,
          t.proof.publicInputs,
          OPEN_CONTEXT,
        ),
      );
      return {
        payment: { note: t.payNote, index: BigInt(payAt), owner: payee },
        change: {
          note: t.change.note,
          index: BigInt(changeAt),
          owner: input.owner,
        },
      };
    };

    const dep = await rp.landDeposit(
      "deposit",
      alice,
      ethers.parseEther("100"),
    );
    const toBob = await pay(dep, bob, ethers.parseEther("50"));
    const toCharlie = await pay(
      toBob.payment,
      charlie,
      ethers.parseEther("25"),
    );
    const toAlice = await pay(
      toCharlie.payment,
      alice,
      ethers.parseEther("10"),
    );

    const auditor: ComplianceView = {
      ecdh: localComplianceEcdh(C_SECRET),
      keyXs: [rp.c.x],
    };
    const graph = await forwardTrace(Number(dep.index), rp.mirror, auditor);
    expect(graph.truncated).to.deep.equal([]);
    const opened = async (index: number) => {
      const row = rp.mirror.getLeaf(index);
      if (row === undefined) throw new Error(`leaf ${index} not in the mirror`);
      const note = await openRow(row, auditor);
      if (note === null) throw new Error(`leaf ${index} does not open`);
      return {
        note: note.note,
        isTransfer: row.ciphertext.length === PAYMENT_WORDS,
      };
    };
    const spentInto = (index: number) =>
      graph.edges.filter(([from]) => from === index).map(([, to]) => to);

    const depositNote = await opened(Number(dep.index));
    expect(depositNote.note.value).to.equal(ethers.parseEther("100"));
    expect(depositNote.note.parents).to.equal(0n);

    const fromAlice = spentInto(Number(dep.index));
    expect(fromAlice.length).to.equal(2);
    const bobMemo = await opened(Number(toBob.payment.index));
    expect(
      fromAlice,
      "Compliance failed to identify the Transfer Note to Bob",
    ).to.include(Number(toBob.payment.index));
    expect(bobMemo.note.value).to.equal(ethers.parseEther("50"));
    expect(bobMemo.isTransfer).to.equal(true);

    const fromBob = spentInto(Number(toBob.payment.index));
    expect(fromBob).to.include(Number(toCharlie.payment.index));
    const charlieMemo = await opened(Number(toCharlie.payment.index));
    expect(charlieMemo.note.value).to.equal(ethers.parseEther("25"));
    expect(charlieMemo.isTransfer).to.equal(true);

    const fromCharlie = spentInto(Number(toCharlie.payment.index));
    expect(fromCharlie).to.include(Number(toAlice.payment.index));
    const aliceReceived = await opened(Number(toAlice.payment.index));
    expect(aliceReceived.note.value).to.equal(ethers.parseEther("10"));
    expect(aliceReceived.isTransfer).to.equal(true);
    expect(aliceReceived.note.owner).to.equal(alice.owner);
  });
});
