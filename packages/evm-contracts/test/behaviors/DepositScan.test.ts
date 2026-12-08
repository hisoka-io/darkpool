import { expect } from "chai";
import { ethers } from "hardhat";
import { localComplianceEcdh, openRow } from "@hisoka/wallets/threshold";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Spender } from "../helpers/noteActions";

const C_SECRET = 0xde5ca9n;

/** Opens every row the pool's events carry and sums the values of the notes `owner` owns. */
async function scan(rp: RealProofPool, owner: Spender) {
  const view = { ecdh: localComplianceEcdh(C_SECRET), keyXs: [rp.c.x] };
  let balance = 0n;
  let notes = 0;
  for (let i = 1; i < rp.mirror.nextLeafIndex(); i++) {
    const row = rp.mirror.getLeaf(i);
    if (row === undefined) throw new Error(`leaf ${i} missing from the mirror`);
    const opened = await openRow(row, view);
    if (opened === null || opened.note.owner !== owner.owner) continue;
    balance += opened.note.value;
    notes += 1;
  }
  return { balance, notes };
}

// A deposit's event row alone (leaf, eph_pub.x, ciphertext) opens to the note it minted, so a scanner that holds the
// content key finds every self-deposit and its value from chain data.
describe("DarkPool Behavior: deposit scannability", function () {
  this.timeout(600_000);

  it("discovers self-deposits and reflects them in the balance", async function () {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const alice = await keySpender(0xa11cebn, 0x0a11cebn);

    const amount = ethers.parseEther("100");
    await rp.landDeposit("deposit", alice, amount);
    let wallet = await scan(rp, alice);

    expect(wallet.balance).to.equal(amount);
    expect(wallet.notes).to.equal(1);

    const amount2 = ethers.parseEther("50");
    await rp.landDeposit("deposit", alice, amount2);
    wallet = await scan(rp, alice);

    expect(wallet.balance).to.equal(amount + amount2);
    expect(wallet.notes).to.equal(2);
  });
});
