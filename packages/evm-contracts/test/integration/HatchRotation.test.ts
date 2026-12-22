import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { proveComplianceKey, type ProofData } from "@hisoka/prover";
import { fixedBase, type AffinePoint } from "@hisoka/wallets/note";
import { OPEN_CONTEXT } from "../helpers/statement";
import { keySpender, type Owned } from "../helpers/noteActions";
import { RealProofPool } from "../helpers/realProofPool";

// A note minted under one compliance key leaves through the hatch after the key was rotated during a soft pause and
// the old key's overlap ended: the nullifier reads the note's own mint key, the statement and the change output take
// the current one. Real proofs.
const C_OLD_SECRET = 0x0c0ffee5eedn;
const C_NEW_SECRET = 0x0dec0de5eedn;

describe("Hatch exit across a compliance-key rotation, real proofs", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let relayer: HardhatEthersSigner;
  let note: Owned;
  let cOld: AffinePoint;
  let cNew: AffinePoint;

  const submit = (proof: ProofData) =>
    rp.pool
      .connect(relayer)
      .withdraw(proof.proof, proof.publicInputs, OPEN_CONTEXT, ethers.ZeroHash);
  // Refusals are checked as simulated calls: a JSON-RPC node such as anvil mines a failing transaction instead of
  // throwing.
  const simulate = (proof: ProofData) =>
    rp.pool
      .connect(relayer)
      .withdraw.staticCall(
        proof.proof,
        proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      );

  before(async function () {
    const [admin, pauser, upgrader, relayerSigner, hardPauser] =
      await ethers.getSigners();
    relayer = relayerSigner;
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_OLD_SECRET,
    });
    cOld = rp.c;
    cNew = await fixedBase(C_NEW_SECRET);
    note = await rp.landDeposit(
      "deposit",
      await keySpender(0xa11cen, 0x5eedn),
      1_000n,
    );
    await rp.pool.connect(pauser).pause();
    await rp.pool
      .connect(upgrader)
      .rotateComplianceKey(
        cNew.x,
        cNew.y,
        (await proveComplianceKey(cNew)).proof,
      );
    await time.increase(await rp.pool.COMPLIANCE_KEY_OVERLAP());
    rp.c = cNew;
  });

  it("refuses a statement under the retired key once its overlap ended", async function () {
    rp.c = cOld;
    const { proof } = await rp.withdrawProof({
      input: note,
      value: 100n,
      recipient: relayer.address,
    });
    rp.c = cNew;
    const [, , version] = await rp.pool.complianceKey();
    await expect(simulate(proof))
      .to.be.revertedWithCustomError(rp.pool, "ComplianceKeyStale")
      .withArgs(version, cNew.x, cNew.y);
  });

  it("lands the old note through the hatch under the current key, with its change minted under that key", async function () {
    const { proof, change } = await rp.withdrawProof({
      input: note,
      value: 100n,
      recipient: relayer.address,
      cMint: cOld,
    });
    expect(change.note.cMintX).to.equal(cNew.x);
    const before = await rp.token.balanceOf(relayer.address);
    await rp.land("hatch withdraw after rotation", submit(proof));
    expect((await rp.token.balanceOf(relayer.address)) - before).to.equal(100n);
    expect(await rp.pool.isNullifierSpent(proof.publicInputs[8])).to.equal(
      true,
    );
  });
});
