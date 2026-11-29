import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployDarkPoolFixture,
  makeDeposit,
  mintSelfNote,
  evenYEphemeral,
  userSpendScalar,
  newSeededTree,
  COMPLIANCE_PK,
  writeVerifierSlot,
} from "../helpers/fixtures";
import {
  Fr,
  toFr,
  addressToFr,
  packParents,
  deriveCek,
  computePsi,
  leaf,
  publicKey,
  pubkeyOwner,
  Note,
} from "@hisoka/wallets";
import {
  proveDeposit,
  proveWithdraw,
  WithdrawInputs,
  NoteInput,
} from "@hisoka/prover";
import { Base8, mulPointEscalar, Point } from "@zk-kit/baby-jubjub";

const CIRCUIT_WITHDRAW = 1;

/** Self note whose psi wraps to an ARBITRARY compliance key; the fixtures helper hardcodes the deployment one. */
async function buildSelfNoteWithPk(
  eph: Fr,
  value: bigint,
  spendScalar: Fr,
  assetFr: Fr,
  compliancePk: Point<bigint>,
  parents: Fr,
): Promise<{ note: NoteInput; commitment: Fr }> {
  const owner = await pubkeyOwner(publicKey(spendScalar));
  const cek = deriveCek(eph, compliancePk);
  const psi = await computePsi(cek);
  const plaintext: Note = {
    noteVersion: toFr(1n),
    assetId: assetFr,
    noteType: toFr(0n),
    conditionsHash: toFr(0n),
    value,
    owner,
    psi,
    parents,
  };
  const commitment = await leaf(plaintext);
  const note: NoteInput = {
    noteVersion: toFr(1n),
    assetId: assetFr,
    noteType: toFr(0n),
    conditionsHash: toFr(0n),
    value: toFr(value),
    owner,
    psi,
    parents,
  };
  return { note, commitment };
}

describe("Verifier backward-compat + compliance rotation", function () {
  describe("identical-VK verifier redeploy", function () {
    it("keeps a pre-existing note spendable after setVerifier swaps in a fresh identical verifier", async function () {
      const ctx = await deployDarkPoolFixture();
      const { darkPool, token, alice } = ctx;
      const assetFr = addressToFr(await token.getAddress());

      const dep = await makeDeposit(darkPool, token, alice, 100n);
      const tree = await newSeededTree();
      await tree.insert(dep.commitment);

      const oldVerifier = await darkPool.verifier(CIRCUIT_WITHDRAW);
      const fresh = await (
        await ethers.getContractFactory(
          "contracts/verifiers/WithdrawVerifier.sol:HonkVerifier",
        )
      ).deploy();
      await fresh.waitForDeployment();
      const freshAddr = await fresh.getAddress();
      expect(freshAddr).to.not.equal(oldVerifier);

      await (
        await writeVerifierSlot(
          darkPool,
          ctx.deployer,
          CIRCUIT_WITHDRAW,
          freshAddr,
        )
      ).wait();
      expect(await darkPool.verifier(CIRCUIT_WITHDRAW)).to.equal(freshAddr);

      const changeEph = evenYEphemeral(1234n);
      const change = await mintSelfNote(
        changeEph,
        60n,
        dep.spendScalar,
        assetFr,
        packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
      );
      const inputs: WithdrawInputs = {
        withdrawValue: toFr(40n),
        recipient: addressToFr(alice.address),
        intentHash: toFr(0n),
        compliancePk: COMPLIANCE_PK,
        oldNote: dep.built.note,
        spendScalar: dep.spendScalar,
        oldNoteIndex: 1,
        oldNotePath: tree.getMerklePath(1),
        changeNote: change.note,
        changeEph,
      };
      const proof = await proveWithdraw(inputs);

      await darkPool.connect(alice).withdraw(proof.proof, proof.publicInputs);
      expect(await darkPool.isNullifierSpent(proof.publicInputs[5])).to.equal(
        true,
      );
    });
  });

  describe("compliance key rotation", function () {
    const NEW_SK = 555777999n;
    const NEW_PK: Point<bigint> = mulPointEscalar(Base8, NEW_SK);

    it("rotates: old-key proof lands in the overlap and is stale after it, new-key proof accepted, old note still spends", async function () {
      const ctx = await deployDarkPoolFixture();
      const { darkPool, token, alice } = ctx;
      const assetFr = addressToFr(await token.getAddress());
      const spendScalar = await userSpendScalar(alice);

      const depOld = await makeDeposit(darkPool, token, alice, 100n);
      const tree = await newSeededTree();
      await tree.insert(depOld.commitment);

      expect([...(await darkPool.previousComplianceKey())]).to.deep.equal([
        0n,
        0n,
        0n,
        0n,
      ]);
      const rotation = await (
        await darkPool.rotateComplianceKey(NEW_PK[0], NEW_PK[1])
      ).wait();
      const rotatedAt = BigInt(
        (await ethers.provider.getBlock(rotation!.blockNumber))!.timestamp,
      );
      const overlap = await darkPool.COMPLIANCE_KEY_OVERLAP();
      expect(overlap).to.equal(7n * 24n * 60n * 60n);

      const [x, y, version] = await darkPool.complianceKey();
      expect(x).to.equal(NEW_PK[0]);
      expect(y).to.equal(NEW_PK[1]);
      expect(version).to.equal(2n);
      expect([...(await darkPool.previousComplianceKey())]).to.deep.equal([
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        1n,
        rotatedAt + overlap,
      ]);

      const staleEph = evenYEphemeral(2001n);
      const staleNote = await buildSelfNoteWithPk(
        staleEph,
        30n,
        spendScalar,
        assetFr,
        COMPLIANCE_PK,
        toFr(0n),
      );
      const staleProof = await proveDeposit({
        compliancePk: COMPLIANCE_PK,
        note: staleNote.note,
        eph: staleEph,
      });
      await token.connect(alice).approve(await darkPool.getAddress(), 30n);
      await darkPool
        .connect(alice)
        .deposit(staleProof.proof, staleProof.publicInputs);
      await tree.insert(staleNote.commitment);

      // The OLD note still spends after rotation, and its change note is re-encrypted to the CURRENT key.
      const changeEph = evenYEphemeral(3003n);
      const change = await buildSelfNoteWithPk(
        changeEph,
        60n,
        depOld.spendScalar,
        assetFr,
        NEW_PK,
        packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
      );
      const wInputs: WithdrawInputs = {
        withdrawValue: toFr(40n),
        recipient: addressToFr(alice.address),
        intentHash: toFr(0n),
        compliancePk: NEW_PK,
        oldNote: depOld.built.note,
        spendScalar: depOld.spendScalar,
        oldNoteIndex: 1,
        oldNotePath: tree.getMerklePath(1),
        changeNote: change.note,
        changeEph,
      };
      await darkPool.checkpoint();
      const wProof = await proveWithdraw(wInputs);
      await darkPool.connect(alice).withdraw(wProof.proof, wProof.publicInputs);
      expect(await darkPool.isNullifierSpent(wProof.publicInputs[5])).to.equal(
        true,
      );
      await tree.insert(change.commitment);

      const newEph = evenYEphemeral(4004n);
      const newNote = await buildSelfNoteWithPk(
        newEph,
        30n,
        spendScalar,
        assetFr,
        NEW_PK,
        toFr(0n),
      );
      const newProof = await proveDeposit({
        compliancePk: NEW_PK,
        note: newNote.note,
        eph: newEph,
      });
      await token.connect(alice).approve(await darkPool.getAddress(), 30n);
      const indexBefore = await darkPool.getNextLeafIndex();
      await darkPool
        .connect(alice)
        .deposit(newProof.proof, newProof.publicInputs);
      expect(await darkPool.getNextLeafIndex()).to.equal(indexBefore + 1n);

      await time.increaseTo(rotatedAt + overlap);
      const lateEph = evenYEphemeral(5005n);
      const lateNote = await buildSelfNoteWithPk(
        lateEph,
        30n,
        spendScalar,
        assetFr,
        COMPLIANCE_PK,
        toFr(0n),
      );
      const lateProof = await proveDeposit({
        compliancePk: COMPLIANCE_PK,
        note: lateNote.note,
        eph: lateEph,
      });
      await expect(darkPool.deposit(lateProof.proof, lateProof.publicInputs))
        .to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale")
        .withArgs(2n, NEW_PK[0], NEW_PK[1]);
    });

    it("lets a wallet that has not adopted the new key exit with the previous key inside the overlap", async function () {
      const ctx = await deployDarkPoolFixture();
      const { darkPool, token, alice } = ctx;
      const assetFr = addressToFr(await token.getAddress());
      const dep = await makeDeposit(darkPool, token, alice, 100n);
      const tree = await newSeededTree();
      await tree.insert(dep.commitment);
      await darkPool.rotateComplianceKey(NEW_PK[0], NEW_PK[1]);

      const changeEph = evenYEphemeral(6006n);
      const change = await buildSelfNoteWithPk(
        changeEph,
        0n,
        dep.spendScalar,
        assetFr,
        COMPLIANCE_PK,
        packParents([{ leafIndex: 1 }, { leafIndex: 0 }]),
      );
      const exit = await proveWithdraw({
        withdrawValue: toFr(100n),
        recipient: addressToFr(alice.address),
        intentHash: toFr(0n),
        compliancePk: COMPLIANCE_PK,
        oldNote: dep.built.note,
        spendScalar: dep.spendScalar,
        oldNoteIndex: 1,
        oldNotePath: tree.getMerklePath(1),
        changeNote: change.note,
        changeEph,
      });
      const before = await token.balanceOf(alice.address);
      await darkPool.connect(alice).withdraw(exit.proof, exit.publicInputs);
      expect(await token.balanceOf(alice.address)).to.equal(before + 100n);
    });

    it("refuses a second rotation while the overlap runs and allows it once the overlap ends", async function () {
      const { darkPool } = await deployDarkPoolFixture();
      await darkPool.rotateComplianceKey(NEW_PK[0], NEW_PK[1]);
      const [, , , expiresAt] = await darkPool.previousComplianceKey();
      const third = mulPointEscalar(Base8, 31337n);
      await expect(darkPool.rotateComplianceKey(third[0], third[1]))
        .to.be.revertedWithCustomError(darkPool, "ComplianceKeyOverlapActive")
        .withArgs(expiresAt);
      await time.setNextBlockTimestamp(expiresAt - 1n);
      await expect(
        darkPool.rotateComplianceKey(third[0], third[1]),
      ).to.be.revertedWithCustomError(darkPool, "ComplianceKeyOverlapActive");
      await time.setNextBlockTimestamp(expiresAt);
      await darkPool.rotateComplianceKey(third[0], third[1]);
      const [px, py, pv] = await darkPool.previousComplianceKey();
      expect([px, py, pv]).to.deep.equal([NEW_PK[0], NEW_PK[1], 2n]);
      expect((await darkPool.complianceKey())[2]).to.equal(3n);
    });

    async function oldKeyDeposit(
      ctx: Awaited<ReturnType<typeof deployDarkPoolFixture>>,
      seed: bigint,
    ): Promise<{ proof: Uint8Array; publicInputs: string[] }> {
      const { token, alice } = ctx;
      const eph = evenYEphemeral(seed);
      const built = await buildSelfNoteWithPk(
        eph,
        30n,
        await userSpendScalar(alice),
        addressToFr(await token.getAddress()),
        COMPLIANCE_PK,
        toFr(0n),
      );
      const p = await proveDeposit({
        compliancePk: COMPLIANCE_PK,
        note: built.note,
        eph,
      });
      return { proof: p.proof, publicInputs: [...p.publicInputs] };
    }

    it("accepts the previous key only as an exact pair and only strictly before its expiry second", async function () {
      const ctx = await deployDarkPoolFixture();
      const { darkPool, token, alice } = ctx;
      await darkPool.rotateComplianceKey(NEW_PK[0], NEW_PK[1]);
      const [, , , expiresAt] = await darkPool.previousComplianceKey();

      const first = await oldKeyDeposit(ctx, 7007n);
      const second = await oldKeyDeposit(ctx, 8008n);
      await token.connect(alice).approve(await darkPool.getAddress(), 60n);
      const wrongY = [...first.publicInputs];
      wrongY[1] = ethers.toBeHex(NEW_PK[1], 32);
      await expect(darkPool.connect(alice).deposit(first.proof, wrongY))
        .to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale")
        .withArgs(2n, NEW_PK[0], NEW_PK[1]);
      const wrongX = [...first.publicInputs];
      wrongX[0] = ethers.toBeHex(NEW_PK[0], 32);
      await expect(darkPool.connect(alice).deposit(first.proof, wrongX))
        .to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale")
        .withArgs(2n, NEW_PK[0], NEW_PK[1]);

      await time.setNextBlockTimestamp(expiresAt - 1n);
      await darkPool.connect(alice).deposit(first.proof, first.publicInputs);

      await time.setNextBlockTimestamp(expiresAt);
      await expect(
        darkPool.connect(alice).deposit(second.proof, second.publicInputs),
      ).to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale");
    });

    it("revokes the previous key: stale at once, rotation open again, restricted to the pauser", async function () {
      const ctx = await deployDarkPoolFixture();
      const { darkPool, token, alice } = ctx;
      await expect(
        darkPool.revokePreviousComplianceKey(),
      ).to.be.revertedWithCustomError(darkPool, "NoComplianceKeyOverlap");
      await darkPool.rotateComplianceKey(NEW_PK[0], NEW_PK[1]);
      await expect(
        darkPool.connect(alice).revokePreviousComplianceKey(),
      ).to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      );

      const pending = await oldKeyDeposit(ctx, 9009n);
      await token.connect(alice).approve(await darkPool.getAddress(), 30n);
      const revocation = await (
        await darkPool.revokePreviousComplianceKey()
      ).wait();
      const revokedAt = BigInt(
        (await ethers.provider.getBlock(revocation!.blockNumber))!.timestamp,
      );
      await expect(revocation)
        .to.emit(darkPool, "PreviousComplianceKeyRevoked")
        .withArgs(1n);
      expect([...(await darkPool.previousComplianceKey())]).to.deep.equal([
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        1n,
        revokedAt,
      ]);
      await expect(
        darkPool.connect(alice).deposit(pending.proof, pending.publicInputs),
      )
        .to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale")
        .withArgs(2n, NEW_PK[0], NEW_PK[1]);
      await expect(
        darkPool.revokePreviousComplianceKey(),
      ).to.be.revertedWithCustomError(darkPool, "NoComplianceKeyOverlap");

      const third = mulPointEscalar(Base8, 31337n);
      await darkPool.rotateComplianceKey(third[0], third[1]);
      expect((await darkPool.complianceKey())[2]).to.equal(3n);
      const [px, py, pv] = await darkPool.previousComplianceKey();
      expect([px, py, pv]).to.deep.equal([NEW_PK[0], NEW_PK[1], 2n]);
    });

    it("reverts an off-curve rotation target", async function () {
      const { darkPool } = await deployDarkPoolFixture();
      await expect(
        darkPool.rotateComplianceKey(1n, 1n),
      ).to.be.revertedWithCustomError(darkPool, "InvalidComplianceKeyPoint");
    });

    it("reverts rotating to the identity point (0,1)", async function () {
      const { darkPool } = await deployDarkPoolFixture();
      await expect(
        darkPool.rotateComplianceKey(0n, 1n),
      ).to.be.revertedWithCustomError(darkPool, "InvalidComplianceKeyPoint");
    });

    it("opens no overlap at genesis: the never-set key (0,0) is stale from the first block", async function () {
      const { darkPool, alice } = await deployDarkPoolFixture();
      expect([...(await darkPool.complianceKey())]).to.deep.equal([
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        1n,
      ]);
      expect([...(await darkPool.previousComplianceKey())]).to.deep.equal([
        0n,
        0n,
        0n,
        0n,
      ]);

      const zero = ethers.ZeroHash;
      const filler = ethers.zeroPadValue("0x01", 32);
      const depositInputs = [zero, zero, ...Array(11).fill(filler)];
      const withdrawInputs = Array(17).fill(filler);
      withdrawInputs[3] = zero;
      withdrawInputs[4] = zero;
      withdrawInputs[6] = await darkPool.getCurrentRoot();
      const anyProof = "0x" + "11".repeat(64);
      for (const elapsed of [1, 6 * 24 * 3600]) {
        await time.increase(elapsed);
        await expect(
          darkPool.connect(alice).deposit(anyProof, depositInputs),
        ).to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale");
        await expect(
          darkPool.connect(alice).withdraw(anyProof, withdrawInputs),
        ).to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale");
      }
    });

    it("reverts rotation from a non-UPGRADER account", async function () {
      const { darkPool, alice } = await deployDarkPoolFixture();
      await expect(
        darkPool.connect(alice).rotateComplianceKey(NEW_PK[0], NEW_PK[1]),
      ).to.be.revertedWithCustomError(
        darkPool,
        "AccessControlUnauthorizedAccount",
      );
    });
  });
});
