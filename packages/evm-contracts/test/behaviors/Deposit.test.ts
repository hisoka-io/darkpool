import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0xde9051n;
const COMPLIANCE_X = 1;

describe("DarkPool Behavior: Deposit", function () {
  this.timeout(600_000);

  async function fixture() {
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
      token: rp.token,
      alice: admin,
      owner: await keySpender(0xde90n, 0x0de90n),
    };
  }

  it("should allow a valid deposit and emit NewNote", async function () {
    const { rp, darkPool, token, alice, owner } = await loadFixture(fixture);
    const amount = 100n;

    const balBefore = await token.balanceOf(await darkPool.getAddress());
    const aliceBalBefore = await token.balanceOf(alice.address);

    const { proof } = await rp.depositProof(owner, amount);
    await expect(
      darkPool
        .connect(alice)
        .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    ).to.emit(darkPool, "NewNote");

    expect(await token.balanceOf(await darkPool.getAddress())).to.equal(
      balBefore + amount,
    );
    expect(await token.balanceOf(alice.address)).to.equal(
      aliceBalBefore - amount,
    );

    const root = await darkPool.getCurrentRoot();
    expect(await darkPool.isKnownRoot(root)).to.equal(true);
  });

  it("should reject 0 value deposits", async function () {
    const { rp, darkPool, alice, owner } = await loadFixture(fixture);

    const { proof } = await rp.depositProof(owner, 0n);

    await expect(
      darkPool
        .connect(alice)
        .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
    ).to.be.revertedWithCustomError(darkPool, "ValueZero");
  });

  it("should reject incorrect public inputs length", async function () {
    const { darkPool, alice } = await loadFixture(fixture);
    await expect(
      darkPool.connect(alice).deposit("0x", [], OPEN_CONTEXT),
    ).to.be.revertedWithCustomError(darkPool, "InvalidInputsLength");
  });

  it("should reject deposit if compliance key in inputs is tampered", async function () {
    const { rp, darkPool, alice, owner } = await loadFixture(fixture);

    const { proof } = await rp.depositProof(owner, 100n);
    await darkPool
      .connect(alice)
      .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT);
    const tamperedInputs = [...proof.publicInputs];
    tamperedInputs[COMPLIANCE_X] = ethers.ZeroHash;

    await expect(
      darkPool
        .connect(alice)
        .deposit(proof.proof, tamperedInputs, OPEN_CONTEXT),
    ).to.be.revertedWithCustomError(darkPool, "ComplianceKeyStale");
  });
});
