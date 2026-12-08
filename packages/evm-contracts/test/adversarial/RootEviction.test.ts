/** Every checkpointed root stays known forever (`isKnownRoot` is never cleared), so a proof against an old root still verifies; the nullifier set is the double-spend guard. */
import { expect } from "chai";
import { ethers } from "hardhat";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0x7007n;

// A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
// leave it ahead of the chain.
async function deploy() {
  const [admin, pauser, upgrader, hardPauser, bob] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  return { rp, bob, owner: await keySpender(0x7007n, 0x07007n) };
}

const hex = (v: bigint) => ethers.toBeHex(v, 32);

describe("Adversarial: Merkle root retention (store-all-roots)", function () {
  this.timeout(300_000);

  it("keeps every historical root known after many inserts", async function () {
    const { rp, owner } = await deploy();
    const roots: string[] = [];

    for (let i = 0; i < 12; i++) {
      await rp.landDeposit("deposit", owner, 1n);
      // Roots are saved at checkpoints: save one per insert so every intermediate root is a historical root.
      await rp.syncCheckpoint();
      roots.push(hex(rp.mirror.root()));
    }

    for (const root of roots) {
      expect(await rp.pool.isKnownRoot(root)).to.equal(true);
    }

    expect(await rp.pool.getCurrentRoot()).to.equal(roots[roots.length - 1]);
  });

  it("verifies a withdraw against an old, non-current root", async function () {
    const { rp, bob, owner } = await deploy();

    // Prove before later inserts move the siblings: this root goes stale but stays known.
    const first = await rp.landDeposit("first", owner, 50n);
    const { proof } = await rp.withdrawProof({
      input: first,
      value: 50n,
      recipient: bob.address,
    });
    const staleRoot = hex(rp.mirror.root());
    expect(await rp.pool.getCurrentRoot()).to.equal(staleRoot);

    for (let i = 0; i < 8; i++) {
      await rp.landDeposit("deposit", owner, 1n);
      await rp.syncCheckpoint();
    }

    expect(await rp.pool.getCurrentRoot()).to.not.equal(staleRoot);
    expect(await rp.pool.isKnownRoot(staleRoot)).to.equal(true);

    const balBefore = await rp.token.balanceOf(bob.address);
    await rp.pool.withdraw(
      proof.proof,
      proof.publicInputs,
      OPEN_CONTEXT,
      ethers.ZeroHash,
    );
    expect(await rp.token.balanceOf(bob.address)).to.equal(balBefore + 50n);
  });
});
