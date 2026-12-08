import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { Fr } from "@hisoka/wallets";
import { noteLeaf } from "@hisoka/wallets/note";
import { newSeededTree } from "../helpers/fixtures";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Spender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0xc0c0a7n;
const NULLIFIER = 8;

describe("Adversarial: Concurrent Operations", function () {
  this.timeout(600_000);

  // A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
  // leave it ahead of the chain.
  async function fixture() {
    const [admin, pauser, upgrader, hardPauser, bob, charlie] =
      await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const poolAddr = await rp.pool.getAddress();
    for (const s of [bob, charlie]) {
      await rp.token.mint(s.address, 10_000n);
      await rp.token.connect(s).approve(poolAddr, 10_000n);
    }
    const owners = {
      alice: await keySpender(0xa11ce9n, 0x0a11ce9n),
      bob: await keySpender(0xb0b9n, 0x0b0b9n),
      charlie: await keySpender(0xc4a9n, 0x0c4a9n),
    };
    return { rp, alice: admin, bob, charlie, owners };
  }

  /** Proves a deposit of `value` to `owner` and sends it from `from`; returns the minted leaf. */
  async function deposit(
    rp: RealProofPool,
    from: HardhatEthersSigner,
    owner: Spender,
    value: bigint,
  ): Promise<bigint> {
    const { proof, note } = await rp.depositProof(owner, value);
    await (
      await rp.pool
        .connect(from)
        .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT)
    ).wait();
    return noteLeaf(note);
  }

  it("multiple users deposit simultaneously without state corruption", async function () {
    const { rp, alice, bob, charlie, owners } = await fixture();
    const darkPool = rp.pool;

    const leaves = await Promise.all([
      deposit(rp, alice, owners.alice, 100n),
      deposit(rp, bob, owners.bob, 200n),
      deposit(rp, charlie, owners.charlie, 300n),
    ]);

    const nextIdx = await darkPool.getNextLeafIndex();
    expect(nextIdx).to.equal(4n);

    // Concurrent deposits: on-chain leaf order need not match submission order.
    const noteEvents = await darkPool.queryFilter(darkPool.filters.NewNote());
    const leafIndexOf = (commitment: bigint): number => {
      const ev = noteEvents.find(
        (e) => BigInt(e.args.commitment) === commitment,
      );
      if (!ev)
        throw new Error("deposit commitment missing from NewNote events");
      return Number(ev.args.leafIndex);
    };
    const tree = await newSeededTree(rp.chainId);
    for (const leaf of [...leaves].sort(
      (a, b) => leafIndexOf(a) - leafIndexOf(b),
    )) {
      await tree.insert(new Fr(leaf));
    }
    // Roots are saved at checkpoints, so save one over the three deposits and compare it to the rebuilt tree.
    await (await darkPool.checkpoint()).wait();
    expect(
      await darkPool.isKnownRoot(ethers.toBeHex(tree.getRoot().toBigInt(), 32)),
    ).to.equal(true);
  });

  it("deposit + withdraw interleaved: no double-spend", async function () {
    const { rp, alice, bob, owners } = await fixture();
    const darkPool = rp.pool;

    const dep = await rp.landDeposit("deposit", owners.alice, 100n);
    const { proof } = await rp.withdrawProof({
      input: dep,
      value: 50n,
      recipient: bob.address,
    });
    await darkPool
      .connect(alice)
      .withdraw(proof.proof, proof.publicInputs, OPEN_CONTEXT, ethers.ZeroHash);

    await deposit(rp, bob, owners.bob, 200n);
    const nextIdx = await darkPool.getNextLeafIndex();
    expect(nextIdx).to.equal(4n);

    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(true);
    await expect(
      darkPool.withdraw(
        proof.proof,
        proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
    ).to.be.revertedWithCustomError(darkPool, "NullifierAlreadySpent");
  });

  it("sequential deposits maintain correct leaf indices", async function () {
    const { rp, alice, owners } = await fixture();

    for (let i = 0; i < 10; i++) {
      await deposit(rp, alice, owners.alice, BigInt(i + 1));
    }

    const nextIdx = await rp.pool.getNextLeafIndex();
    expect(nextIdx).to.equal(11n);
  });
});
