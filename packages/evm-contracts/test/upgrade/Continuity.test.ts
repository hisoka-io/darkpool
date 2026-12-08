import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { toBeHex, ZeroHash } from "ethers";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";
import type { DarkPool, DarkPoolV2Mock__factory } from "../../typechain-types";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const UUPS_OPTS = {
  kind: "uups" as const,
  unsafeAllow: ["external-library-linking" as const],
};
const C_SECRET = 0xc047172n;
const NULLIFIER = 8;

describe("Anonymity-set continuity across upgrade (CI-6, anti-Nomad)", function () {
  this.timeout(600_000);

  it("preserves tree/nullifier state byte-identical and keeps pre-upgrade notes spendable", async function () {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const darkPool = rp.pool;
    const alice = admin;
    const owner = await keySpender(0xa11ce7n, 0x0a11ce7n);

    const depA = await rp.landDeposit("depositA", owner, 100n);
    const depB = await rp.landDeposit("depositB", owner, 50n);

    // Both withdraws prove against the checkpoint wA's context saves (3 leaves): wB is proven before the upgrade and
    // submitted after it, so a pre-upgrade proof over a pre-upgrade root must still land.
    const wA = await rp.withdrawProof({
      input: depA,
      value: 40n,
      recipient: alice.address,
    });
    const wB = await rp.withdrawProof({
      input: depB,
      value: 50n,
      recipient: alice.address,
    });
    expect(wA.change.note.value).to.equal(60n);
    expect(wB.change.note.value).to.equal(0n);
    await rp.land(
      "withdrawA",
      darkPool
        .connect(alice)
        .withdraw(
          wA.proof.proof,
          wA.proof.publicInputs,
          OPEN_CONTEXT,
          ZeroHash,
        ),
    );

    const realNullifier = wA.proof.publicInputs[NULLIFIER];

    const rootBefore = await darkPool.getCurrentRoot();
    const nextIndexBefore = await darkPool.getNextLeafIndex();
    expect(await darkPool.isNullifierSpent(realNullifier)).to.equal(true);
    expect(await darkPool.isKnownRoot(rootBefore)).to.equal(true);
    expect(nextIndexBefore).to.equal(4n);

    const proxyAddr = await darkPool.getAddress();

    // validateUpgrade cannot see a MerkleTreeLib.Tree reshape, so the live Tree members are asserted at their expected sub-slots off TREE_LOCATION.
    const TREE_LOCATION =
      "0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200";
    const treeSlot = async (offset: bigint): Promise<bigint> =>
      BigInt(
        await ethers.provider.getStorage(
          proxyAddr,
          toBeHex(BigInt(TREE_LOCATION) + offset, 32),
        ),
      );
    expect(await treeSlot(0n)).to.equal(32n); // TREE_DEPTH
    expect(await treeSlot(2n)).to.equal(nextIndexBefore); // nextLeafIndex
    expect(await treeSlot(3n)).to.equal(BigInt(rootBefore)); // latestRoot
    // Root stamps (+4) pack bit 0 known, bit 1 epoch anchor, bits 2..65 the save time; the checkpoint namespace is
    // one word, leafCount in bits 0..63 and savedAt in bits 64..127.
    const CHECKPOINTS_LOCATION =
      "0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900";
    const word = async (slot: string): Promise<bigint> =>
      BigInt(await ethers.provider.getStorage(proxyAddr, slot));
    const stampSlot = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "uint256"],
        [rootBefore, BigInt(TREE_LOCATION) + 4n],
      ),
    );
    const [cpRoot, cpCount, cpSavedAt] = await darkPool.latestCheckpoint();
    expect(cpRoot).to.equal(rootBefore);
    expect(cpCount).to.equal(3n);
    const checkpointWord = await word(CHECKPOINTS_LOCATION);
    expect(checkpointWord).to.equal((cpSavedAt << 64n) | cpCount);
    const stampWord = await word(stampSlot);
    expect(stampWord & 1n).to.equal(1n);
    expect(stampWord >> 2n).to.equal(cpSavedAt);

    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    await pos.waitForDeployment();
    const V2Factory = (await ethers.getContractFactory("DarkPoolV2Mock", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
    })) as unknown as DarkPoolV2Mock__factory;

    const upgraded = (await upgrades.upgradeProxy(
      proxyAddr,
      V2Factory.connect(upgrader),
      UUPS_OPTS,
    )) as unknown as DarkPool & { version(): Promise<bigint> };
    await upgraded.waitForDeployment();

    expect(await upgraded.version()).to.equal(2n);

    expect(await upgraded.getCurrentRoot()).to.equal(rootBefore);
    expect(await upgraded.getNextLeafIndex()).to.equal(nextIndexBefore);
    expect(await upgraded.isNullifierSpent(realNullifier)).to.equal(true);
    expect(await treeSlot(3n)).to.equal(BigInt(rootBefore));
    expect(await word(CHECKPOINTS_LOCATION)).to.equal(checkpointWord);
    expect(await word(stampSlot)).to.equal(stampWord);

    // Anti-Nomad zero-sentinel guard: an empty root and an unseen nullifier are never trusted.
    expect(await upgraded.isKnownRoot(ZeroHash)).to.equal(false);
    const unseenNullifier = ethers.keccak256(ethers.toUtf8Bytes("never-spent"));
    expect(await upgraded.isNullifierSpent(unseenNullifier)).to.equal(false);

    // The tree holds 4 leaves but the latest checkpoint covers 3: wB proved at the checkpoint count.
    const [, savedCount] = await upgraded.latestCheckpoint();
    expect(savedCount).to.equal(3n);
    await rp.land(
      "withdrawB",
      upgraded
        .connect(alice)
        .withdraw(
          wB.proof.proof,
          wB.proof.publicInputs,
          OPEN_CONTEXT,
          ZeroHash,
        ),
    );
    expect(
      await upgraded.isNullifierSpent(wB.proof.publicInputs[NULLIFIER]),
    ).to.equal(true);
    expect(await upgraded.getNextLeafIndex()).to.equal(5n);
  });
});
