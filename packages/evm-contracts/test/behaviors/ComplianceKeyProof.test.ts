import { expect } from "chai";
import { ethers } from "hardhat";
import {
  loadFixture,
  setStorageAt,
} from "@nomicfoundation/hardhat-network-helpers";
import { keyProof } from "../helpers/complianceKey";
import { poolGuards } from "../helpers/poolGuards";
import { CIRCUIT_COMPLIANCE_KEY } from "../helpers/statement";
import {
  FR,
  KEY_11G,
  KEY_5G,
  KEY_7G,
  b32,
  deployPairPool,
  proofOf,
} from "../kage/pairFixtures";

// A compliance key enters the pool, at initialize and at every rotation, only with a proof of the compliance_key
// statement [x, y] under the verifier in the pool's slot for it. The verifier here takes the hash of the statement's words as
// its proof, so these tests pin which statement the pool hands it and that a refusal stops the key; that the real
// statement means "a point of prime order" is the circuit's to show.

/** verifiers[CIRCUIT_COMPLIANCE_KEY] in the erc7201:hisoka.darkpool.verifiers namespace. */
const KEY_VERIFIER_SLOT = ethers.keccak256(
  ethers.AbiCoder.defaultAbiCoder().encode(
    ["uint256", "uint256"],
    [
      CIRCUIT_COMPLIANCE_KEY,
      0x204927e2223572a19571462c2dfb374afbbdb39e695632d6477721409dfb0b00n,
    ],
  ),
);

async function deployFixture() {
  return deployPairPool();
}

describe("Compliance key validity proof", function () {
  describe("initialize", function () {
    it("seeds version 1 under a proof of [x, y] and announces the key verifier in its slot", async function () {
      const f = await loadFixture(deployFixture);
      expect(await f.darkPool.complianceKey()).to.deep.equal([
        KEY_7G[0],
        KEY_7G[1],
        1n,
      ]);
      const deployTx = f.darkPool.deploymentTransaction();
      await expect(deployTx)
        .to.emit(f.darkPool, "VerifierUpdated")
        .withArgs(
          CIRCUIT_COMPLIANCE_KEY,
          ethers.ZeroAddress,
          await f.keyVerifier.getAddress(),
        );
      await expect(deployTx)
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(0n, 1n, KEY_7G[0], KEY_7G[1]);
    });

    it("refuses a proof of another key, of the two words swapped, and no proof", async function () {
      const pool = await ethers.getContractFactory("DarkPool", {
        libraries: (await deployPairPool()).libraries,
      });
      for (const proof of [
        keyProof(KEY_5G),
        proofOf([b32(KEY_7G[1]), b32(KEY_7G[0])]),
        "0x",
      ])
        await expect(
          deployPairPool({ keyProof: proof }),
          proof,
        ).to.be.revertedWithCustomError(pool, "InvalidComplianceKeyProof");
    });

    it("refuses a key verifier that is zero, has no code, or rejects", async function () {
      const pool = await ethers.getContractFactory("DarkPool", {
        libraries: (await deployPairPool()).libraries,
      });
      await expect(
        deployPairPool({ keyVerifier: ethers.ZeroAddress }),
      ).to.be.revertedWithCustomError(pool, "ZeroAddress");
      await expect(
        deployPairPool({ keyVerifier: ethers.Wallet.createRandom().address }),
      ).to.be.revertedWithCustomError(pool, "VerifierHasNoCode");
      const rejecting = await (
        await (await ethers.getContractFactory("FalseVerifier")).deploy()
      ).getAddress();
      await expect(
        deployPairPool({ keyVerifier: rejecting }),
      ).to.be.revertedWithCustomError(pool, "InvalidComplianceKeyProof");
    });

    it("still refuses a point off the curve, whatever proof comes with it", async function () {
      const pool = await ethers.getContractFactory("DarkPool", {
        libraries: (await deployPairPool()).libraries,
      });
      const off: [bigint, bigint] = [KEY_7G[0], KEY_7G[1] + 1n];
      await expect(
        deployPairPool({ complianceKey: off, keyProof: keyProof(off) }),
      ).to.be.revertedWithCustomError(pool, "InvalidComplianceKeyPoint");
    });
  });

  describe("rotateComplianceKey", function () {
    it("rotates under a proof of the new key's [x, y]", async function () {
      const f = await loadFixture(deployFixture);
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .rotateComplianceKey(KEY_5G[0], KEY_5G[1], keyProof(KEY_5G)),
      )
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(1n, 2n, KEY_5G[0], KEY_5G[1]);
      expect(await f.darkPool.complianceKey()).to.deep.equal([
        KEY_5G[0],
        KEY_5G[1],
        2n,
      ]);
      const previous = await f.darkPool.previousComplianceKey();
      expect([previous.x, previous.y, previous.version]).to.deep.equal([
        KEY_7G[0],
        KEY_7G[1],
        1n,
      ]);
    });

    it("refuses a proof of another key, of the current key, of the two words swapped, and no proof; the key stays", async function () {
      const f = await loadFixture(deployFixture);
      for (const proof of [
        keyProof(KEY_11G),
        keyProof(KEY_7G),
        proofOf([b32(KEY_5G[1]), b32(KEY_5G[0])]),
        "0x",
      ])
        await expect(
          f.darkPool
            .connect(f.upgrader)
            .rotateComplianceKey(KEY_5G[0], KEY_5G[1], proof),
          proof,
        ).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidComplianceKeyProof",
        );
      expect((await f.darkPool.complianceKey()).version).to.equal(1n);
    });

    it("still refuses a point off the curve or with a word at the field order before it asks for the proof", async function () {
      const f = await loadFixture(deployFixture);
      const points: [bigint, bigint][] = [
        [KEY_5G[0], KEY_5G[1] + 1n],
        [KEY_5G[0] + FR, KEY_5G[1]],
        [0n, 0n],
      ];
      for (const p of points)
        await expect(
          f.darkPool
            .connect(f.upgrader)
            .rotateComplianceKey(p[0], p[1], keyProof(p)),
        ).to.be.revertedWithCustomError(
          f.darkPool,
          "InvalidComplianceKeyPoint",
        );
    });

    it("keeps its role and its overlap rule", async function () {
      const f = await loadFixture(deployFixture);
      for (const caller of [f.admin, f.pauser, f.user])
        await expect(
          f.darkPool
            .connect(caller)
            .rotateComplianceKey(KEY_5G[0], KEY_5G[1], keyProof(KEY_5G)),
        ).to.be.revertedWithCustomError(
          f.darkPool,
          "AccessControlUnauthorizedAccount",
        );
      await f.darkPool
        .connect(f.upgrader)
        .rotateComplianceKey(KEY_5G[0], KEY_5G[1], keyProof(KEY_5G));
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .rotateComplianceKey(KEY_11G[0], KEY_11G[1], keyProof(KEY_11G)),
      ).to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyOverlapActive");
      await f.darkPool.connect(f.pauser).revokePreviousComplianceKey();
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .rotateComplianceKey(KEY_11G[0], KEY_11G[1], keyProof(KEY_11G)),
      )
        .to.emit(f.darkPool, "ComplianceKeyRotated")
        .withArgs(2n, 3n, KEY_11G[0], KEY_11G[1]);
    });

    it("names its verifier through complianceKeyVerifier, and refuses every rotation by name while none is set", async function () {
      const f = await loadFixture(deployFixture);
      const guards = poolGuards(f.darkPool);
      expect(await guards.complianceKeyVerifier()).to.equal(
        await f.keyVerifier.getAddress(),
      );
      expect(await f.darkPool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        await f.keyVerifier.getAddress(),
      );
      const pool = await f.darkPool.getAddress();
      await setStorageAt(pool, KEY_VERIFIER_SLOT, 0n);
      expect(await guards.complianceKeyVerifier()).to.equal(ethers.ZeroAddress);
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .rotateComplianceKey(KEY_5G[0], KEY_5G[1], keyProof(KEY_5G)),
      ).to.be.revertedWithCustomError(f.darkPool, "ComplianceKeyVerifierUnset");
    });

    it("asks the verifier in its slot, with exactly the two key words", async function () {
      const pinned = await (
        await (
          await ethers.getContractFactory("PinnedProofVerifier")
        ).deploy(
          ethers.keccak256("0x1234"),
          proofOf([b32(KEY_5G[0]), b32(KEY_5G[1])]),
        )
      ).getAddress();
      const pool = await ethers.getContractFactory("DarkPool", {
        libraries: (await deployPairPool()).libraries,
      });
      await expect(
        deployPairPool({ keyVerifier: pinned, keyProof: "0x1234" }),
      ).to.be.revertedWithCustomError(pool, "InvalidComplianceKeyProof");
      const f = await deployPairPool({
        complianceKey: KEY_5G,
        keyVerifier: pinned,
        keyProof: "0x1234",
      });
      expect((await f.darkPool.complianceKey()).version).to.equal(1n);
      await expect(
        f.darkPool
          .connect(f.upgrader)
          .rotateComplianceKey(KEY_11G[0], KEY_11G[1], keyProof(KEY_11G)),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
    });
  });
});
