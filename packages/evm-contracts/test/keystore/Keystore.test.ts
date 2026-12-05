import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  EMPTY_ROOT,
  KeystoreTree,
  ROTATION_DELAY,
} from "@hisoka/wallets/keystore";

const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const WINDOW = 6 * 3600;
const TOL = 15 * 60;
// Every test time is an offset from T0, set past the chain's clock when the suite starts, so suites that run before this
// one and move time forward (a kernel freeze is two years) cannot put T0 in the past.
let T0 = 0;

const word = (v: bigint | number): string => ethers.toBeHex(BigInt(v), 32);

async function deploy() {
  const Toggle = await ethers.getContractFactory("ToggleVerifier");
  const regV = await Toggle.deploy();
  const rotV = await Toggle.deploy();
  const ks = await (
    await ethers.getContractFactory("Keystore")
  ).deploy(await regV.getAddress(), await rotV.getAddress(), WINDOW);
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { ks, regV, rotV, chainId };
}

type Ks = Awaited<ReturnType<typeof deploy>>["ks"];

function registerInputs(oldRoot: string, newRoot: bigint, slot = 5n): string[] {
  return [
    word(slot),
    oldRoot,
    word(newRoot),
    word(0xa1),
    word(0xa2),
    word(0xa3),
  ];
}

function rotateInputs(args: {
  chainId: bigint;
  now: number;
  oldRoot: string;
  newRoot: bigint;
  op?: number;
}): string[] {
  return [
    word(args.chainId),
    word(5),
    word(args.now),
    word(args.op ?? 1),
    args.oldRoot,
    word(args.newRoot),
    word(0xb1),
    word(3),
    word(0xb2),
    word(0xb3),
    word(0xb4),
    word(0xb5),
  ];
}

async function registerAt(ks: Ks, t: number, newRoot: bigint) {
  await time.setNextBlockTimestamp(t);
  await ks.register("0x", registerInputs(await ks.currentRoot(), newRoot));
}

describe("Keystore", function () {
  before(async function () {
    T0 = (await time.latest()) + 1_000_000;
  });

  describe("deployment", function () {
    it("starts at the empty-tree root the wallet computes", async function () {
      const { ks } = await loadFixture(deploy);
      expect(await ks.currentRoot()).to.equal(word(EMPTY_ROOT));
      expect(await ks.EMPTY_ROOT()).to.equal(
        word((await KeystoreTree.create()).root()),
      );
      expect(await ks.ROTATION_DELAY()).to.equal(ROTATION_DELAY);
      expect(await ks.rootWindow()).to.equal(WINDOW);
    });

    it("refuses a zero verifier and a window outside [NOW_TOLERANCE, ROTATION_DELAY]", async function () {
      const F = await ethers.getContractFactory("Keystore");
      const v = await (
        await ethers.getContractFactory("ToggleVerifier")
      ).deploy();
      const a = await v.getAddress();
      await expect(
        F.deploy(ethers.ZeroAddress, a, WINDOW),
      ).to.be.revertedWithCustomError(F, "ZeroVerifier");
      await expect(
        F.deploy(a, ethers.ZeroAddress, WINDOW),
      ).to.be.revertedWithCustomError(F, "ZeroVerifier");
      await expect(F.deploy(a, a, TOL - 1))
        .to.be.revertedWithCustomError(F, "RootWindowOutOfRange")
        .withArgs(TOL - 1, TOL, 48 * 3600);
      await expect(F.deploy(a, a, 48 * 3600 + 1)).to.be.revertedWithCustomError(
        F,
        "RootWindowOutOfRange",
      );
      await F.deploy(a, a, TOL);
      await F.deploy(a, a, 48 * 3600);
    });

    // Nothing may be able to freeze an account: any new function (an owner, a pause, an upgrade hook) fails here.
    it("exposes no admin, pause or upgrade surface", async function () {
      const { ks } = await loadFixture(deploy);
      const names: string[] = [];
      ks.interface.forEachFunction((f) => names.push(f.name));
      names.sort();
      expect(names).to.deep.equal(
        [
          "EMPTY_ROOT",
          "NOW_TOLERANCE",
          "OP_REGISTER",
          "ROTATION_DELAY",
          "currentRoot",
          "isRecentRoot",
          "register",
          "registerVerifier",
          "requireSpendable",
          "rootWindow",
          "rotate",
          "rotateVerifier",
          "supersededAt",
        ].sort(),
      );
    });
  });

  describe("register", function () {
    it("advances the root, stamps the superseded one and emits the leaf", async function () {
      const { ks } = await loadFixture(deploy);
      await time.setNextBlockTimestamp(T0);
      await expect(ks.register("0x", registerInputs(word(EMPTY_ROOT), 0x77n)))
        .to.emit(ks, "LeafWritten")
        .withArgs(
          5,
          4,
          word(0xa1),
          1,
          word(0xa2),
          word(0xa3),
          word(0),
          0,
          word(0x77),
        );
      expect(await ks.currentRoot()).to.equal(word(0x77));
      expect(await ks.supersededAt(word(EMPTY_ROOT))).to.equal(T0);
    });

    it("rejects a stale root (replay or a racing mutation)", async function () {
      const { ks } = await loadFixture(deploy);
      const pi = registerInputs(word(EMPTY_ROOT), 0x77n);
      await ks.register("0x", pi);
      await expect(ks.register("0x", pi))
        .to.be.revertedWithCustomError(ks, "StaleKeystoreRoot")
        .withArgs(word(EMPTY_ROOT), word(0x77));
    });

    it("rejects a proof the verifier refuses", async function () {
      const { ks, regV } = await loadFixture(deploy);
      await regV.setAccept(false);
      await expect(
        ks.register("0x", registerInputs(word(EMPTY_ROOT), 0x77n)),
      ).to.be.revertedWithCustomError(ks, "InvalidProof");
    });

    it("rejects a wrong input count and a non-canonical word", async function () {
      const { ks } = await loadFixture(deploy);
      const pi = registerInputs(word(EMPTY_ROOT), 0x77n);
      await expect(ks.register("0x", pi.slice(1)))
        .to.be.revertedWithCustomError(ks, "PublicInputCount")
        .withArgs(5, 6);
      for (let i = 0; i < pi.length; i++) {
        const aliased = [...pi];
        aliased[i] = word(BigInt(pi[i]) + BN254_FR);
        await expect(
          ks.register("0x", aliased),
          `register input [${i}]`,
        ).to.be.revertedWithCustomError(ks, "NonCanonicalField");
      }
      await ks.register("0x", pi);
    });
  });

  describe("rotate", function () {
    it("accepts a time within NOW_TOLERANCE either way and emits the new leaf's fields", async function () {
      const { ks, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.setNextBlockTimestamp(T0 + 100);
      await expect(
        ks.rotate(
          "0x",
          rotateInputs({
            chainId,
            now: T0 + 100 + TOL,
            oldRoot: word(0x77),
            newRoot: 0x78n,
          }),
        ),
      )
        .to.emit(ks, "LeafWritten")
        .withArgs(
          5,
          1,
          word(0xb1),
          3,
          word(0xb2),
          word(0xb3),
          word(0xb4),
          0xb5,
          word(0x78),
        );
      await time.setNextBlockTimestamp(T0 + 200);
      await ks.rotate(
        "0x",
        rotateInputs({
          chainId,
          now: T0 + 200 - TOL,
          oldRoot: word(0x78),
          newRoot: 0x79n,
        }),
      );
      expect(await ks.currentRoot()).to.equal(word(0x79));
    });

    it("rejects a time beyond NOW_TOLERANCE either way", async function () {
      const { ks, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      for (const [ts, now] of [
        [T0 + 100, T0 + 100 + TOL + 1],
        [T0 + 200, T0 + 200 - TOL - 1],
      ]) {
        await time.setNextBlockTimestamp(ts);
        await expect(
          ks.rotate(
            "0x",
            rotateInputs({ chainId, now, oldRoot: word(0x77), newRoot: 0x78n }),
          ),
        )
          .to.be.revertedWithCustomError(ks, "ProofTimeOutOfRange")
          .withArgs(now, ts);
      }
    });

    it("rejects a proof for another chain", async function () {
      const { ks, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.setNextBlockTimestamp(T0 + 1);
      await expect(
        ks.rotate(
          "0x",
          rotateInputs({
            chainId: chainId + 1n,
            now: T0 + 1,
            oldRoot: word(0x77),
            newRoot: 0x78n,
          }),
        ),
      )
        .to.be.revertedWithCustomError(ks, "WrongChain")
        .withArgs(chainId + 1n, chainId);
    });

    it("rejects a stale root, a refused proof and a wrong input count", async function () {
      const { ks, rotV, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.setNextBlockTimestamp(T0 + 1);
      await expect(
        ks.rotate(
          "0x",
          rotateInputs({
            chainId,
            now: T0 + 1,
            oldRoot: word(EMPTY_ROOT),
            newRoot: 0x78n,
          }),
        ),
      ).to.be.revertedWithCustomError(ks, "StaleKeystoreRoot");
      await rotV.setAccept(false);
      await time.setNextBlockTimestamp(T0 + 5);
      await expect(
        ks.rotate(
          "0x",
          rotateInputs({
            chainId,
            now: T0 + 5,
            oldRoot: word(0x77),
            newRoot: 0x78n,
          }),
        ),
      ).to.be.revertedWithCustomError(ks, "InvalidProof");
      await expect(ks.rotate("0x", registerInputs(word(0x77), 0x78n)))
        .to.be.revertedWithCustomError(ks, "PublicInputCount")
        .withArgs(6, 12);
    });

    it("rejects every rotate input aliased by the field modulus", async function () {
      const { ks, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.setNextBlockTimestamp(T0 + 100);
      const pi = rotateInputs({
        chainId,
        now: T0 + 100,
        oldRoot: word(0x77),
        newRoot: 0x78n,
      });
      for (let i = 0; i < pi.length; i++) {
        const aliased = [...pi];
        aliased[i] = word(BigInt(pi[i]) + BN254_FR);
        await expect(
          ks.rotate("0x", aliased),
          `rotate input [${i}]`,
        ).to.be.revertedWithCustomError(ks, "NonCanonicalField");
      }
      await ks.rotate("0x", pi);
      expect(await ks.currentRoot()).to.equal(word(0x78));
    });
  });

  describe("recency window", function () {
    it("keeps the current root forever and a superseded root for less than the window", async function () {
      const { ks } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await registerAt(ks, T0 + 10, 0x78n);
      await time.increaseTo(T0 + 10 + WINDOW - 1);
      expect(await ks.isRecentRoot(word(0x77))).to.equal(true);
      await time.increaseTo(T0 + 10 + WINDOW);
      expect(await ks.isRecentRoot(word(0x77))).to.equal(false);
      expect(await ks.isRecentRoot(word(0x78))).to.equal(true);
      expect(await ks.isRecentRoot(word(0x1234))).to.equal(false);
      await time.increase(10 * 365 * 86400);
      expect(await ks.isRecentRoot(word(0x78))).to.equal(true);
    });

    it("accepts a spend time from the window behind the block to NOW_TOLERANCE ahead", async function () {
      const { ks } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.increaseTo(T0 + 1000);
      const ts = T0 + 1000;
      await ks.requireSpendable(word(0x77), ts - WINDOW);
      await ks.requireSpendable(word(0x77), ts + TOL);
      await expect(ks.requireSpendable(word(0x77), ts - WINDOW - 1))
        .to.be.revertedWithCustomError(ks, "ProofTimeOutOfRange")
        .withArgs(ts - WINDOW - 1, ts);
      await expect(
        ks.requireSpendable(word(0x77), ts + TOL + 1),
      ).to.be.revertedWithCustomError(ks, "ProofTimeOutOfRange");
      await expect(ks.requireSpendable(word(0x1234), ts))
        .to.be.revertedWithCustomError(ks, "KeystoreRootNotRecent")
        .withArgs(word(0x1234));
      await expect(
        ks.requireSpendable(word(0x77), BN254_FR - 1n),
      ).to.be.revertedWithCustomError(ks, "ProofTimeOutOfRange");
    });

    it("accepts a superseded root only for proof times up to NOW_TOLERANCE past its supersession", async function () {
      const { ks } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await registerAt(ks, T0 + 10, 0x78n);
      await time.increaseTo(T0 + 10 + 2 * TOL);
      await ks.requireSpendable(word(0x77), T0);
      await ks.requireSpendable(word(0x77), T0 + 10 + TOL);
      await expect(ks.requireSpendable(word(0x77), T0 + 10 + TOL + 1))
        .to.be.revertedWithCustomError(ks, "ProofAfterRootSuperseded")
        .withArgs(word(0x77), T0 + 10 + TOL + 1, T0 + 10);
      await ks.requireSpendable(word(0x78), T0 + 10 + 2 * TOL);
    });

    it("keeps a recovery cancelled late in its delay from ever spending against the pre-cancel root", async function () {
      const { ks, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      const recoverAt = T0 + 100;
      const eta = recoverAt + Number(ROTATION_DELAY);
      await time.setNextBlockTimestamp(recoverAt);
      await ks.rotate(
        "0x",
        rotateInputs({
          chainId,
          now: recoverAt,
          oldRoot: word(0x77),
          newRoot: 0x78n,
          op: 1,
        }),
      );
      const cancelAt = eta - 3600;
      await time.setNextBlockTimestamp(cancelAt);
      await ks.rotate(
        "0x",
        rotateInputs({
          chainId,
          now: cancelAt,
          oldRoot: word(0x78),
          newRoot: 0x79n,
          op: 2,
        }),
      );
      expect(await ks.supersededAt(word(0x78))).to.equal(cancelAt);

      await time.increaseTo(eta - 600);
      expect(await ks.isRecentRoot(word(0x78))).to.equal(true);
      await ks.requireSpendable(word(0x78), cancelAt - 1);
      await expect(ks.requireSpendable(word(0x78), eta))
        .to.be.revertedWithCustomError(ks, "ProofAfterRootSuperseded")
        .withArgs(word(0x78), eta, cancelAt);

      await time.increaseTo(eta + 1800);
      expect(await ks.isRecentRoot(word(0x78))).to.equal(true);
      await expect(ks.requireSpendable(word(0x78), eta + 1800))
        .to.be.revertedWithCustomError(ks, "ProofAfterRootSuperseded")
        .withArgs(word(0x78), eta + 1800, cancelAt);
    });

    it("never refuses a spend against the current root, however long the keystore sits idle", async function () {
      const { ks } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.increase(20 * 365 * 86400);
      const ts = await time.latest();
      await ks.requireSpendable(word(0x77), ts);
      await ks.requireSpendable(word(0x77), ts - WINDOW);
    });

    it("prices the spend-side check as one cold external call", async function () {
      const { ks } = await loadFixture(deploy);
      const probe = await (
        await ethers.getContractFactory("KeystoreSpendProbe")
      ).deploy();
      await registerAt(ks, T0, 0x77n);
      await registerAt(ks, T0 + 10, 0x78n);
      const ts = T0 + 20;
      await time.increaseTo(ts);
      const current = await probe.measure(
        await ks.getAddress(),
        word(0x78),
        ts,
      );
      const superseded = await probe.measure(
        await ks.getAddress(),
        word(0x77),
        ts,
      );
      console.log(
        `      keystore requireSpendable gas: current root ${current}, superseded root ${superseded}`,
      );
      expect(current).to.be.lessThan(superseded);
      expect(current, "current-root check gas ceiling").to.be.lessThan(6_000n);
      expect(superseded, "superseded-root check gas ceiling").to.be.lessThan(
        8_500n,
      );
    });
  });

  // Every spend proof, key-owned or account-owned, carries ks_root and its time word, and the pool checks both here,
  // so a proof lives W = 6 h from its time word whatever root it used.
  describe("proof life", function () {
    it("a proof against the current root stays valid for W from its time, however old the root", async function () {
      const { ks } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.increase(365 * 86400);
      const proofNow = await time.latest();
      await ks.requireSpendable(word(0x77), proofNow);
      await time.increaseTo(proofNow + WINDOW);
      await ks.requireSpendable(word(0x77), proofNow);
      await time.increaseTo(proofNow + WINDOW + 1);
      await expect(ks.requireSpendable(word(0x77), proofNow))
        .to.be.revertedWithCustomError(ks, "ProofTimeOutOfRange")
        .withArgs(proofNow, proofNow + WINDOW + 1);
      expect(await ks.currentRoot()).to.equal(word(0x77));
    });

    it("a superseded root expires W after it is superseded", async function () {
      const { ks } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      const proofNow = T0 + 50;
      await registerAt(ks, T0 + 100, 0x78n);
      await time.increaseTo(T0 + 100 + WINDOW - 1);
      await ks.requireSpendable(word(0x77), T0 + 100);
      await time.increaseTo(T0 + 100 + WINDOW);
      await expect(ks.requireSpendable(word(0x77), T0 + 100))
        .to.be.revertedWithCustomError(ks, "KeystoreRootNotRecent")
        .withArgs(word(0x77));
      await expect(
        ks.requireSpendable(word(0x77), proofNow),
      ).to.be.revertedWithCustomError(ks, "ProofTimeOutOfRange");
    });

    it("the head root an exit reads stays spendable while a mutation races it", async function () {
      const { ks, chainId } = await loadFixture(deploy);
      await registerAt(ks, T0, 0x77n);
      await time.increaseTo(T0 + 3 * 86400);
      const head = await ks.currentRoot();
      const proofNow = await time.latest();
      await ks.requireSpendable(head, proofNow);
      // A mutation lands between proving and inclusion: the head the exit read stays valid for its proof.
      await time.setNextBlockTimestamp(proofNow + 60);
      await ks.rotate(
        "0x",
        rotateInputs({
          chainId,
          now: proofNow + 60,
          oldRoot: head,
          newRoot: 0x78n,
        }),
      );
      await time.increaseTo(proofNow + WINDOW - 1);
      await ks.requireSpendable(head, proofNow);
      // A root the chain has not written yet is never accepted, so no exit can depend on one.
      await expect(ks.requireSpendable(word(0x79), proofNow))
        .to.be.revertedWithCustomError(ks, "KeystoreRootNotRecent")
        .withArgs(word(0x79));
      expect(await ks.isRecentRoot(await ks.currentRoot())).to.equal(true);
    });
  });
});
