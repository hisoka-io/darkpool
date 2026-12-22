import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  KEY_5G,
  KEY_7G,
  KEY_IDENTITY,
  KEY_MIXED_ORDER,
  keyProof,
} from "../helpers/complianceKey";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { FR } from "../helpers/statement";
import { deployPairPool } from "../kage/pairFixtures";
import proofs from "./fixtures/compliance_key_proofs.json";

// Jubjub, -x^2 + y^2 = 1 + d*x^2*y^2 in Edwards form over the BLS12-381 scalar field, has cofactor 8, so the pool
// checks a compliance key twice: on the curve and canonical by its own arithmetic, then of prime order by a proof.

/** Off the curve, or a coordinate lifted by r that would alias 5*G above the field. */
const OFF_CURVE: readonly (readonly [string, bigint, bigint])[] = [
  ["(1, 2), off the curve", 1n, 2n],
  ["(0, 0)", 0n, 0n],
  ["5*G with its coordinates swapped", KEY_5G[1], KEY_5G[0]],
  ["5*G with y + r", KEY_5G[0], KEY_5G[1] + FR],
  ["5*G with x + r", KEY_5G[0] + FR, KEY_5G[1]],
];

/** On the curve and no key: only the proof can refuse them. */
const NOT_PRIME_ORDER = [
  ["the identity", KEY_IDENTITY],
  ["7*G plus a point of order 8", KEY_MIXED_ORDER],
] as const;

describe("Jubjub point checks on the compliance key", function () {
  it("rotateComplianceKey accepts a prime-order point", async function () {
    const { darkPool, upgrader } = await loadFixture(deployStubbedPool);
    await darkPool
      .connect(upgrader)
      .rotateComplianceKey(KEY_5G[0], KEY_5G[1], keyProof(KEY_5G));
    expect(await darkPool.complianceKey()).to.deep.equal([...KEY_5G, 2n]);
  });

  for (const [label, x, y] of OFF_CURVE) {
    it(`rotateComplianceKey rejects ${label}, with a proof its verifier takes`, async function () {
      const { darkPool, upgrader } = await loadFixture(deployStubbedPool);
      await expect(
        darkPool.connect(upgrader).rotateComplianceKey(x, y, keyProof([x, y])),
      ).to.be.revertedWithCustomError(darkPool, "InvalidComplianceKeyPoint");
    });
  }

  for (const [label, key] of NOT_PRIME_ORDER) {
    it(`${label} passes the curve check and is refused by the real key verifier under every proof held`, async function () {
      const keyVerifier = await (
        await ethers.getContractFactory("ComplianceKeyTestVerifier")
      ).deploy();
      const { darkPool, upgrader } = await deployPairPool({
        complianceKey: KEY_7G,
        keyVerifier: await keyVerifier.getAddress(),
        keyProof: proofs.keys.key7.proof,
      });
      for (const { proof } of Object.values(proofs.keys))
        await expect(
          darkPool.connect(upgrader).rotateComplianceKey(key[0], key[1], proof),
        ).to.be.revertedWithCustomError(darkPool, "InvalidComplianceKeyProof");
      expect((await darkPool.complianceKey()).version).to.equal(1n);
    });
  }
});
