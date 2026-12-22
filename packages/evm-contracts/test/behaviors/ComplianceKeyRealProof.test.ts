import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  KEY_11G,
  KEY_5G,
  KEY_7G,
  KEY_MIXED_ORDER,
  b32,
  deployPairPool,
} from "../kage/pairFixtures";
import proofs from "./fixtures/compliance_key_proofs.json";

// The compliance key gate with real Groth16 proofs of the compliance_key circuit under the test ceremony key
// (contracts/test/ComplianceKeyTestVerifier.sol, generated with its proofs from the key packages/circuits-circom
// scripts/setup.mjs makes). The keys are 7*G, 5*G and 11*G; the circuit has no witness for a point
// outside the prime-order subgroup, so no proof of one exists to try.

const real = {
  key7: { point: KEY_7G, ...proofs.keys.key7 },
  key5: { point: KEY_5G, ...proofs.keys.key5 },
  key11: { point: KEY_11G, ...proofs.keys.key11 },
};
const statement = (key: readonly [bigint, bigint]) => [
  b32(key[0]),
  b32(key[1]),
];

async function deployVerifier() {
  const verifier = await (
    await ethers.getContractFactory("ComplianceKeyTestVerifier")
  ).deploy();
  return { verifier, address: await verifier.getAddress() };
}

async function deployFixture() {
  const { verifier, address } = await deployVerifier();
  const pool = await deployPairPool({
    complianceKey: KEY_7G,
    keyVerifier: address,
    keyProof: real.key7.proof,
  });
  return { ...pool, verifier };
}

describe("Compliance key validity proof, real proofs", function () {
  it("the fixture's keys are the test keys, word for word", function () {
    for (const k of Object.values(real))
      expect([BigInt(k.x), BigInt(k.y)]).to.deep.equal([...k.point]);
  });

  it("the verifier accepts each key's proof for its own two words and nothing else", async function () {
    const { verifier } = await loadFixture(deployVerifier);
    for (const k of Object.values(real)) {
      expect(await verifier.verify(k.proof, statement(k.point))).to.equal(true);
      expect(
        await verifier.verify(k.proof, [...statement(k.point)].reverse()),
      ).to.equal(false);
      const flipped = ethers.getBytes(k.proof);
      flipped[100] ^= 1;
      expect(await verifier.verify(flipped, statement(k.point))).to.equal(
        false,
      );
    }
    expect(await verifier.verify(real.key5.proof, statement(KEY_7G))).to.equal(
      false,
    );
    expect(
      await verifier.verify(real.key7.proof, statement(KEY_MIXED_ORDER)),
    ).to.equal(false);
  });

  it("the pool initializes with a real proof of its key and refuses another key's proof", async function () {
    const f = await loadFixture(deployFixture);
    expect(await f.darkPool.complianceKey()).to.deep.equal([
      KEY_7G[0],
      KEY_7G[1],
      1n,
    ]);
    const pool = await ethers.getContractFactory("DarkPool", {
      libraries: f.libraries,
    });
    await expect(
      deployPairPool({
        complianceKey: KEY_7G,
        keyVerifier: await f.verifier.getAddress(),
        keyProof: real.key5.proof,
      }),
    ).to.be.revertedWithCustomError(pool, "InvalidComplianceKeyProof");
  });

  it("rotates with a real proof of the new key, and refuses every proof held for a key it does not prove", async function () {
    const f = await loadFixture(deployFixture);
    const rotate = (key: readonly [bigint, bigint], proof: string) =>
      f.darkPool.connect(f.upgrader).rotateComplianceKey(key[0], key[1], proof);
    for (const proof of [real.key7.proof, real.key11.proof, "0x"])
      await expect(rotate(KEY_5G, proof)).to.be.revertedWithCustomError(
        f.darkPool,
        "InvalidComplianceKeyProof",
      );
    for (const k of Object.values(real))
      await expect(
        rotate(KEY_MIXED_ORDER, k.proof),
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidComplianceKeyProof");
    await expect(rotate(KEY_5G, real.key5.proof))
      .to.emit(f.darkPool, "ComplianceKeyRotated")
      .withArgs(1n, 2n, KEY_5G[0], KEY_5G[1]);
  });
});
