import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type {
  ActionBatcher,
  IDarkPoolPairSettlement,
  VerifierRegistry,
} from "../../typechain-types";
import {
  NO_BOUND,
  PAIR_LAYOUT,
  SIDE,
  SIDE_WORDS,
  b32,
  deployPairController,
  deployPairPool,
  type SidePair,
} from "./pairFixtures";
import { keyGate, keyGateEntry } from "../helpers/complianceKey";
import proofs from "./fixtures/kage_side_proofs.json";

const PROOF_SYSTEM = ethers.id("groth16-bls12-381");

// The pair rules on real Groth16 proofs of the kage_side circuit, checked by the generated verifier
// (contracts/verifiers/KageSideVerifier.sol). `taker` and `maker` are the two sides of one swap built by the model:
// one compliance key, one salt, crossed assets and amounts, the maker naming the taker's nullifier. `other` is a side
// of another swap. Their notes sit in the model's own tree, so a settlement is refused at this pool's root check;
// everything before it runs on the real statements.

const { taker, maker, other } = proofs.sides as Record<string, SidePair>;
const KEY: readonly [bigint, bigint] = [
  BigInt(taker.publicInputs[SIDE.keyX]),
  BigInt(taker.publicInputs[SIDE.keyY]),
];

async function deployFixture() {
  const [, , , , , guardian, council] = await ethers.getSigners();
  const verifier = await (
    await ethers.getContractFactory("KageSideVerifier")
  ).deploy();
  const governor = (await (
    await ethers.getContractFactory("ActionBatcher")
  ).deploy()) as unknown as ActionBatcher;
  const genesis: string[] = [];
  for (let c = 0; c < 6; c++)
    genesis.push(
      await (
        await (await ethers.getContractFactory("StubVerifier")).deploy()
      ).getAddress(),
    );
  const [keyVerifier, keyVerifierProof] = await keyGate(KEY);
  const registry = (await (
    await ethers.getContractFactory("VerifierRegistry")
  ).deploy(
    await governor.getAddress(),
    0,
    guardian.address,
    council.address,
    await (
      await (await ethers.getContractFactory("RevertingVerifier")).deploy()
    ).getAddress(),
    [
      ...genesis.map((v, circuitId) => ({
        verifier: v,
        circuitId,
        statementVersion: 1,
        proofSystem: PROOF_SYSTEM,
        keyHash: ethers.id(`key ${circuitId}`),
        kindMask: 0,
      })),
      keyGateEntry(keyVerifier, PROOF_SYSTEM),
    ],
  )) as unknown as VerifierRegistry;
  const pool = await deployPairPool({
    complianceKey: KEY,
    registry: await registry.getAddress(),
    hardPauser: council.address,
    circuitVerifiers: genesis,
    keyVerifier,
    keyProof: keyVerifierProof,
  });
  await registry.bindPool(await pool.darkPool.getAddress());
  const controller = await deployPairController(pool.darkPool);
  const check = (await ethers.getContractAt(
    "IDarkPoolPairSettlement",
    await pool.darkPool.getAddress(),
  )) as unknown as IDarkPoolPairSettlement;
  return {
    ...pool,
    verifier,
    address: await verifier.getAddress(),
    governor,
    registry,
    controller,
    check,
  };
}

describe("Pair settlement rules, real side proofs", function () {
  it("the three statements have the side layout, and the pair is one swap", function () {
    for (const s of [taker, maker, other])
      expect(s.publicInputs).to.have.length(SIDE_WORDS);
    expect(taker.publicInputs[SIDE.give]).to.equal(
      maker.publicInputs[SIDE.want],
    );
    expect(maker.publicInputs[SIDE.give]).to.equal(
      taker.publicInputs[SIDE.want],
    );
    expect(maker.publicInputs[SIDE.partner]).to.equal(
      taker.publicInputs[SIDE.nullifier],
    );
    expect(BigInt(taker.publicInputs[SIDE.partner])).to.equal(0n);
  });

  it("each side verifies alone on the verifier, which is why a pair verifier is never asked about one proof", async function () {
    const f = await loadFixture(deployFixture);
    for (const s of [taker, maker, other])
      expect(await f.verifier.verify(s.proof, s.publicInputs)).to.equal(true);
    const moved = [...taker.publicInputs];
    moved[SIDE.want] = maker.publicInputs[SIDE.want];
    expect(await f.verifier.verify(taker.proof, moved)).to.equal(false);
    expect(await f.verifier.verify(maker.proof, taker.publicInputs)).to.equal(
      false,
    );
  });

  it("the pool's pair check takes the pair in either order and refuses a side twice, another swap's side and a changed word", async function () {
    const f = await loadFixture(deployFixture);
    await f.check.checkPair(f.address, taker, maker);
    await f.check.checkPair(f.address, maker, taker);
    await expect(
      f.check.checkPair(f.address, taker, taker),
    ).to.be.revertedWithCustomError(f.darkPool, "PairNullifierRepeated");
    await expect(
      f.check.checkPair(f.address, taker, other),
    ).to.be.revertedWithCustomError(f.darkPool, "PairLegMismatch");
    await expect(
      f.check.checkPair(f.address, other, maker),
    ).to.be.revertedWithCustomError(f.darkPool, "PairLegMismatch");
    for (const at of [
      SIDE.bound,
      SIDE.feeCekWrap,
      SIDE.received,
      SIDE.fee + 6,
    ]) {
      const edited = [...maker.publicInputs];
      edited[at] = b32(BigInt(edited[at]) ^ 1n);
      await expect(
        f.check.checkPair(f.address, taker, {
          proof: maker.proof,
          publicInputs: edited,
        }),
        `word ${at}`,
      ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
    }
    const open = [...maker.publicInputs];
    open[SIDE.partner] = b32(0n);
    await expect(
      f.check.checkPair(f.address, taker, {
        proof: maker.proof,
        publicInputs: open,
      }),
    ).to.be.revertedWithCustomError(f.darkPool, "InvalidProof");
  });

  it("the registry admits the verifier with the three real sides, and refuses the same sides in a wrong role", async function () {
    const f = await loadFixture(deployFixture);
    const controller = await f.controller.getAddress();
    const register = (a: SidePair, b: SidePair, c: SidePair) =>
      f.governor.run(
        [f.registry.target as string],
        [
          f.registry.interface.encodeFunctionData("registerPairModule", [
            controller,
            f.address,
            NO_BOUND,
            NO_BOUND,
            a,
            b,
            c,
          ]),
        ],
      );
    await expect(register(taker, other, maker)).to.be.revertedWithCustomError(
      f.registry,
      "PairPreflightRejectedValid",
    );
    await expect(register(taker, maker, maker)).to.be.revertedWithCustomError(
      f.registry,
      "PairPreflightAcceptedUnequalLegs",
    );
    await expect(register(taker, maker, other))
      .to.emit(f.darkPool, "ModuleRegistered")
      .withArgs(controller, f.address, ...PAIR_LAYOUT, NO_BOUND, NO_BOUND);
  });

  it("registered on the pool, the real pair passes the pair rules and the key check and stops at the root this pool never saved; a lone side stops at the one-proof entry", async function () {
    const f = await loadFixture(deployFixture);
    const registryRole = await ethers.getImpersonatedSigner(
      await f.registry.getAddress(),
    );
    await ethers.provider.send("hardhat_setBalance", [
      registryRole.address,
      "0x56BC75E2D63100000",
    ]);
    await f.darkPool
      .connect(registryRole)
      .registerSettlementModule(
        await f.controller.getAddress(),
        f.address,
        ...PAIR_LAYOUT,
        NO_BOUND,
        NO_BOUND,
      );
    await expect(
      f.controller.settlePair(taker, maker),
    ).to.be.revertedWithCustomError(f.darkPool, "InvalidRoot");
    await expect(
      f.controller.settlePair(taker, other),
    ).to.be.revertedWithCustomError(f.darkPool, "PairLegMismatch");
    await expect(f.controller.settle(taker.proof, taker.publicInputs))
      .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
      .withArgs(f.address);
  });
});
