import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type {
  ActionBatcher,
  DarkPool,
  PairCheckPoolMock,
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
  freshWord,
  pairWords,
  proofOf,
  proven,
  sideWords,
  spendWords,
  type SidePair,
} from "./pairFixtures";
import { KEY_7G, keyGate, keyGateEntry } from "../helpers/complianceKey";

// The verifier registry's preflight of a pair verifier. A lone side proof verifies on the verifier itself, so the
// registry runs three valid side proofs through the pool's own pair check: a good pair must pass, one side standing
// for both must be refused as a repeated nullifier, and two sides of different swaps must be refused for their legs.
// The governor is a plain forwarder with no delay floor; the delay rules are in upgrade/RegistryModulesAndExits.

const PROOF_SYSTEM = ethers.id("groth16-bls12-381");
const selector = (signature: string) => ethers.id(signature).slice(0, 10);
const NULLIFIER_REPEATED = selector("PairNullifierRepeated(bytes32)");
const LEG_MISMATCH = selector("PairLegMismatch(bytes32,bytes32)");

async function deployRegistry(
  genesis: readonly string[],
  keyVerifier?: string,
) {
  const [deployer, , , , , guardian, council, outsider] =
    await ethers.getSigners();
  const governor = (await (
    await ethers.getContractFactory("ActionBatcher")
  ).deploy()) as unknown as ActionBatcher;
  const heldShut = await (
    await (await ethers.getContractFactory("RevertingVerifier")).deploy()
  ).getAddress();
  const registry = (await (
    await ethers.getContractFactory("VerifierRegistry")
  ).deploy(
    await governor.getAddress(),
    0,
    guardian.address,
    council.address,
    heldShut,
    [
      ...genesis.map((verifier, circuitId) => ({
        verifier,
        circuitId,
        statementVersion: 1,
        proofSystem: PROOF_SYSTEM,
        keyHash: ethers.id(`key ${circuitId}`),
        kindMask: 0,
      })),
      ...(keyVerifier === undefined
        ? []
        : [keyGateEntry(keyVerifier, PROOF_SYSTEM)]),
    ],
  )) as unknown as VerifierRegistry;
  return {
    deployer,
    guardian,
    council,
    outsider,
    governor,
    heldShut,
    registry,
  };
}

async function deployFixture() {
  const genesis: string[] = [];
  for (let c = 0; c < 6; c++)
    genesis.push(
      await (
        await (await ethers.getContractFactory("StubVerifier")).deploy()
      ).getAddress(),
    );
  const [keyVerifier, keyVerifierProof] = await keyGate(KEY_7G);
  const r = await deployRegistry(genesis, keyVerifier);
  const pool = await deployPairPool({
    registry: await r.registry.getAddress(),
    hardPauser: r.council.address,
    circuitVerifiers: genesis,
    keyVerifier,
    keyProof: keyVerifierProof,
  });
  await r.registry.bindPool(await pool.darkPool.getAddress());
  const controller = await deployPairController(pool.darkPool);
  return {
    ...pool,
    ...r,
    controller,
    verifier: await pool.hashVerifier.getAddress(),
  };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

const govern = (
  f: { governor: ActionBatcher; registry: VerifierRegistry },
  data: string,
) => f.governor.run([f.registry.target as string], [data]);

interface Sides {
  a: SidePair;
  b: SidePair;
  other: SidePair;
}

/** Two sides of one swap and one side of another, all valid alone. */
async function sides(pool: {
  darkPool: DarkPool;
  keystore: Fixture["keystore"];
}): Promise<Sides> {
  const w = await spendWords(pool as Fixture);
  const [a, b] = pairWords(w);
  const [other] = pairWords(w);
  return { a, b, other };
}

const registerPair = (
  f: { registry: VerifierRegistry },
  controller: string,
  verifier: string,
  s: Sides,
  bounds: readonly [bigint, bigint] = [NO_BOUND, NO_BOUND],
) =>
  f.registry.interface.encodeFunctionData("registerPairModule", [
    controller,
    verifier,
    ...bounds,
    s.a,
    s.b,
    s.other,
  ]);

describe("Verifier registry: a pair verifier is admitted only through the pool's pair check", function () {
  it("registers a pair module after a good pair passed, and the module then settles pairs", async function () {
    const f = await loadFixture(deployFixture);
    const controller = await f.controller.getAddress();
    const tx = govern(
      f,
      registerPair(f, controller, f.verifier, await sides(f), [300n, NO_BOUND]),
    );
    await expect(tx)
      .to.emit(f.registry, "SettlementModuleRegistered")
      .withArgs(controller, f.verifier)
      .and.to.emit(f.darkPool, "ModuleRegistered")
      .withArgs(controller, f.verifier, ...PAIR_LAYOUT, 300n, NO_BOUND);
    expect(await f.registry.settlementModuleOf(f.verifier)).to.equal(
      controller,
    );
    const [a, b] = pairWords(await spendWords(f));
    await expect(f.controller.settlePair(a, b)).to.emit(
      f.darkPool,
      "ModuleSettled",
    );
  });

  it("only the governor registers or replaces", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    const controller = await f.controller.getAddress();
    for (const caller of [f.deployer, f.guardian, f.council, f.outsider]) {
      await expect(
        f.registry
          .connect(caller)
          .registerPairModule(
            controller,
            f.verifier,
            NO_BOUND,
            NO_BOUND,
            s.a,
            s.b,
            s.other,
          ),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
      await expect(
        f.registry
          .connect(caller)
          .replacePairModuleVerifier(controller, f.verifier, s.a, s.b, s.other),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
    }
  });

  it("refuses a lone side given as the pair: the pool's check answers PairNullifierRepeated", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    await expect(
      govern(
        f,
        registerPair(f, await f.controller.getAddress(), f.verifier, {
          ...s,
          b: s.a,
        }),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "PairPreflightRejectedValid")
      .withArgs(f.verifier, NULLIFIER_REPEATED);
  });

  it("refuses two valid sides of different swaps given as the pair: PairLegMismatch", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    await expect(
      govern(
        f,
        registerPair(f, await f.controller.getAddress(), f.verifier, {
          a: s.a,
          b: s.other,
          other: s.b,
        }),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "PairPreflightRejectedValid")
      .withArgs(f.verifier, LEG_MISMATCH);
  });

  it("refuses a verifier whose legs sit at other words than the pool's: its good pair does not cross at [8] and [9]", async function () {
    const f = await loadFixture(deployFixture);
    const w = await spendWords(f);
    const shifted = (): [string[], string[]] => {
      const a = sideWords(w);
      const b = sideWords(w);
      b[SIDE.partner] = a[SIDE.want];
      b[SIDE.want] = a[SIDE.partner];
      return [a, b];
    };
    const [a, b] = shifted();
    const [other] = shifted();
    await expect(
      govern(
        f,
        registerPair(f, await f.controller.getAddress(), f.verifier, {
          a: proven(a),
          b: proven(b),
          other: proven(other),
        }),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "PairPreflightRejectedValid")
      .withArgs(f.verifier, LEG_MISMATCH);
  });

  it("refuses an `other` side that does pair with `a`, or that fails for another reason than its legs", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    const controller = await f.controller.getAddress();
    await expect(
      govern(f, registerPair(f, controller, f.verifier, { ...s, other: s.b })),
    )
      .to.be.revertedWithCustomError(
        f.registry,
        "PairPreflightAcceptedUnequalLegs",
      )
      .withArgs(f.verifier, "0x00000000");
    const sameNote = [...s.other.publicInputs];
    sameNote[SIDE.nullifier] = s.a.publicInputs[SIDE.nullifier];
    await expect(
      govern(
        f,
        registerPair(f, controller, f.verifier, {
          ...s,
          other: proven(sameNote),
        }),
      ),
    )
      .to.be.revertedWithCustomError(
        f.registry,
        "PairPreflightAcceptedUnequalLegs",
      )
      .withArgs(f.verifier, NULLIFIER_REPEATED);
  });

  it("every side must pass a circuit verifier's preflight alone: length, an accept-all verifier, the held-shut verifier", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    const controller = await f.controller.getAddress();
    const short = proven(s.other.publicInputs.slice(0, SIDE_WORDS - 1));
    for (const bad of [
      { ...s, a: short },
      { ...s, b: short },
      { ...s, other: short },
    ])
      await expect(govern(f, registerPair(f, controller, f.verifier, bad)))
        .to.be.revertedWithCustomError(
          f.registry,
          "ModuleStatementLengthMismatch",
        )
        .withArgs(SIDE_WORDS - 1, SIDE_WORDS);
    const acceptAll = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    await expect(govern(f, registerPair(f, controller, acceptAll, s)))
      .to.be.revertedWithCustomError(
        f.registry,
        "PreflightAcceptedTamperedStatement",
      )
      .withArgs(acceptAll);
    await expect(
      govern(f, registerPair(f, controller, f.heldShut, s)),
    ).to.be.revertedWithCustomError(
      f.registry,
      "HeldShutVerifierNotRegistrable",
    );
    const wrongProof = { ...s.b, proof: s.a.proof };
    await expect(
      govern(
        f,
        registerPair(f, controller, f.verifier, { ...s, b: wrongProof }),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "PreflightRejectedValid")
      .withArgs(f.verifier);
  });

  it("the one-proof registry calls refuse a pair layout, and the pair calls a one-proof module", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    const controller = await f.controller.getAddress();
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("registerSettlementModule", [
          controller,
          f.verifier,
          ...PAIR_LAYOUT,
          NO_BOUND,
          NO_BOUND,
          s.a.proof,
          s.a.publicInputs,
        ]),
      ),
    ).to.be.revertedWithCustomError(f.registry, "PairModuleNeedsPairPreflight");
    await govern(f, registerPair(f, controller, f.verifier, s));
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData(
          "replaceSettlementModuleVerifier",
          [controller, f.verifier, s.a.proof, s.a.publicInputs],
        ),
      ),
    ).to.be.revertedWithCustomError(f.registry, "PairModuleNeedsPairPreflight");

    const oneProof = await deployPairController(f.darkPool);
    const plain = await (
      await (
        await ethers.getContractFactory("PinnedProofVerifier")
      ).deploy(
        ethers.keccak256(s.a.proof),
        proofOf(s.a.publicInputs.slice(0, 15)),
      )
    ).getAddress();
    await govern(
      f,
      f.registry.interface.encodeFunctionData("registerSettlementModule", [
        await oneProof.getAddress(),
        plain,
        1,
        1,
        0,
        NO_BOUND,
        NO_BOUND,
        s.a.proof,
        s.a.publicInputs.slice(0, 15),
      ]),
    );
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("replacePairModuleVerifier", [
          await oneProof.getAddress(),
          f.verifier,
          s.a,
          s.b,
          s.other,
        ]),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "NotPairModule")
      .withArgs(await oneProof.getAddress());
  });

  it("a one-proof module on a copy of the pair verifier's code passes the registry's own preflight and is refused by the pool", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    await govern(
      f,
      registerPair(f, await f.controller.getAddress(), f.verifier, s),
    );
    const copy = await (
      await (await ethers.getContractFactory("StatementHashVerifier")).deploy()
    ).getAddress();
    const oneProof = await deployPairController(f.darkPool);
    const statement = Array.from({ length: 15 }, () => b32(freshWord()));
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("registerSettlementModule", [
          await oneProof.getAddress(),
          copy,
          1,
          1,
          0,
          NO_BOUND,
          NO_BOUND,
          proofOf(statement),
          statement,
        ]),
      ),
    )
      .to.be.revertedWithCustomError(f.darkPool, "PairVerifierAlone")
      .withArgs(copy);
  });

  describe("a verifier with the code of a circuit entry", function () {
    const WITHDRAW = 1;
    const WITHDRAW_WORDS = 18;

    /** A standby withdraw entry on its own copy of the pair verifier's code. */
    async function registerStandby(f: Fixture): Promise<string> {
      const standby = await (
        await (
          await ethers.getContractFactory("StatementHashVerifier")
        ).deploy()
      ).getAddress();
      const statement = Array.from({ length: WITHDRAW_WORDS }, () =>
        b32(freshWord()),
      );
      await govern(
        f,
        f.registry.interface.encodeFunctionData("register", [
          {
            verifier: standby,
            circuitId: WITHDRAW,
            statementVersion: 1,
            proofSystem: PROOF_SYSTEM,
            keyHash: ethers.id("standby"),
            kindMask: 0,
          },
          proofOf(statement),
          statement,
        ]),
      );
      return standby;
    }

    it("is refused to a new pair module while the entry stands by and after it left its slot, and the entry goes live", async function () {
      const f = await loadFixture(deployFixture);
      const s = await sides(f);
      const controller = await f.controller.getAddress();
      const live = await f.darkPool.verifier(WITHDRAW);
      const standby = await registerStandby(f);
      const refused = async (): Promise<void> => {
        await expect(govern(f, registerPair(f, controller, f.verifier, s)))
          .to.be.revertedWithCustomError(f.registry, "AlreadyRegistered")
          .withArgs(f.verifier);
      };
      await refused();
      for (const next of [standby, live]) {
        await govern(
          f,
          f.registry.interface.encodeFunctionData("activate", [next]),
        );
        expect(await f.darkPool.verifier(WITHDRAW)).to.equal(next);
        await refused();
      }
    });

    it("is refused as a pair module's replacement", async function () {
      const f = await loadFixture(deployFixture);
      const s = await sides(f);
      const controller = await f.controller.getAddress();
      await govern(f, registerPair(f, controller, f.verifier, s));
      await registerStandby(f);
      const next = await (
        await (
          await ethers.getContractFactory("StatementHashVerifier")
        ).deploy()
      ).getAddress();
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("replacePairModuleVerifier", [
            controller,
            next,
            s.a,
            s.b,
            s.other,
          ]),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "AlreadyRegistered")
        .withArgs(next);
    });
  });

  it("replaces a pair module's verifier only through the pair preflight; the old verifier is released here and stays refused alone on the pool", async function () {
    const f = await loadFixture(deployFixture);
    const s = await sides(f);
    const controller = await f.controller.getAddress();
    await govern(f, registerPair(f, controller, f.verifier, s));
    const next = await (
      await (await ethers.getContractFactory("StatementHashVerifier")).deploy()
    ).getAddress();
    const replace = (v: string, with_: Sides) =>
      f.registry.interface.encodeFunctionData("replacePairModuleVerifier", [
        controller,
        v,
        with_.a,
        with_.b,
        with_.other,
      ]);
    await expect(govern(f, replace(next, { ...s, b: s.a })))
      .to.be.revertedWithCustomError(f.registry, "PairPreflightRejectedValid")
      .withArgs(next, NULLIFIER_REPEATED);
    await expect(govern(f, replace(next, s)))
      .to.emit(f.registry, "SettlementModuleVerifierReplaced")
      .withArgs(controller, next)
      .and.to.emit(f.darkPool, "ModuleVerifierUpdated")
      .withArgs(controller, next);
    expect((await f.darkPool.settlementModule(controller)).verifier).to.equal(
      next,
    );
    expect(await f.registry.settlementModuleOf(next)).to.equal(controller);
    expect(await f.registry.settlementModuleOf(f.verifier)).to.equal(
      ethers.ZeroAddress,
    );
    const second = await deployPairController(f.darkPool);
    await expect(govern(f, registerPair(f, await second.getAddress(), next, s)))
      .to.be.revertedWithCustomError(f.registry, "ModuleVerifierTaken")
      .withArgs(next, controller);
  });

  describe("against a pool whose pair check is wrong", function () {
    async function mockFixture() {
      const r = await deployRegistry([]);
      const pool = (await (
        await ethers.getContractFactory("PairCheckPoolMock")
      ).deploy(r.council.address)) as unknown as PairCheckPoolMock;
      await r.registry.bindPool(await pool.getAddress());
      const real = await deployPairPool();
      const verifier = await real.hashVerifier.getAddress();
      return { ...r, pool, verifier, s: await sides(real), real };
    }

    it("a check that accepts a side standing for both sides fails the preflight", async function () {
      const f = await loadFixture(mockFixture);
      await expect(
        govern(f, registerPair(f, f.outsider.address, f.verifier, f.s)),
      )
        .to.be.revertedWithCustomError(
          f.registry,
          "PairPreflightAcceptedLoneSide",
        )
        .withArgs(f.verifier, "0x00000000");
    });

    it("a revert that carries no error is not the refusal looked for", async function () {
      const f = await loadFixture(mockFixture);
      await f.pool.setMode(await f.pool.REVERT_EMPTY());
      await expect(
        govern(f, registerPair(f, f.outsider.address, f.verifier, f.s)),
      )
        .to.be.revertedWithCustomError(
          f.registry,
          "PairPreflightAcceptedLoneSide",
        )
        .withArgs(f.verifier, "0xffffffff");
    });

    it("a check that refuses a repeated side and accepts unequal legs fails the preflight", async function () {
      const f = await loadFixture(mockFixture);
      await f.pool.setMode(await f.pool.REFUSE_REPEATED());
      await expect(
        govern(f, registerPair(f, f.outsider.address, f.verifier, f.s)),
      )
        .to.be.revertedWithCustomError(
          f.registry,
          "PairPreflightAcceptedUnequalLegs",
        )
        .withArgs(f.verifier, "0x00000000");
    });
  });
});
