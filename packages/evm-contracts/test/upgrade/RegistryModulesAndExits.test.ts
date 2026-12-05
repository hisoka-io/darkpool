import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import {
  impersonateAccount,
  loadFixture,
  setBalance,
  time,
} from "@nomicfoundation/hardhat-network-helpers";
import type {
  DarkPool,
  TimelockController,
  VerifierRegistry,
} from "../../typechain-types";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import { KEYSTORE_WINDOW, b32 } from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const DELAY = 3600;
const POST_FREEZE_MIN_DELAY = 30 * 24 * 3600;
const WITHDRAW = 1;
const CIRCUIT_COUNT = 5;
const PROOF_SYSTEM = ethers.id("test proof system");
// Kage's module layout: two nullifiers, four outputs, no extra words.
const MODULE = { nullifiers: 2, outputs: 4, extras: 0 };
const MODULE_LENGTH =
  4 + MODULE.nullifiers + 7 * MODULE.outputs + MODULE.extras;

interface ProofPair {
  proof: string;
  statement: string[];
}

function pair(seed: number, length: number): ProofPair {
  return {
    proof: ethers.hexlify(ethers.toUtf8Bytes(`proof ${seed}`.padEnd(64, "."))),
    statement: Array.from({ length }, (_, i) =>
      b32(BigInt(seed * 1000 + i + 1)),
    ),
  };
}

async function deployPinned(p: ProofPair): Promise<string> {
  const v = await (
    await ethers.getContractFactory("PinnedProofVerifier")
  ).deploy(
    ethers.keccak256(p.proof),
    ethers.keccak256(ethers.concat(p.statement)),
  );
  return v.getAddress();
}

async function deployFixture() {
  const [deployer, gov, guardian, council, outsider] =
    await ethers.getSigners();
  const genesis: string[] = [];
  for (let c = 0; c < CIRCUIT_COUNT; c++)
    genesis.push(await deployPinned(pair(c + 1, 3)));
  const heldShut = await (
    await (await ethers.getContractFactory("RevertingVerifier")).deploy()
  ).getAddress();
  const timelock = (await (
    await ethers.getContractFactory("TimelockController")
  ).deploy(
    DELAY,
    [gov.address],
    [gov.address],
    ethers.ZeroAddress,
  )) as unknown as TimelockController;
  const timelockAddr = await timelock.getAddress();
  const registry = (await (
    await ethers.getContractFactory("VerifierRegistry")
  ).deploy(
    timelockAddr,
    DELAY,
    guardian.address,
    council.address,
    heldShut,
    genesis.map((verifier, circuitId) => ({
      verifier,
      circuitId,
      statementVersion: 1,
      proofSystem: PROOF_SYSTEM,
      keyHash: ethers.id(`key ${circuitId}`),
    })),
  )) as unknown as VerifierRegistry;
  const stub = await (
    await (await ethers.getContractFactory("StubVerifier")).deploy()
  ).getAddress();
  const keystore = await (
    await ethers.getContractFactory("Keystore")
  ).deploy(stub, stub, KEYSTORE_WINDOW);
  const poseidon = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  const pool = (await upgrades.deployProxy(
    await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
    }),
    [
      [
        ...genesis,
        await keystore.getAddress(),
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        timelockAddr,
        guardian.address,
        timelockAddr,
        await registry.getAddress(),
        council.address,
      ],
    ],
    {
      kind: "uups",
      initializer: "initialize",
      unsafeAllow: ["external-library-linking"],
    },
  )) as unknown as DarkPool;
  await registry.bindPool(await pool.getAddress());
  const controller = await (
    await ethers.getContractFactory("SettlementControllerHarness")
  ).deploy(await pool.getAddress());
  return {
    deployer,
    gov,
    guardian,
    council,
    outsider,
    timelock,
    timelockAddr,
    registry,
    pool,
    genesis,
    stub,
    controller: await controller.getAddress(),
  };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

async function scheduleOn(
  f: Fixture,
  target: string,
  data: string,
  delay: number,
) {
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await f.timelock
    .connect(f.gov)
    .schedule(target, 0, data, ethers.ZeroHash, salt, delay);
  await time.increase(delay);
  return f.timelock
    .connect(f.gov)
    .execute(target, 0, data, ethers.ZeroHash, salt);
}

async function govern(f: Fixture, data: string, delay = DELAY) {
  return scheduleOn(f, await f.registry.getAddress(), data, delay);
}

function registerModuleCall(f: Fixture, verifier: string, p: ProofPair) {
  return f.registry.interface.encodeFunctionData("registerSettlementModule", [
    f.controller,
    verifier,
    MODULE.nullifiers,
    MODULE.outputs,
    MODULE.extras,
    300,
    0xffffffff,
    p.proof,
    p.statement,
  ]);
}

async function freezeKernel(f: Fixture) {
  const [, , , kernelSunsetAt] = await f.pool.exitState();
  await time.increaseTo(kernelSunsetAt);
  await scheduleOn(
    f,
    await f.pool.getAddress(),
    f.pool.interface.encodeFunctionData("freezeKernel"),
    DELAY,
  );
  const [, , , , frozen] = await f.pool.exitState();
  expect(frozen).to.equal(true);
}

async function raiseDelay(f: Fixture, delay: number) {
  await scheduleOn(
    f,
    f.timelockAddr,
    f.timelock.interface.encodeFunctionData("updateDelay", [delay]),
    DELAY,
  );
}

describe("Verifier registry: exits from one source, modules under the delay floors", function () {
  it("reads the exit set from the pool's own circuit ids: withdraw alone", async function () {
    const f = await loadFixture(deployFixture);
    expect(await f.registry.EXIT_CIRCUITS()).to.equal(1n << BigInt(WITHDRAW));
    for (let c = 0; c < CIRCUIT_COUNT; c++)
      expect(await f.registry.isExitCircuit(c), `circuit ${c}`).to.equal(
        c === WITHDRAW,
      );
    expect(await f.registry.CIRCUIT_COUNT()).to.equal(BigInt(CIRCUIT_COUNT));
  });

  it("the guardian cannot remove the live withdraw verifier, nor can the governor", async function () {
    const f = await loadFixture(deployFixture);
    const live = f.genesis[WITHDRAW];
    await expect(f.registry.connect(f.guardian).remove(live))
      .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
      .withArgs(WITHDRAW, live);
    await expect(
      govern(f, f.registry.interface.encodeFunctionData("remove", [live])),
    )
      .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
      .withArgs(WITHDRAW, live);
    expect(await f.pool.verifier(WITHDRAW)).to.equal(live);
    expect(await f.registry.liveVerifier(WITHDRAW)).to.equal(live);

    // A non-exit circuit's live verifier is the guardian's to remove: the slot is held shut.
    await f.registry.connect(f.guardian).remove(f.genesis[2]);
    expect(await f.pool.verifier(2)).to.equal(
      await f.registry.heldShutVerifier(),
    );
  });

  it("registers a settlement module only through the registry, after the delay and the preflight", async function () {
    const f = await loadFixture(deployFixture);
    const p = pair(77, MODULE_LENGTH);
    const verifier = await deployPinned(p);

    await impersonateAccount(f.timelockAddr);
    await setBalance(f.timelockAddr, 10n ** 18n);
    const asTimelock = await ethers.getSigner(f.timelockAddr);
    await expect(
      f.pool
        .connect(asTimelock)
        .registerSettlementModule(f.controller, verifier, 2, 4, 0, 300, 0),
    ).to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount");
    for (const who of [f.guardian, f.council, f.outsider]) {
      await expect(
        f.registry
          .connect(who)
          .registerSettlementModule(
            f.controller,
            verifier,
            2,
            4,
            0,
            300,
            0,
            p.proof,
            p.statement,
          ),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
    }

    await expect(govern(f, registerModuleCall(f, f.stub, p)))
      .to.be.revertedWithCustomError(
        f.registry,
        "PreflightAcceptedTamperedStatement",
      )
      .withArgs(f.stub);
    const short = pair(78, MODULE_LENGTH - 1);
    await expect(
      govern(f, registerModuleCall(f, await deployPinned(short), short)),
    )
      .to.be.revertedWithCustomError(
        f.registry,
        "ModuleStatementLengthMismatch",
      )
      .withArgs(MODULE_LENGTH - 1, MODULE_LENGTH);

    await expect(govern(f, registerModuleCall(f, verifier, p)))
      .to.emit(f.registry, "SettlementModuleRegistered")
      .withArgs(f.controller, verifier)
      .and.to.emit(f.pool, "ModuleRegistered");
    const m = await f.pool.settlementModule(f.controller);
    expect(m.verifier).to.equal(verifier);
    expect([m.nullifierCount, m.outputCount, m.extraCount]).to.deep.equal([
      2n,
      4n,
      0n,
    ]);

    const q = pair(79, MODULE_LENGTH);
    const next = await deployPinned(q);
    await expect(
      f.pool.connect(asTimelock).setModuleVerifier(f.controller, next),
    ).to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount");
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData(
          "replaceSettlementModuleVerifier",
          [f.controller, f.stub, q.proof, q.statement],
        ),
      ),
    ).to.be.revertedWithCustomError(
      f.registry,
      "PreflightAcceptedTamperedStatement",
    );
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData(
          "replaceSettlementModuleVerifier",
          [f.controller, next, q.proof, q.statement],
        ),
      ),
    )
      .to.emit(f.registry, "SettlementModuleVerifierReplaced")
      .withArgs(f.controller, next);
    expect((await f.pool.settlementModule(f.controller)).verifier).to.equal(
      next,
    );
  });

  it("after the kernel freeze, every addition waits the post-freeze delay floor", async function () {
    const f = await loadFixture(deployFixture);
    await freezeKernel(f);
    const p = pair(80, MODULE_LENGTH);
    const verifier = await deployPinned(p);
    const c = pair(81, 3);
    const standby = await deployPinned(c);
    const register = f.registry.interface.encodeFunctionData("register", [
      {
        verifier: standby,
        circuitId: 2,
        statementVersion: 1,
        proofSystem: PROOF_SYSTEM,
        keyHash: ethers.id("standby"),
      },
      c.proof,
      c.statement,
    ]);
    // Statement length 3 is not the transfer layout, so the floor must refuse before the length check runs.
    for (const data of [registerModuleCall(f, verifier, p), register]) {
      await expect(govern(f, data))
        .to.be.revertedWithCustomError(f.registry, "GovernorDelayTooShort")
        .withArgs(DELAY, POST_FREEZE_MIN_DELAY);
    }
    await raiseDelay(f, POST_FREEZE_MIN_DELAY);
    await expect(
      govern(f, registerModuleCall(f, verifier, p), POST_FREEZE_MIN_DELAY),
    ).to.emit(f.registry, "SettlementModuleRegistered");
  });
});
