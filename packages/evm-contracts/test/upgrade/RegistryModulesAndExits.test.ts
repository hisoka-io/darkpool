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
import {
  KEYSTORE_WINDOW,
  b32,
  moduleStatementLength,
} from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const DELAY = 3600;
const POST_FREEZE_MIN_DELAY = 30 * 24 * 3600;
const WITHDRAW = 1;
const CIRCUIT_COUNT = 5;
const PROOF_SYSTEM = ethers.id("test proof system");
// Kage's module layout: two spent notes, four outputs, two module words (the parties' terms commitments).
const MODULE = { nullifiers: 2, outputs: 4, extras: 2 };
const MODULE_LENGTH = moduleStatementLength({
  k: MODULE.nullifiers,
  m: MODULE.outputs,
  e: MODULE.extras,
});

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
      BigInt(MODULE.nullifiers),
      BigInt(MODULE.outputs),
      BigInt(MODULE.extras),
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

  it("after the kernel freeze, every addition lands only POST_FREEZE_MIN_DELAY after its announcement", async function () {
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
    const keystore = await (
      await ethers.getContractFactory("SwitchableKeystore")
    ).deploy();
    const standbyKeystore = f.registry.interface.encodeFunctionData(
      "setStandbyKeystore",
      [await keystore.getAddress()],
    );
    // Statement length 3 is not the transfer layout, so the notice must refuse before the length check runs.
    for (const data of [
      registerModuleCall(f, verifier, p),
      register,
      standbyKeystore,
    ]) {
      await expect(govern(f, data))
        .to.be.revertedWithCustomError(f.registry, "AdditionNotAnnounced")
        .withArgs(ethers.keccak256(data));
    }
    // A longer governor delay is no substitute for the registry's own notice.
    await raiseDelay(f, POST_FREEZE_MIN_DELAY);
    const data = registerModuleCall(f, verifier, p);
    await expect(
      govern(f, data, POST_FREEZE_MIN_DELAY),
    ).to.be.revertedWithCustomError(f.registry, "AdditionNotAnnounced");

    const op = ethers.keccak256(data);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [op]),
      POST_FREEZE_MIN_DELAY,
    );
    expect(await f.registry.announcedAt(op)).to.equal(await time.latest());
    await expect(govern(f, data, POST_FREEZE_MIN_DELAY))
      .to.emit(f.registry, "SettlementModuleRegistered")
      .withArgs(f.controller, verifier);
    expect(await f.registry.announcedAt(op)).to.equal(0n);
  });

  it("after the kernel freeze, raising the governor's delay in the same batch does not shorten the notice", async function () {
    const f = await loadFixture(deployFixture);
    await freezeKernel(f);
    const p = pair(90, MODULE_LENGTH);
    const verifier = await deployPinned(p);
    const target = await f.registry.getAddress();
    const data = registerModuleCall(f, verifier, p);
    const raise = f.timelock.interface.encodeFunctionData("updateDelay", [
      POST_FREEZE_MIN_DELAY,
    ]);
    const announce = f.registry.interface.encodeFunctionData("announce", [
      ethers.keccak256(data),
    ]);
    const salts = [
      ethers.id("raise"),
      ethers.id("announce"),
      ethers.id("module"),
    ];
    await f.timelock
      .connect(f.gov)
      .schedule(f.timelockAddr, 0, raise, ethers.ZeroHash, salts[0], DELAY);
    await f.timelock
      .connect(f.gov)
      .schedule(target, 0, announce, ethers.ZeroHash, salts[1], DELAY);
    await f.timelock
      .connect(f.gov)
      .schedule(target, 0, data, ethers.ZeroHash, salts[2], DELAY);
    await time.increase(DELAY);
    await f.timelock
      .connect(f.gov)
      .execute(f.timelockAddr, 0, raise, ethers.ZeroHash, salts[0]);
    await f.timelock
      .connect(f.gov)
      .execute(target, 0, announce, ethers.ZeroHash, salts[1]);
    const readyAt =
      (await f.registry.announcedAt(ethers.keccak256(data))) +
      BigInt(POST_FREEZE_MIN_DELAY);
    await expect(
      f.timelock
        .connect(f.gov)
        .execute(target, 0, data, ethers.ZeroHash, salts[2]),
    )
      .to.be.revertedWithCustomError(f.registry, "AdditionNotReady")
      .withArgs(ethers.keccak256(data), readyAt);
  });

  it("resumes a module the guardian disabled only through the registry, and after the freeze only after its notice", async function () {
    const f = await loadFixture(deployFixture);
    const p = pair(95, MODULE_LENGTH);
    await govern(f, registerModuleCall(f, await deployPinned(p), p));
    const pool = await f.pool.getAddress();
    const enable = f.registry.interface.encodeFunctionData(
      "enableSettlementModule",
      [f.controller],
    );
    await f.pool.connect(f.guardian).disableModule(f.controller);
    await expect(
      scheduleOn(
        f,
        pool,
        f.pool.interface.encodeFunctionData("enableModule", [f.controller]),
        DELAY,
      ),
    ).to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount");
    for (const who of [f.guardian, f.council, f.outsider]) {
      await expect(
        f.registry.connect(who).enableSettlementModule(f.controller),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
    }
    await expect(govern(f, enable))
      .to.emit(f.registry, "SettlementModuleEnabled")
      .withArgs(f.controller)
      .and.to.emit(f.pool, "ModuleEnabled");
    expect((await f.pool.settlementModule(f.controller)).active).to.equal(true);

    await f.pool.connect(f.guardian).disableModule(f.controller);
    await freezeKernel(f);
    await expect(govern(f, enable))
      .to.be.revertedWithCustomError(f.registry, "AdditionNotAnnounced")
      .withArgs(ethers.keccak256(enable));
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(enable),
      ]),
    );
    await time.increase(POST_FREEZE_MIN_DELAY);
    await expect(govern(f, enable)).to.emit(f.pool, "ModuleEnabled");
  });

  it("the council fails the pool over only to the standby keystore the governor set, never to one it picks", async function () {
    const f = await loadFixture(deployFixture);
    const permissive = await (
      await ethers.getContractFactory("SwitchableKeystore")
    ).deploy();
    const permissiveAddr = await permissive.getAddress();
    await expect(
      f.registry.connect(f.council).failoverKeystore(),
    ).to.be.revertedWithCustomError(f.registry, "NoStandbyKeystore");
    // The council holds the pool's hard pause, not the registry role the failover takes.
    await expect(
      f.pool.connect(f.council).failoverKeystore(permissiveAddr),
    ).to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount");
    for (const who of [f.gov, f.guardian, f.outsider]) {
      await expect(
        f.registry.connect(who).setStandbyKeystore(permissiveAddr),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
    }
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("setStandbyKeystore", [
          f.outsider.address,
        ]),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "NoCode")
      .withArgs(f.outsider.address);

    const standby = await (
      await ethers.getContractFactory("Keystore")
    ).deploy(f.stub, f.stub, KEYSTORE_WINDOW);
    const standbyAddr = await standby.getAddress();
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("setStandbyKeystore", [
          standbyAddr,
        ]),
      ),
    )
      .to.emit(f.registry, "StandbyKeystoreSet")
      .withArgs(standbyAddr);
    for (const who of [f.gov, f.guardian, f.outsider]) {
      await expect(
        f.registry.connect(who).failoverKeystore(),
      ).to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil");
    }
    const tx = f.registry.connect(f.council).failoverKeystore();
    await expect(tx).to.emit(f.pool, "KeystoreFailover");
    const [spendKeystore] = await f.pool.spendContext();
    expect(spendKeystore).to.equal(standbyAddr);
    expect(spendKeystore).to.not.equal(permissiveAddr);
    const [, , , , , closureEndsAt] = await f.pool.exitState();
    expect(closureEndsAt).to.be.greaterThan(BigInt(await time.latest()));
  });
});
