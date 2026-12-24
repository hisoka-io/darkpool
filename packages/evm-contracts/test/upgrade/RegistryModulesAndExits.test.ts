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
  Keystore,
  SeededKeystore,
  TimelockController,
  VerifierRegistry,
} from "../../typechain-types";
import { KEY_7G, proofOf } from "../kage/pairFixtures";
import {
  KEYSTORE_WINDOW,
  b32,
  moduleStatementLength,
} from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { KeystoreTree } from "@hisoka/wallets/keystore";
import {
  baseKeystore,
  keystoreTreeOf,
  readPoolHistory,
} from "@hisoka/wallets/state";
import { poolGuards } from "../helpers/poolGuards";

const DELAY = 3600;
const POST_FREEZE_MIN_DELAY = 30 * 24 * 3600;
const WITHDRAW = 1;
// The plain circuits with a genesis verifier: deposit, withdraw, transfer, join, split, posting.
const CIRCUIT_COUNT = 6;
// The families with a rule id (plain id | 8); rule posting stays reserved until a rule posting circuit exists.
const RULE_FAMILIES = 5;
const POSTING = 5;
const RULE_WITHDRAW = 9;
/** Bit k of a kind mask is rule kind k (kind numbers: 1 TIMELOCK, 2 HTLC, 5 VESTING). */
const kinds = (...k: number[]): number => k.reduce((m, x) => m | (1 << x), 0);
const TIMELOCK_KINDS = kinds(1);
// Circuit ids live below 16 so the pool's 16-bit suspension mask holds every exit id.
const ID_SPACE = 16;
const PROOF_SYSTEM = ethers.id("test proof system");
// A two-party module layout: two spent notes, four outputs, two module words.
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
      kindMask: 0,
    })),
  )) as unknown as VerifierRegistry;
  const stub = await (
    await (await ethers.getContractFactory("StubVerifier")).deploy()
  ).getAddress();
  const keystore = (await (
    await ethers.getContractFactory("Keystore")
  ).deploy(stub, stub, KEYSTORE_WINDOW)) as unknown as Keystore;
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
        KEY_7G[0],
        KEY_7G[1],
        0,
        timelockAddr,
        guardian.address,
        timelockAddr,
        await registry.getAddress(),
        council.address,
        await (
          await (
            await ethers.getContractFactory("StatementHashVerifier")
          ).deploy()
        ).getAddress(),
        proofOf([b32(KEY_7G[0]), b32(KEY_7G[1])]),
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
    keystore,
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

function registerModuleCall(
  f: Fixture,
  verifier: string,
  p: ProofPair,
  controller = f.controller,
) {
  return f.registry.interface.encodeFunctionData("registerSettlementModule", [
    controller,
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
  const [, , , kernelSunsetAt] = await poolGuards(f.pool).exitState();
  await time.increaseTo(kernelSunsetAt);
  await scheduleOn(
    f,
    await f.pool.getAddress(),
    f.pool.interface.encodeFunctionData("freezeKernel"),
    DELAY,
  );
  const [, , , , frozen] = await poolGuards(f.pool).exitState();
  expect(frozen).to.equal(true);
}

/** The outsider takes the freeze role, governance sets the power's sunset, and the outsider raises a freeze. */
async function raiseFreeze(f: Fixture): Promise<bigint> {
  const poolAddr = await f.pool.getAddress();
  const guards = poolGuards(f.pool);
  await scheduleOn(
    f,
    poolAddr,
    f.pool.interface.encodeFunctionData("grantRole", [
      ethers.id("FREEZER_ROLE"),
      f.outsider.address,
    ]),
    DELAY,
  );
  await scheduleOn(
    f,
    poolAddr,
    guards.interface.encodeFunctionData("setFreezeSunset", [
      BigInt(await time.latest()) + 30n * 86_400n,
    ]),
    DELAY,
  );
  await guards.connect(f.outsider).freeze(ethers.id("C1"), ethers.ZeroHash);
  const [frozenUntil] = await guards.freezeState();
  return frozenUntil;
}

/** A SeededKeystore continuing the pool's keystore from the root it holds now. */
async function seededStandby(f: Fixture): Promise<SeededKeystore> {
  return (await (
    await ethers.getContractFactory("SeededKeystore")
  ).deploy(
    f.stub,
    f.stub,
    KEYSTORE_WINDOW,
    await f.keystore.getAddress(),
    await f.keystore.currentRoot(),
  )) as unknown as SeededKeystore;
}

/** A registration through accept-all verifiers that only moves the keystore's root. */
async function registerOn(keystore: Keystore, slot: bigint): Promise<void> {
  await keystore.register("0x", [
    b32(slot),
    await keystore.currentRoot(),
    b32(1000n + slot),
    b32(2000n + slot),
    b32(3000n + slot),
    b32(4000n + slot),
  ]);
}

/** A registration whose new root is the depth-20 tree's real root, so a wallet can replay it; returns the leaf. */
async function registerReal(
  keystore: Keystore,
  tree: KeystoreTree,
  slot: bigint,
): Promise<bigint> {
  const leaf = 5000n + slot;
  const oldRoot = await keystore.currentRoot();
  const newRoot = await tree.set(slot, leaf);
  await keystore.register("0x", [
    b32(slot),
    oldRoot,
    b32(newRoot),
    b32(leaf),
    b32(6000n + slot),
    b32(7000n + slot),
  ]);
  return leaf;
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
  it("reads the exit set from the pool's own circuit ids: withdraw and the rule withdraw, every id below 16", async function () {
    const f = await loadFixture(deployFixture);
    expect(await f.registry.EXIT_CIRCUITS()).to.equal(
      (1n << BigInt(WITHDRAW)) | (1n << BigInt(RULE_WITHDRAW)),
    );
    expect(await f.registry.CIRCUIT_COUNT()).to.equal(BigInt(ID_SPACE));
    for (let c = 0; c < ID_SPACE; c++)
      expect(await f.registry.isExitCircuit(c), `circuit ${c}`).to.equal(
        c === WITHDRAW || c === RULE_WITHDRAW,
      );
    expect(await f.registry.isExitCircuit(ID_SPACE)).to.equal(false);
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
        kindMask: 0,
      },
      c.proof,
      c.statement,
    ]);
    const keystore = await (
      await ethers.getContractFactory("SwitchableKeystore")
    ).deploy();
    const standbyKeystore = f.registry.interface.encodeFunctionData(
      "setStandbyKeystore",
      [await keystore.getAddress(), true],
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
        f.registry.connect(who).setStandbyKeystore(permissiveAddr, true),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
    }
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("setStandbyKeystore", [
          f.outsider.address,
          true,
        ]),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "NoCode")
      .withArgs(f.outsider.address);

    const plain = await (
      await ethers.getContractFactory("Keystore")
    ).deploy(f.stub, f.stub, KEYSTORE_WINDOW);
    const plainAddr = await plain.getAddress();
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        plainAddr,
        true,
      ]),
    );
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyKeystoreNotSeeded")
      .withArgs(plainAddr);

    const standby = await seededStandby(f);
    const standbyAddr = await standby.getAddress();
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("setStandbyKeystore", [
          standbyAddr,
          true,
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
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    expect(closureEndsAt).to.be.greaterThan(BigInt(await time.latest()));
  });

  it("a settle verifier serves one module: a second controller cannot register on it until the first replaces it", async function () {
    const f = await loadFixture(deployFixture);
    const second = await (
      await (
        await ethers.getContractFactory("SettlementControllerHarness")
      ).deploy(await f.pool.getAddress())
    ).getAddress();
    const p = pair(120, MODULE_LENGTH);
    const shared = await deployPinned(p);
    await govern(f, registerModuleCall(f, shared, p));
    expect(await f.registry.settlementModuleOf(shared)).to.equal(f.controller);
    await expect(govern(f, registerModuleCall(f, shared, p, second)))
      .to.be.revertedWithCustomError(f.registry, "ModuleVerifierTaken")
      .withArgs(shared, f.controller);

    // A disabled module keeps its verifier: the registry can enable it again.
    await f.pool.connect(f.guardian).disableModule(f.controller);
    await expect(
      govern(f, registerModuleCall(f, shared, p, second)),
    ).to.be.revertedWithCustomError(f.registry, "ModuleVerifierTaken");

    const q = pair(121, MODULE_LENGTH);
    const own = await deployPinned(q);
    await govern(f, registerModuleCall(f, own, q, second));
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData(
          "replaceSettlementModuleVerifier",
          [f.controller, own, q.proof, q.statement],
        ),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "ModuleVerifierTaken")
      .withArgs(own, second);

    const r = pair(122, MODULE_LENGTH);
    const next = await deployPinned(r);
    await govern(
      f,
      f.registry.interface.encodeFunctionData(
        "replaceSettlementModuleVerifier",
        [f.controller, next, r.proof, r.statement],
      ),
    );
    expect(await f.registry.settlementModuleOf(shared)).to.equal(
      ethers.ZeroAddress,
    );
    expect(await f.registry.settlementModuleOf(next)).to.equal(f.controller);
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData(
          "replaceSettlementModuleVerifier",
          [second, shared, p.proof, p.statement],
        ),
      ),
    )
      .to.emit(f.registry, "SettlementModuleVerifierReplaced")
      .withArgs(second, shared);
    expect(await f.registry.settlementModuleOf(shared)).to.equal(second);
    expect(await f.registry.settlementModuleOf(own)).to.equal(
      ethers.ZeroAddress,
    );
  });

  it("after the freeze the governor adopts the standby keystore for good, only after its notice, ending a running failover", async function () {
    const f = await loadFixture(deployFixture);
    const standby = await seededStandby(f);
    const standbyAddr = await standby.getAddress();
    const [original] = await f.pool.spendContext();
    const adopt = (keystore: string) =>
      f.registry.interface.encodeFunctionData("adoptStandbyKeystore", [
        keystore,
      ]);

    await expect(govern(f, adopt(standbyAddr)))
      .to.be.revertedWithCustomError(f.registry, "NotStandbyKeystore")
      .withArgs(standbyAddr, ethers.ZeroAddress);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        standbyAddr,
        true,
      ]),
    );
    // Before the freeze the keystore changes only through an implementation upgrade.
    await expect(govern(f, adopt(standbyAddr))).to.be.revertedWithCustomError(
      f.pool,
      "KernelNotFrozen",
    );
    for (const who of [f.gov, f.guardian, f.council, f.outsider]) {
      await expect(
        f.registry.connect(who).adoptStandbyKeystore(standbyAddr),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
    }
    await impersonateAccount(f.timelockAddr);
    await setBalance(f.timelockAddr, 10n ** 18n);
    await expect(
      f.pool
        .connect(await ethers.getSigner(f.timelockAddr))
        .setVerifier(ethers.MaxUint256, standbyAddr),
    ).to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount");
    await expect(
      f.registry.connect(f.outsider).liftSuspension(ethers.MaxUint256),
    )
      .to.be.revertedWithCustomError(f.registry, "UnknownCircuitId")
      .withArgs(ethers.MaxUint256);

    await freezeKernel(f);
    const data = adopt(standbyAddr);
    await expect(govern(f, data))
      .to.be.revertedWithCustomError(f.registry, "AdditionNotAnnounced")
      .withArgs(ethers.keccak256(data));
    const other = adopt(f.stub);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(other),
      ]),
    );
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(data),
      ]),
    );
    await time.increase(POST_FREEZE_MIN_DELAY - 2 * DELAY);
    await (await f.registry.connect(f.council).failoverKeystore()).wait();
    const [, , , , , runningUntil] = await poolGuards(f.pool).exitState();
    expect(runningUntil).to.be.greaterThan(BigInt(await time.latest()));

    await expect(govern(f, other))
      .to.be.revertedWithCustomError(f.registry, "NotStandbyKeystore")
      .withArgs(f.stub, standbyAddr);
    const tx = govern(f, data);
    await expect(tx)
      .to.emit(f.registry, "StandbyKeystoreAdopted")
      .withArgs(standbyAddr)
      .and.to.emit(f.pool, "KeystoreAdopted")
      .withArgs(standbyAddr);
    const now = BigInt(await time.latest());
    const [, nextClosureAt, , , , closureEndsAt] = await poolGuards(
      f.pool,
    ).exitState();
    expect(closureEndsAt).to.equal(now);
    expect(nextClosureAt).to.be.greaterThan(now);
    const [spendKeystore] = await f.pool.spendContext();
    expect(spendKeystore).to.equal(standbyAddr);
    expect(spendKeystore).to.not.equal(original);
    expect(await f.registry.standbyKeystore()).to.equal(ethers.ZeroAddress);
    await expect(
      f.registry.connect(f.council).failoverKeystore(),
    ).to.be.revertedWithCustomError(f.registry, "NoStandbyKeystore");
    // For good: the closure that held the failover is over and the keystore stays.
    await time.increase(4 * 24 * 3600);
    expect((await f.pool.spendContext())[0]).to.equal(standbyAddr);
  });

  /** Sets `standby`, freezes the kernel and announces the adoption, which executes no earlier than its notice. */
  async function announcedAdoption(
    f: Fixture,
    standby: string,
    refreshable: boolean,
  ): Promise<string> {
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        standby,
        refreshable,
      ]),
    );
    await freezeKernel(f);
    const adopt = f.registry.interface.encodeFunctionData(
      "adoptStandbyKeystore",
      [standby],
    );
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(adopt),
      ]),
    );
    return adopt;
  }

  it("adopts a refreshable standby at the pool keystore's root when the notice has run, with the standby's verifiers and window, and opens no closure", async function () {
    const f = await loadFixture(deployFixture);
    const templateVerifier = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    const window = 2n * KEYSTORE_WINDOW;
    const standby = await (
      await ethers.getContractFactory("Keystore")
    ).deploy(templateVerifier, templateVerifier, window);
    const standbyAddr = await standby.getAddress();
    const data = await announcedAdoption(f, standbyAddr, true);
    await expect(govern(f, data)).to.be.revertedWithCustomError(
      f.registry,
      "AdditionNotReady",
    );
    await time.increase(POST_FREEZE_MIN_DELAY);
    // A key change during the notice, and a stranger taking a slot on the standby nobody reads yet.
    await registerOn(f.keystore, 1n);
    await registerOn(standby as unknown as Keystore, 9n);
    const liveRoot = await f.keystore.currentRoot();
    const [, , , , , closureBefore] = await poolGuards(f.pool).exitState();
    const tx = govern(f, data);
    await expect(tx).to.emit(f.pool, "KeystoreAdopted");
    const [adoptedAddr] = await f.pool.spendContext();
    await expect(tx)
      .to.emit(f.registry, "StandbyKeystoreAdopted")
      .withArgs(adoptedAddr);
    expect(adoptedAddr).to.not.equal(standbyAddr);
    const adopted = await ethers.getContractAt("SeededKeystore", adoptedAddr);
    expect(await adopted.predecessor()).to.equal(await f.keystore.getAddress());
    expect(await adopted.seedRoot()).to.equal(liveRoot);
    expect(await adopted.currentRoot()).to.equal(liveRoot);
    expect(await adopted.registerVerifier()).to.equal(templateVerifier);
    expect(await adopted.rotateVerifier()).to.equal(templateVerifier);
    expect(await adopted.rootWindow()).to.equal(window);
    const [, , , , , closureAfter] = await poolGuards(f.pool).exitState();
    expect(closureAfter).to.equal(closureBefore);
    expect(await f.registry.standbyKeystore()).to.equal(ethers.ZeroAddress);
  });

  it("adopts the named standby at its own root when it is pinned or an emergency was declared, also while a hard pause runs", async function () {
    const declare = (f: Fixture) =>
      f.registry.connect(f.guardian).declareCryptographicEmergency();
    const pause = (f: Fixture) => f.pool.connect(f.council).hardPause();
    const cases: [string, boolean, ((f: Fixture) => Promise<unknown>)[]][] = [
      ["pinned", false, []],
      ["pinned, hard pause", false, [pause]],
      ["emergency", true, [declare]],
      ["emergency, hard pause", true, [declare, pause]],
    ];
    for (const [name, refreshable, incident] of cases) {
      const f = await loadFixture(deployFixture);
      const standby = await seededStandby(f);
      const standbyAddr = await standby.getAddress();
      const seed = await standby.currentRoot();
      const data = await announcedAdoption(f, standbyAddr, refreshable);
      await time.increase(POST_FREEZE_MIN_DELAY);
      await registerOn(f.keystore, 1n);
      for (const act of incident) await act(f);
      await expect(govern(f, data), name)
        .to.emit(f.pool, "KeystoreAdopted")
        .withArgs(standbyAddr);
      expect((await f.pool.spendContext())[0], name).to.equal(standbyAddr);
      expect(await standby.currentRoot(), name).to.equal(seed);
    }
  });

  it("refuses to adopt a refreshable standby while a hard pause or a freeze runs, then keeps the key changes of the notice", async function () {
    const cases: [string, string, (f: Fixture) => Promise<bigint>][] = [
      [
        "hard pause",
        "StandbyRefreshDuringClosure",
        async (f) => {
          await f.pool.connect(f.council).hardPause();
          return (await poolGuards(f.pool).exitState())[5];
        },
      ],
      [
        "freeze past its episode",
        "StandbyRefreshDuringFreeze",
        async (f) => {
          const frozenUntil = await raiseFreeze(f);
          const closureEndsAt = (await poolGuards(f.pool).exitState())[5];
          expect(closureEndsAt + BigInt(DELAY)).to.be.lessThan(frozenUntil);
          await time.increaseTo(closureEndsAt);
          return frozenUntil;
        },
      ],
    ];
    for (const [name, error, incident] of cases) {
      const f = await loadFixture(deployFixture);
      const standbyAddr = await (await seededStandby(f)).getAddress();
      const data = await announcedAdoption(f, standbyAddr, true);
      await time.increase(POST_FREEZE_MIN_DELAY);
      await registerOn(f.keystore, 1n);
      const changed = await f.keystore.currentRoot();
      const until = await incident(f);
      await expect(govern(f, data), name)
        .to.be.revertedWithCustomError(f.registry, error)
        .withArgs(until);
      expect(await f.registry.standbyKeystore(), name).to.equal(standbyAddr);
      await time.increaseTo(until);
      await govern(f, data);
      const adopted = await ethers.getContractAt(
        "SeededKeystore",
        (await f.pool.spendContext())[0],
      );
      expect(await adopted.currentRoot(), name).to.equal(changed);
    }
  });

  it("adopts a standby that served a failover as it stands, also after that episode, with the key changes landed on it", async function () {
    const f = await loadFixture(deployFixture);
    const standby = await seededStandby(f);
    const standbyAddr = await standby.getAddress();
    const data = await announcedAdoption(f, standbyAddr, true);
    await time.increase(POST_FREEZE_MIN_DELAY);
    await registerOn(f.keystore, 1n);
    await f.registry.connect(f.council).failoverKeystore();
    await registerOn(standby as unknown as Keystore, 2n);
    const served = await standby.currentRoot();
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    await time.increaseTo(closureEndsAt);
    expect((await f.pool.spendContext())[0]).to.equal(
      await f.keystore.getAddress(),
    );
    await expect(govern(f, data))
      .to.emit(f.pool, "KeystoreAdopted")
      .withArgs(standbyAddr);
    expect(await standby.currentRoot()).to.equal(served);
  });

  it("refuses the announced adoption once the council refreshed the standby in the notice", async function () {
    const f = await loadFixture(deployFixture);
    const standbyAddr = await (await seededStandby(f)).getAddress();
    const data = await announcedAdoption(f, standbyAddr, true);
    await time.increase(POST_FREEZE_MIN_DELAY);
    await f.registry.connect(f.council).refreshStandbyKeystore();
    await expect(govern(f, data))
      .to.be.revertedWithCustomError(f.registry, "NotStandbyKeystore")
      .withArgs(standbyAddr, await f.registry.standbyKeystore());
  });

  it("a template announced beside the adoption gives the council a standby in the same hours, where the pool else waits another notice", async function () {
    const f = await loadFixture(deployFixture);
    const template = await (
      await (
        await ethers.getContractFactory("Keystore")
      ).deploy(f.stub, f.stub, KEYSTORE_WINDOW)
    ).getAddress();
    const next = f.registry.interface.encodeFunctionData("setStandbyKeystore", [
      template,
      true,
    ]);
    const data = await announcedAdoption(
      f,
      await (await seededStandby(f)).getAddress(),
      true,
    );
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(next),
      ]),
    );
    await time.increase(POST_FREEZE_MIN_DELAY);
    await govern(f, data);
    const [adopted] = await f.pool.spendContext();
    for (const call of ["failoverKeystore", "refreshStandbyKeystore"] as const)
      await expect(
        f.registry.connect(f.council)[call](),
      ).to.be.revertedWithCustomError(f.registry, "NoStandbyKeystore");
    const late = f.registry.interface.encodeFunctionData("setStandbyKeystore", [
      f.stub,
      true,
    ]);
    await expect(govern(f, late)).to.be.revertedWithCustomError(
      f.registry,
      "AdditionNotAnnounced",
    );

    await govern(f, next);
    await f.registry.connect(f.council).refreshStandbyKeystore();
    const standby = await f.registry.standbyKeystore();
    expect(
      await (
        await ethers.getContractAt("SeededKeystore", standby)
      ).predecessor(),
    ).to.equal(adopted);
    await f.registry.connect(f.council).failoverKeystore();
    expect((await f.pool.spendContext())[0]).to.equal(standby);
  });

  it("without a declaration, neither refreshes nor adopts a refreshable standby that is no keystore; once one stands, adopts it as it is", async function () {
    const f = await loadFixture(deployFixture);
    const data = await announcedAdoption(f, f.stub, true);
    await time.increase(POST_FREEZE_MIN_DELAY);
    await expect(
      f.registry.connect(f.council).refreshStandbyKeystore(),
    ).to.be.revertedWithoutReason();
    const before = await f.pool.spendContext();
    await expect(govern(f, data)).to.be.reverted;
    expect(await f.pool.spendContext()).to.deep.equal(before);
    expect(await f.registry.standbyKeystore()).to.equal(f.stub);

    await f.registry.connect(f.guardian).declareCryptographicEmergency();
    await expect(govern(f, data))
      .to.emit(f.pool, "KeystoreAdopted")
      .withArgs(f.stub);
    expect((await f.pool.spendContext())[0]).to.equal(f.stub);
  });

  it("a restore reads a keystore adopted at the live root: accounts from before and during the notice", async function () {
    const f = await loadFixture(deployFixture);
    const tree = await KeystoreTree.create();
    const before = await registerReal(f.keystore, tree, 3n);
    const standbyAddr = await (await seededStandby(f)).getAddress();
    const data = await announcedAdoption(f, standbyAddr, true);
    const during = await registerReal(f.keystore, tree, 7n);
    await time.increase(POST_FREEZE_MIN_DELAY);
    await govern(f, data);
    const [adoptedAddr] = await f.pool.spendContext();
    const adopted = (await ethers.getContractAt(
      "SeededKeystore",
      adoptedAddr,
    )) as unknown as Keystore;
    const after = await registerReal(adopted, tree, 11n);
    const history = await readPoolHistory(ethers.provider, {
      chainId: (await ethers.provider.getNetwork()).chainId,
      pool: await f.pool.getAddress(),
      keystore: await f.keystore.getAddress(),
      fromBlock: 0,
      keystoreFromBlock: 0,
      toBlock: await ethers.provider.getBlockNumber(),
      keystoreRoot: BigInt(await f.keystore.currentRoot()),
      maxBlockSpan: 1_000,
      failoverKeystoreRoot: async (k) =>
        BigInt(await (await ethers.getContractAt("Keystore", k)).currentRoot()),
    });
    expect(baseKeystore(history)).to.equal(adoptedAddr);
    const restored = await keystoreTreeOf(history, adoptedAddr);
    expect([3n, 7n, 11n].map((slot) => restored.leaf(slot))).to.deep.equal([
      before,
      during,
      after,
    ]);
  });

  it("the council refreshes the standby from the pool keystore's root at the call, copying the template's code; every other caller is refused", async function () {
    const f = await loadFixture(deployFixture);
    await expect(
      f.registry.connect(f.council).refreshStandbyKeystore(),
    ).to.be.revertedWithCustomError(f.registry, "NoStandbyKeystore");
    // The template's verifiers and window differ from the pool keystore's, so the copy is visible.
    const templateVerifier = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    const window = 2n * KEYSTORE_WINDOW;
    const template = (await (
      await ethers.getContractFactory("SeededKeystore")
    ).deploy(
      templateVerifier,
      templateVerifier,
      window,
      await f.keystore.getAddress(),
      await f.keystore.currentRoot(),
    )) as unknown as SeededKeystore;
    const templateAddr = await template.getAddress();
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        templateAddr,
        true,
      ]),
    );
    expect(await f.registry.standbyRefreshable()).to.equal(true);
    await registerOn(f.keystore, 1n);
    await registerOn(f.keystore, 2n);
    const liveRoot = await f.keystore.currentRoot();

    for (const who of [f.gov, f.guardian, f.outsider]) {
      await expect(
        f.registry.connect(who).refreshStandbyKeystore(),
      ).to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil");
    }
    // The governor's Timelock is no caller either: the council refreshes with no delay.
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("refreshStandbyKeystore"),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
      .withArgs(f.timelockAddr);
    const before = [...(await poolGuards(f.pool).exitState())];
    const tx = f.registry.connect(f.council).refreshStandbyKeystore();
    await expect(tx).to.emit(f.registry, "StandbyKeystoreSet");
    expect([...(await poolGuards(f.pool).exitState())]).to.deep.equal(before);
    const refreshedAddr = await f.registry.standbyKeystore();
    expect(refreshedAddr).to.not.equal(templateAddr);
    expect(await f.registry.standbyRefreshable()).to.equal(true);
    const refreshed = (await ethers.getContractAt(
      "SeededKeystore",
      refreshedAddr,
    )) as unknown as SeededKeystore;
    expect(await refreshed.predecessor()).to.equal(
      await f.keystore.getAddress(),
    );
    expect(await refreshed.seedRoot()).to.equal(liveRoot);
    expect(await refreshed.currentRoot()).to.equal(liveRoot);
    expect(await refreshed.registerVerifier()).to.equal(templateVerifier);
    expect(await refreshed.rotateVerifier()).to.equal(templateVerifier);
    expect(await refreshed.rootWindow()).to.equal(window);

    // The failover lands inside the shared budget: one episode of at most 72 h, the cooldown after it.
    await expect(f.registry.connect(f.council).failoverKeystore()).to.emit(
      f.pool,
      "KeystoreFailover",
    );
    const start = BigInt(await time.latest());
    const [, nextClosureAt, , , , closureEndsAt] = await poolGuards(
      f.pool,
    ).exitState();
    expect(closureEndsAt).to.equal(start + 72n * 3600n);
    expect(nextClosureAt).to.equal(closureEndsAt + 72n * 3600n);
    expect((await f.pool.spendContext())[0]).to.equal(refreshedAddr);

    // During the episode the keystore's newest roots may be forged, so no refresh lands.
    await expect(f.registry.connect(f.council).refreshStandbyKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyRefreshDuringClosure")
      .withArgs(closureEndsAt);
    await time.increaseTo(closureEndsAt);
    await registerOn(f.keystore, 3n);
    await expect(
      f.registry.connect(f.council).refreshStandbyKeystore(),
    ).to.emit(f.registry, "StandbyKeystoreSet");
    const next = await ethers.getContractAt(
      "SeededKeystore",
      await f.registry.standbyKeystore(),
    );
    expect(await next.predecessor()).to.equal(await f.keystore.getAddress());
    expect(await next.seedRoot()).to.equal(await f.keystore.currentRoot());
  });

  it("the council's refresh is refused while a freeze runs past its episode, and for good once an emergency is declared", async function () {
    const f = await loadFixture(deployFixture);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        await (await seededStandby(f)).getAddress(),
        true,
      ]),
    );
    const frozenUntil = await raiseFreeze(f);
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    expect(closureEndsAt).to.be.lessThan(frozenUntil);
    await expect(f.registry.connect(f.council).refreshStandbyKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyRefreshDuringClosure")
      .withArgs(closureEndsAt);
    await time.increaseTo(closureEndsAt);
    const standby = await f.registry.standbyKeystore();
    await expect(f.registry.connect(f.council).refreshStandbyKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyRefreshDuringFreeze")
      .withArgs(frozenUntil);
    expect(await f.registry.standbyKeystore()).to.equal(standby);
    await time.increaseTo(frozenUntil);
    await expect(
      f.registry.connect(f.council).refreshStandbyKeystore(),
    ).to.emit(f.registry, "StandbyKeystoreSet");

    await f.registry.connect(f.guardian).declareCryptographicEmergency();
    const declaredAt = await f.registry.cryptographicEmergencySince();
    await expect(f.registry.connect(f.council).refreshStandbyKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyRefreshAfterEmergency")
      .withArgs(declaredAt);
    await time.increase(365 * 24 * 3600);
    await expect(f.registry.connect(f.council).refreshStandbyKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyRefreshAfterEmergency")
      .withArgs(declaredAt);
    // The governor still sets the standby; the chain no longer picks the root.
    const chosen = await seededStandby(f);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        await chosen.getAddress(),
        false,
      ]),
    );
    expect(await f.registry.standbyKeystore()).to.equal(
      await chosen.getAddress(),
    );
  });

  it("the council's refresh never replaces a standby the governor pinned at a root it chose", async function () {
    const f = await loadFixture(deployFixture);
    const honest = await seededStandby(f);
    const honestAddr = await honest.getAddress();
    // The keystore moves after the honest root: under a forgery those are the roots a refresh would seed.
    await registerOn(f.keystore, 1n);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        honestAddr,
        false,
      ]),
    );
    expect(await f.registry.standbyRefreshable()).to.equal(false);
    await expect(f.registry.connect(f.council).refreshStandbyKeystore())
      .to.be.revertedWithCustomError(f.registry, "StandbyKeystorePinned")
      .withArgs(honestAddr);
    expect(await f.registry.standbyKeystore()).to.equal(honestAddr);
    await expect(f.registry.connect(f.council).failoverKeystore()).to.emit(
      f.pool,
      "KeystoreFailover",
    );
    expect((await f.pool.spendContext())[0]).to.equal(honestAddr);

    // A template the governor marks refreshable takes the council's refresh again; a zero standby never does.
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    await time.increaseTo(closureEndsAt);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        ethers.ZeroAddress,
        true,
      ]),
    );
    expect(await f.registry.standbyRefreshable()).to.equal(false);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        honestAddr,
        true,
      ]),
    );
    await expect(
      f.registry.connect(f.council).refreshStandbyKeystore(),
    ).to.emit(f.registry, "StandbyKeystoreSet");
  });

  it("the council's failover takes an honest standby of any age, a hard pause first included, and spends read its seed", async function () {
    const f = await loadFixture(deployFixture);
    const honest = await seededStandby(f);
    const honestAddr = await honest.getAddress();
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        honestAddr,
        true,
      ]),
    );
    const seed = await honest.seedRoot();
    // The forger's mutation lands, and is found long after a root window.
    await registerOn(f.keystore, 1n);
    await time.setNextBlockTimestamp(
      (await f.keystore.supersededAt(seed)) + 12n * KEYSTORE_WINDOW,
    );
    await f.pool.connect(f.council).hardPause();
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.emit(f.pool, "KeystoreFailover")
      .withArgs(honestAddr, closureEndsAt);
    expect((await f.pool.spendContext())[0]).to.equal(honestAddr);
    expect(await honest.currentRoot()).to.equal(seed);
    expect(await honest.currentRoot()).to.not.equal(
      await f.keystore.currentRoot(),
    );
  });

  it("refuses a standby seeded from another keystore, and checks a second failover in a running episode against the pool's keystore", async function () {
    const f = await loadFixture(deployFixture);
    const setStandby = (keystore: string) =>
      govern(
        f,
        f.registry.interface.encodeFunctionData("setStandbyKeystore", [
          keystore,
          true,
        ]),
      );
    const other = (await (
      await ethers.getContractFactory("Keystore")
    ).deploy(f.stub, f.stub, KEYSTORE_WINDOW)) as unknown as Keystore;
    const seededFrom = async (k: Keystore) =>
      (await (
        await ethers.getContractFactory("SeededKeystore")
      ).deploy(
        f.stub,
        f.stub,
        KEYSTORE_WINDOW,
        await k.getAddress(),
        await k.currentRoot(),
      )) as unknown as SeededKeystore;
    const elsewhere = await seededFrom(other);
    await setStandby(await elsewhere.getAddress());
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.be.revertedWithCustomError(
        f.registry,
        "StandbyKeystoreSeededElsewhere",
      )
      .withArgs(
        await elsewhere.getAddress(),
        await other.getAddress(),
        await f.keystore.getAddress(),
      );

    const first = await seededStandby(f);
    await setStandby(await first.getAddress());
    await f.registry.connect(f.council).failoverKeystore();
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    // The pool now reports the successor as its spend keystore; a standby continuing it is not one continuing the pool's.
    const fromSuccessor = await seededFrom(first as unknown as Keystore);
    await setStandby(await fromSuccessor.getAddress());
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.be.revertedWithCustomError(
        f.registry,
        "StandbyKeystoreSeededElsewhere",
      )
      .withArgs(
        await fromSuccessor.getAddress(),
        await first.getAddress(),
        await f.keystore.getAddress(),
      );
    const second = await seededStandby(f);
    await setStandby(await second.getAddress());
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.emit(f.pool, "KeystoreFailover")
      .withArgs(await second.getAddress(), closureEndsAt);
  });

  for (const hardPauseFirst of [false, true]) {
    it(`a failover in a later episode reads a pool repointed to the last successor (hard pause first: ${hardPauseFirst})`, async function () {
      const f = await loadFixture(deployFixture);
      const s1 = await seededStandby(f);
      const s1Addr = await s1.getAddress();
      await govern(
        f,
        f.registry.interface.encodeFunctionData("setStandbyKeystore", [
          s1Addr,
          true,
        ]),
      );
      await f.registry.connect(f.council).failoverKeystore();
      const [, nextClosureAt, , , , closureEndsAt] = await poolGuards(
        f.pool,
      ).exitState();
      await time.increaseTo(closureEndsAt);
      const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
      const impl = await (
        await ethers.getContractFactory("DarkPoolRepointMock", {
          libraries: await deployDarkPoolLibraries(await pos.getAddress()),
        })
      ).deploy();
      await scheduleOn(
        f,
        await f.pool.getAddress(),
        f.pool.interface.encodeFunctionData("upgradeToAndCall", [
          await impl.getAddress(),
          impl.interface.encodeFunctionData("repointKeystore", [s1Addr]),
        ]),
        DELAY,
      );
      expect((await f.pool.spendContext())[0]).to.equal(s1Addr);
      await f.registry.connect(f.council).refreshStandbyKeystore();
      const s2Addr = await f.registry.standbyKeystore();
      const s2 = await ethers.getContractAt("SeededKeystore", s2Addr);
      expect(await s2.predecessor()).to.equal(s1Addr);
      await time.increaseTo(nextClosureAt);
      if (hardPauseFirst) await f.pool.connect(f.council).hardPause();
      const [, , , , , episodeEndsAt] = await poolGuards(f.pool).exitState();
      const tx = f.registry.connect(f.council).failoverKeystore();
      if (hardPauseFirst)
        await expect(tx)
          .to.emit(f.pool, "KeystoreFailover")
          .withArgs(s2Addr, episodeEndsAt);
      else await expect(tx).to.emit(f.pool, "KeystoreFailover");
      expect((await f.pool.spendContext())[0]).to.equal(s2Addr);
    });
  }

  it("after an adoption inside a hard-paused episode, the council fails over to a standby continuing the adopted keystore", async function () {
    const f = await loadFixture(deployFixture);
    const s1 = await seededStandby(f);
    const s1Addr = await s1.getAddress();
    const s2 = (await (
      await ethers.getContractFactory("SeededKeystore")
    ).deploy(
      f.stub,
      f.stub,
      KEYSTORE_WINDOW,
      s1Addr,
      await s1.currentRoot(),
    )) as unknown as SeededKeystore;
    const s2Addr = await s2.getAddress();
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        s1Addr,
        true,
      ]),
    );
    await freezeKernel(f);
    const adopt = f.registry.interface.encodeFunctionData(
      "adoptStandbyKeystore",
      [s1Addr],
    );
    const setS2 = f.registry.interface.encodeFunctionData(
      "setStandbyKeystore",
      [s2Addr, true],
    );
    for (const data of [adopt, setS2])
      await govern(
        f,
        f.registry.interface.encodeFunctionData("announce", [
          ethers.keccak256(data),
        ]),
      );
    await time.increase(POST_FREEZE_MIN_DELAY);
    await f.pool.connect(f.council).hardPause();
    await f.registry.connect(f.council).failoverKeystore();
    const [, , , , , closureEndsAt] = await poolGuards(f.pool).exitState();
    await expect(govern(f, adopt))
      .to.emit(f.pool, "KeystoreAdopted")
      .withArgs(s1Addr);
    // The hard pause still holds the episode, and the adopted keystore is the pool's own now.
    expect((await poolGuards(f.pool).exitState())[5]).to.equal(closureEndsAt);
    expect((await f.pool.spendContext())[0]).to.equal(s1Addr);
    await govern(f, setS2);
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.emit(f.pool, "KeystoreFailover")
      .withArgs(s2Addr, closureEndsAt);
    expect((await f.pool.spendContext())[0]).to.equal(s2Addr);
  });

  it("after the kernel freeze the council's refresh needs no announcement and keeps the failover on the keystore's newest root", async function () {
    const f = await loadFixture(deployFixture);
    const s1 = await seededStandby(f);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        await s1.getAddress(),
        true,
      ]),
    );
    await freezeKernel(f);
    for (const slot of [1n, 2n]) {
      await registerOn(f.keystore, slot);
      await expect(
        f.registry.connect(f.council).refreshStandbyKeystore(),
      ).to.emit(f.registry, "StandbyKeystoreSet");
      expect(
        await (
          await ethers.getContractAt(
            "SeededKeystore",
            await f.registry.standbyKeystore(),
          )
        ).seedRoot(),
      ).to.equal(await f.keystore.currentRoot());
    }
    const refreshed = await f.registry.standbyKeystore();
    await expect(f.registry.connect(f.council).failoverKeystore())
      .to.emit(f.pool, "KeystoreFailover")
      .withArgs(refreshed, (await time.latest()) + 1 + 72 * 3600);
  });

  it("a restore after refresh, failover and adoption reads the adopted keystore: accounts from before the seed and from the standby", async function () {
    const f = await loadFixture(deployFixture);
    const tree = await KeystoreTree.create();
    const before = await registerReal(f.keystore, tree, 3n);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("setStandbyKeystore", [
        await (await seededStandby(f)).getAddress(),
        true,
      ]),
    );
    await f.registry.connect(f.council).refreshStandbyKeystore();
    const adoptedAddr = await f.registry.standbyKeystore();
    const adopted = (await ethers.getContractAt(
      "SeededKeystore",
      adoptedAddr,
    )) as unknown as SeededKeystore;
    await f.registry.connect(f.council).failoverKeystore();
    const during = await registerReal(adopted as unknown as Keystore, tree, 7n);

    await freezeKernel(f);
    const adopt = f.registry.interface.encodeFunctionData(
      "adoptStandbyKeystore",
      [adoptedAddr],
    );
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(adopt),
      ]),
    );
    await time.increase(POST_FREEZE_MIN_DELAY);
    await expect(govern(f, adopt))
      .to.emit(f.pool, "KeystoreAdopted")
      .withArgs(adoptedAddr);

    const history = await readPoolHistory(ethers.provider, {
      chainId: (await ethers.provider.getNetwork()).chainId,
      pool: await f.pool.getAddress(),
      keystore: await f.keystore.getAddress(),
      fromBlock: 0,
      keystoreFromBlock: 0,
      toBlock: await ethers.provider.getBlockNumber(),
      keystoreRoot: BigInt(await f.keystore.currentRoot()),
      maxBlockSpan: 1_000,
      failoverKeystoreRoot: async (k) =>
        BigInt(await (await ethers.getContractAt("Keystore", k)).currentRoot()),
    });
    expect(baseKeystore(history)).to.equal(adoptedAddr);
    const restored = await keystoreTreeOf(history, adoptedAddr);
    expect(restored.root()).to.equal(BigInt(await adopted.currentRoot()));
    expect(restored.leaf(3n)).to.equal(before);
    expect(restored.leaf(7n)).to.equal(during);
  });

  it("a settle verifier held by a module cannot also be registered for a pool circuit", async function () {
    const f = await loadFixture(deployFixture);
    const p = pair(130, MODULE_LENGTH);
    const shared = await deployPinned(p);
    await govern(f, registerModuleCall(f, shared, p));
    await expect(
      govern(
        f,
        f.registry.interface.encodeFunctionData("register", [
          {
            verifier: shared,
            circuitId: WITHDRAW,
            statementVersion: 1,
            proofSystem: PROOF_SYSTEM,
            keyHash: ethers.id("shared"),
            kindMask: 0,
          },
          p.proof,
          p.statement,
        ]),
      ),
    )
      .to.be.revertedWithCustomError(f.registry, "ModuleVerifierTaken")
      .withArgs(shared, f.controller);
  });
});

describe("Verifier registry: the rule slots", function () {
  const RULE_DEPOSIT = 8;
  const RULE_LENGTH = { [RULE_DEPOSIT]: 12, [RULE_WITHDRAW]: 18 } as const;

  async function registerAt(
    f: Fixture,
    circuitId: number,
    seed: number,
    kindMask = TIMELOCK_KINDS,
  ) {
    const p = pair(seed, RULE_LENGTH[circuitId as keyof typeof RULE_LENGTH]);
    const verifier = await deployPinned(p);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("register", [
        {
          verifier,
          circuitId,
          statementVersion: 1,
          proofSystem: PROOF_SYSTEM,
          keyHash: ethers.id(`rule ${circuitId} ${seed}`),
          kindMask,
        },
        p.proof,
        p.statement,
      ]),
    );
    return verifier;
  }

  const activateCall = (f: Fixture, verifier: string) =>
    f.registry.interface.encodeFunctionData("activate", [verifier]);

  it("binds a pool whose rule slots are empty, and activates a rule verifier only once the rule withdraw is live", async function () {
    const f = await loadFixture(deployFixture);
    expect(await f.registry.liveVerifier(RULE_WITHDRAW)).to.equal(
      ethers.ZeroAddress,
    );
    const ruleDeposit = await registerAt(f, RULE_DEPOSIT, 90);
    const ruleWithdraw = await registerAt(f, RULE_WITHDRAW, 91);
    await expect(govern(f, activateCall(f, ruleDeposit)))
      .to.be.revertedWithCustomError(f.registry, "RuleExitNotLive")
      .withArgs(RULE_DEPOSIT);

    await govern(f, activateCall(f, ruleWithdraw));
    await govern(f, activateCall(f, ruleDeposit));
    expect(await f.pool.verifier(RULE_WITHDRAW)).to.equal(ruleWithdraw);
    expect(await f.pool.verifier(RULE_DEPOSIT)).to.equal(ruleDeposit);

    await expect(f.registry.connect(f.guardian).remove(ruleWithdraw))
      .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
      .withArgs(RULE_WITHDRAW, ruleWithdraw);
    await f.registry.connect(f.guardian).remove(ruleDeposit);
    expect(await f.pool.verifier(RULE_DEPOSIT)).to.equal(
      await f.registry.heldShutVerifier(),
    );
  });

  it("activates a rule mint verifier only for kinds the live rule withdraw opens", async function () {
    const f = await loadFixture(deployFixture);
    const ruleWithdraw = await registerAt(f, RULE_WITHDRAW, 100, kinds(1, 2));
    const wider = await registerAt(f, RULE_DEPOSIT, 101, kinds(1, 5));
    const inside = await registerAt(f, RULE_DEPOSIT, 102, kinds(2));
    await govern(f, activateCall(f, ruleWithdraw));

    await expect(govern(f, activateCall(f, wider)))
      .to.be.revertedWithCustomError(f.registry, "KindsNotOpenable")
      .withArgs(RULE_DEPOSIT, kinds(1, 5), kinds(1, 2));
    expect(await f.registry.liveVerifier(RULE_DEPOSIT)).to.equal(
      ethers.ZeroAddress,
    );
    await govern(f, activateCall(f, inside));
    expect(await f.pool.verifier(RULE_DEPOSIT)).to.equal(inside);
  });

  it("replaces the rule withdraw only with one that opens every kind the live one opens", async function () {
    const f = await loadFixture(deployFixture);
    const first = await registerAt(f, RULE_WITHDRAW, 110, kinds(1, 2));
    const narrower = await registerAt(f, RULE_WITHDRAW, 111, kinds(1));
    const other = await registerAt(f, RULE_WITHDRAW, 112, kinds(1, 5));
    const wider = await registerAt(f, RULE_WITHDRAW, 113, kinds(1, 2, 5));
    const vesting = await registerAt(f, RULE_DEPOSIT, 114, kinds(5));
    await govern(f, activateCall(f, first));

    for (const [replacement, mask] of [
      [narrower, kinds(1)],
      [other, kinds(1, 5)],
    ] as const) {
      await expect(govern(f, activateCall(f, replacement)))
        .to.be.revertedWithCustomError(f.registry, "RuleExitNarrows")
        .withArgs(kinds(1, 2), mask);
    }
    await expect(govern(f, activateCall(f, vesting)))
      .to.be.revertedWithCustomError(f.registry, "KindsNotOpenable")
      .withArgs(RULE_DEPOSIT, kinds(5), kinds(1, 2));

    await govern(f, activateCall(f, wider));
    expect(await f.pool.verifier(RULE_WITHDRAW)).to.equal(wider);
    await govern(f, activateCall(f, vesting));
    // The first rule withdraw stays a standby, and going back to it would drop kind 5.
    await expect(govern(f, activateCall(f, first)))
      .to.be.revertedWithCustomError(f.registry, "RuleExitNarrows")
      .withArgs(kinds(1, 2, 5), kinds(1, 2));
    expect(await f.pool.verifier(RULE_WITHDRAW)).to.equal(wider);
  });

  it("refuses a rule registration with no kind or with kind 0, and a plain one with any kind", async function () {
    const f = await loadFixture(deployFixture);
    const cases: [number, number][] = [
      [RULE_DEPOSIT, 0],
      [RULE_WITHDRAW, 0],
      [RULE_DEPOSIT, kinds(0)],
      [RULE_WITHDRAW, kinds(0, 1)],
      [WITHDRAW, kinds(1)],
    ];
    for (const [circuitId, kindMask] of cases) {
      const p = pair(120 + circuitId, 18);
      const length = Number(await f.registry.statementLength(circuitId));
      const statement = p.statement.slice(0, length);
      const verifier = await deployPinned({ proof: p.proof, statement });
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("register", [
            {
              verifier,
              circuitId,
              statementVersion: 1,
              proofSystem: PROOF_SYSTEM,
              keyHash: ethers.id(`kinds ${circuitId} ${kindMask}`),
              kindMask,
            },
            p.proof,
            statement,
          ]),
        ),
        `id ${circuitId} mask ${kindMask}`,
      )
        .to.be.revertedWithCustomError(f.registry, "InvalidKindMask")
        .withArgs(circuitId, kindMask);
    }
  });

  it("refuses a genesis rule verifier whose kinds the genesis rule withdraw does not open, or with no rule withdraw", async function () {
    const f = await loadFixture(deployFixture);
    const factory = await ethers.getContractFactory("VerifierRegistry");
    const entry = async (circuitId: number, kindMask: number) => ({
      verifier: await deployPinned(pair(130 + circuitId, 3)),
      circuitId,
      statementVersion: 1,
      proofSystem: PROOF_SYSTEM,
      keyHash: ethers.id(`genesis ${circuitId}`),
      kindMask,
    });
    type Genesis = Awaited<ReturnType<typeof entry>>;
    const deploy = async (genesis: Genesis[]) =>
      factory.deploy(
        await f.timelock.getAddress(),
        DELAY,
        f.guardian.address,
        f.council.address,
        await f.registry.heldShutVerifier(),
        genesis,
      );
    const ruleWithdraw = await entry(RULE_WITHDRAW, kinds(1));
    await expect(deploy([await entry(RULE_DEPOSIT, kinds(1))]))
      .to.be.revertedWithCustomError(factory, "RuleExitNotLive")
      .withArgs(RULE_DEPOSIT);
    await expect(deploy([ruleWithdraw, await entry(RULE_DEPOSIT, kinds(1, 2))]))
      .to.be.revertedWithCustomError(factory, "KindsNotOpenable")
      .withArgs(RULE_DEPOSIT, kinds(1, 2), kinds(1));
    const accepted = await deploy([
      await entry(RULE_DEPOSIT, kinds(1)),
      ruleWithdraw,
    ]);
    expect(await accepted.liveVerifier(RULE_DEPOSIT)).to.not.equal(
      ethers.ZeroAddress,
    );
  });

  it("after the kernel freeze, adds a rule verifier into its reserved slot only after the notice, and no new id", async function () {
    const f = await loadFixture(deployFixture);
    await freezeKernel(f);
    const afterNotice = async (data: string) => {
      await expect(govern(f, data))
        .to.be.revertedWithCustomError(f.registry, "AdditionNotAnnounced")
        .withArgs(ethers.keccak256(data));
      await govern(
        f,
        f.registry.interface.encodeFunctionData("announce", [
          ethers.keccak256(data),
        ]),
      );
      return govern(f, data, POST_FREEZE_MIN_DELAY);
    };
    const registerCall = async (circuitId: number, seed: number) => {
      const p = pair(seed, RULE_LENGTH[circuitId as keyof typeof RULE_LENGTH]);
      const verifier = await deployPinned(p);
      const data = f.registry.interface.encodeFunctionData("register", [
        {
          verifier,
          circuitId,
          statementVersion: 1,
          proofSystem: PROOF_SYSTEM,
          keyHash: ethers.id(`rule ${circuitId} after the freeze`),
          kindMask: TIMELOCK_KINDS,
        },
        p.proof,
        p.statement,
      ]);
      return { verifier, data };
    };

    const ruleWithdraw = await registerCall(RULE_WITHDRAW, 93);
    await afterNotice(ruleWithdraw.data);
    await afterNotice(activateCall(f, ruleWithdraw.verifier));
    const ruleDeposit = await registerCall(RULE_DEPOSIT, 94);
    await afterNotice(ruleDeposit.data);
    await afterNotice(activateCall(f, ruleDeposit.verifier));
    expect(await f.pool.verifier(RULE_WITHDRAW)).to.equal(
      ruleWithdraw.verifier,
    );
    expect(await f.pool.verifier(RULE_DEPOSIT)).to.equal(ruleDeposit.verifier);

    const p = pair(95, 18);
    const reserved = f.registry.interface.encodeFunctionData("register", [
      {
        verifier: await deployPinned(p),
        circuitId: 7,
        statementVersion: 1,
        proofSystem: PROOF_SYSTEM,
        keyHash: ethers.id("reserved"),
        kindMask: 0,
      },
      p.proof,
      p.statement,
    ]);
    await govern(
      f,
      f.registry.interface.encodeFunctionData("announce", [
        ethers.keccak256(reserved),
      ]),
    );
    await expect(govern(f, reserved, POST_FREEZE_MIN_DELAY))
      .to.be.revertedWithCustomError(f.registry, "UnknownCircuitId")
      .withArgs(7);
  });

  it("refuses every reserved id and reports each circuit's proof-time window", async function () {
    const f = await loadFixture(deployFixture);
    const p = pair(92, 18);
    const verifier = await deployPinned(p);
    for (const id of [7, 13, 14, 15, 16]) {
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("register", [
            {
              verifier,
              circuitId: id,
              statementVersion: 1,
              proofSystem: PROOF_SYSTEM,
              keyHash: ethers.id("reserved"),
              kindMask: 0,
            },
            p.proof,
            p.statement,
          ]),
        ),
        `id ${id}`,
      )
        .to.be.revertedWithCustomError(f.registry, "UnknownCircuitId")
        .withArgs(id);
      await expect(f.registry.proofWindow(id))
        .to.be.revertedWithCustomError(f.registry, "UnknownCircuitId")
        .withArgs(id);
    }
    for (let c = 0; c < CIRCUIT_COUNT; c++)
      expect(await f.registry.proofWindow(c), `plain ${c}`).to.equal(0n);
    for (let c = 0; c < RULE_FAMILIES; c++)
      expect(await f.registry.statementLength(c | 8)).to.equal(
        await f.registry.statementLength(c),
      );
    expect(await f.registry.statementLength(POSTING)).to.equal(10n);
    expect(await f.registry.proofWindow(RULE_DEPOSIT)).to.equal(0n);
    for (const c of [9, 10, 11, 12])
      expect(await f.registry.proofWindow(c), `rule ${c}`).to.equal(900n);
  });
});
