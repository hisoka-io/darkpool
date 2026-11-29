import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  DarkPool__factory,
  type DarkPool,
  type MockERC20,
  type TimelockController,
  type VerifierRegistry,
} from "../../typechain-types";
import { b32 } from "../helpers/settlementFixtures";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const HOUR = 3600n;
const BUDGET = 72n * HOUR;
const COOLDOWN = 72n * HOUR;
const WITHDRAW = 1;
const PUBLIC_CLAIM = 5;
const WITHDRAW_MULTISIG = 6;
const EXITS = [WITHDRAW, PUBLIC_CLAIM, WITHDRAW_MULTISIG] as const;
const PROOF_SYSTEM = ethers.id("test.stub");
const GAS = { gasLimit: 3_000_000 };
const CLOSED = ["HardPauseActive", "ExitSuspended"];

let seq = 0x9000n;
const next = (): bigint => ++seq;

async function deployContract(name: string, args: unknown[] = []) {
  const c = await (await ethers.getContractFactory(name)).deploy(...args);
  await c.waitForDeployment();
  return c;
}

/** A pool whose ten slots hold distinct accept-all stubs, bound to a registry whose governor is a zero-delay Timelock. */
async function deployBudgetPool() {
  const [deployer, gov, guardian, hardPauser, pauser, user, outsider] =
    await ethers.getSigners();
  const poseidon = await deployContract("Poseidon2");
  const stubs: string[] = [];
  for (let c = 0; c < 10; c++) {
    stubs.push(await (await deployContract("StubVerifier")).getAddress());
  }
  const heldShut = await (
    await deployContract("RevertingVerifier")
  ).getAddress();
  const timelock = (await deployContract("TimelockController", [
    0,
    [gov.address],
    [gov.address],
    ethers.ZeroAddress,
  ])) as unknown as TimelockController;
  const timelockAddr = await timelock.getAddress();
  const registry = (await deployContract("VerifierRegistry", [
    timelockAddr,
    0,
    guardian.address,
    heldShut,
    stubs.map((verifier, circuitId) => ({
      verifier,
      circuitId,
      statementVersion: 1,
      proofSystem: PROOF_SYSTEM,
      keyHash: ethers.id(`key ${circuitId}`),
    })),
  ])) as unknown as VerifierRegistry;
  const factory = await ethers.getContractFactory("DarkPool", {
    libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
  });
  const proxy = await upgrades.deployProxy(
    factory,
    [
      [
        ...stubs,
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        deployer.address,
        pauser.address,
        deployer.address,
        await registry.getAddress(),
        hardPauser.address,
      ],
    ],
    {
      kind: "uups",
      initializer: "initialize",
      unsafeAllow: ["external-library-linking"],
    },
  );
  await proxy.waitForDeployment();
  const pool: DarkPool = DarkPool__factory.connect(
    await proxy.getAddress(),
    deployer,
  );
  await (await registry.bindPool(await pool.getAddress())).wait();
  const token = (await deployContract("MockERC20", [
    "Exit",
    "EXIT",
    18,
  ])) as unknown as MockERC20;
  await token.mint(deployer.address, 10n ** 24n);
  await token.approve(await pool.getAddress(), ethers.MaxUint256);
  const f = {
    deployer,
    gov,
    guardian,
    hardPauser,
    pauser,
    user,
    outsider,
    timelock,
    registry,
    pool,
    token,
    stubs,
  };
  const [cx, cy] = await pool.complianceKey();
  const pi = new Array<string>(13).fill(b32(0n));
  pi[0] = b32(cx);
  pi[1] = b32(cy);
  pi[2] = b32(next());
  pi[4] = b32(1000n);
  pi[5] = ethers.zeroPadValue(await token.getAddress(), 32);
  await (await pool.deposit("0x", pi)).wait();
  return f;
}

type Fixture = Awaited<ReturnType<typeof deployBudgetPool>>;

/** Runs `data` on the registry through the zero-delay Timelock, as the governor; `at` pins the execute block. */
async function govern(f: Fixture, data: string, at?: bigint) {
  const target = await f.registry.getAddress();
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await (
    await f.timelock
      .connect(f.gov)
      .schedule(target, 0, data, ethers.ZeroHash, salt, 0)
  ).wait();
  if (at !== undefined) await time.setNextBlockTimestamp(at);
  return f.timelock
    .connect(f.gov)
    .execute(target, 0, data, ethers.ZeroHash, salt, GAS);
}

const suspendCall = (f: Fixture, verifier: string) =>
  f.registry.interface.encodeFunctionData("suspend", [verifier]);
const liftCall = (f: Fixture, circuit: number) =>
  f.registry.interface.encodeFunctionData("liftSuspension", [circuit]);
const activateCall = (f: Fixture, verifier: string) =>
  f.registry.interface.encodeFunctionData("activate", [verifier]);

type Closer = "hardPauser" | "guardian" | "governor";

/** Closes exit `circuit` (or the hatch, for the hard pauser) as `who`. */
async function close(
  f: Fixture,
  who: Closer,
  circuit: number = WITHDRAW,
): Promise<unknown> {
  if (who === "hardPauser")
    return (await f.pool.connect(f.hardPauser).hardPause(GAS)).wait();
  const live = await f.registry.liveVerifier(circuit);
  if (who === "guardian")
    return (await f.registry.connect(f.guardian).suspend(live, GAS)).wait();
  return (await govern(f, suspendCall(f, live))).wait();
}

/** The revert a call to each exit entrypoint meets first; closed exits fail in the modifier, open ones in the body. */
async function exitReverts(f: Fixture): Promise<Record<number, string>> {
  const pool = f.pool.connect(f.user);
  const out: Record<number, string> = {};
  for (const [circuit, send] of [
    [WITHDRAW, () => pool.withdraw.staticCall("0x", [])],
    [WITHDRAW_MULTISIG, () => pool.withdrawMultisig.staticCall("0x", [])],
    [PUBLIC_CLAIM, () => pool.publicClaim.staticCall("0x", [])],
  ] as const) {
    try {
      await send();
      out[circuit] = "(none)";
    } catch (e) {
      const data = (e as { data?: string }).data;
      out[circuit] =
        typeof data === "string" && data !== "0x"
          ? (pool.interface.parseError(data)?.name ?? data.slice(0, 10))
          : "(no data)";
    }
  }
  return out;
}

async function closedExits(f: Fixture): Promise<number[]> {
  const reverts = await exitReverts(f);
  return EXITS.filter((c) => CLOSED.includes(reverts[c]));
}

async function state(f: Fixture) {
  const s = await f.pool.exitState();
  return {
    hardPausedUntil: s[0],
    nextClosureAt: s[1],
    closureEndsAt: s[5],
    suspendedExits: s[6],
  };
}

async function now(): Promise<bigint> {
  return BigInt(await time.latest());
}

/** A withdraw of `value` to the user that the stub verifier accepts: proof that the exit pays, not only that it opens. */
async function payOut(f: Fixture, value: bigint, multisig = false) {
  const [cx, cy] = await f.pool.complianceKey();
  const pi = new Array<string>(17).fill(b32(0n));
  pi[0] = b32(value);
  pi[1] = ethers.zeroPadValue(f.user.address, 32);
  pi[3] = b32(cx);
  pi[4] = b32(cy);
  pi[5] = b32(next());
  pi[6] = await f.pool.getCurrentRoot();
  pi[7] = ethers.zeroPadValue(await f.token.getAddress(), 32);
  pi[8] = b32(next());
  const before = await f.token.balanceOf(f.user.address);
  const pool = f.pool.connect(f.user);
  await (
    await (multisig
      ? pool.withdrawMultisig("0x", pi, GAS)
      : pool.withdraw("0x", pi, GAS))
  ).wait();
  expect(await f.token.balanceOf(f.user.address)).to.equal(before + value);
}

/** Every closer, under every role that may hold it, is refused in a block at `at` (default: the next second). */
async function expectNoCloserUntil(
  f: Fixture,
  nextClosureAt: bigint,
  at?: bigint,
) {
  const when = at ?? (await now()) + 1n;
  const attempt = async (send: () => Promise<unknown>) => {
    const snap: string = await ethers.provider.send("evm_snapshot", []);
    try {
      await time.setNextBlockTimestamp(when);
      await send();
    } finally {
      await ethers.provider.send("evm_revert", [snap]);
    }
  };
  await attempt(() =>
    expect(f.pool.connect(f.hardPauser).hardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
      .withArgs(nextClosureAt),
  );
  for (const c of EXITS) {
    const live = await f.registry.liveVerifier(c);
    if (await f.registry.suspensionUsed(live)) continue;
    await attempt(() =>
      expect(f.registry.connect(f.guardian).suspend(live, GAS))
        .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
        .withArgs(nextClosureAt),
    );
    await attempt(() =>
      expect(govern(f, suspendCall(f, live), when + 1n))
        .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
        .withArgs(nextClosureAt),
    );
    expect(await f.registry.suspensionUsed(live)).to.equal(false);
  }
}

/** Registers and activates a replacement for exit circuit `c` through the governor. */
async function replace(f: Fixture, c: number): Promise<string> {
  const statement = Array.from(
    { length: Number(await f.registry.statementLength(c)) },
    (_, i) => b32(BigInt(i) + 7n),
  );
  const proof = ethers.hexlify(ethers.randomBytes(64));
  const verifier = await (
    await deployContract("PinnedProofVerifier", [
      ethers.keccak256(proof),
      ethers.keccak256(ethers.concat(statement)),
    ])
  ).getAddress();
  await (
    await govern(
      f,
      f.registry.interface.encodeFunctionData("register", [
        {
          verifier,
          circuitId: c,
          statementVersion: 1,
          proofSystem: PROOF_SYSTEM,
          keyHash: ethers.id(`replacement ${verifier}`),
        },
        proof,
        statement,
      ]),
    )
  ).wait();
  await (await govern(f, activateCall(f, verifier))).wait();
  return verifier;
}

describe("Shared exit budget: the hard pause and every exit suspension draw on one 72 h episode", function () {
  this.timeout(300_000);

  it("a suspension shuts only its circuit, keeps the live verifier in the slot, and reopens it by itself at the episode end", async function () {
    const f = await loadFixture(deployBudgetPool);
    const live = await f.registry.liveVerifier(WITHDRAW);
    await close(f, "guardian", WITHDRAW);
    const start = await now();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(start + BUDGET);
    expect(s.nextClosureAt).to.equal(start + BUDGET + COOLDOWN);
    expect(s.suspendedExits).to.equal(1n << BigInt(WITHDRAW));
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    expect(await f.pool.verifier(WITHDRAW)).to.equal(live);
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);
    await payOut(f, 1n, true);
    await expect(f.pool.connect(f.user).withdraw.staticCall("0x", []))
      .to.be.revertedWithCustomError(f.pool, "ExitSuspended")
      .withArgs(WITHDRAW, start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 2n);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("hard pause, then an exit suspension one minute before its end: the suspension ends with it", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPauser");
    const start = await now();
    await time.increaseTo(start + BUDGET - 60n);
    await close(f, "guardian", WITHDRAW);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await time.increaseTo(start + BUDGET - 1n);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 3n);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
  });

  it("withdraw, then withdraw_multisig, then public_claim suspended a day apart all reopen at the first one's start plus 72 h", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "guardian", WITHDRAW);
    const start = await now();
    await time.increase(24n * HOUR);
    await close(f, "governor", WITHDRAW_MULTISIG);
    await time.increase(24n * HOUR);
    await close(f, "guardian", PUBLIC_CLAIM);
    for (const c of EXITS) {
      expect(await f.registry.suspendedUntil(c), `circuit ${c}`).to.equal(
        start + BUDGET,
      );
    }
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await time.increaseTo(start + BUDGET - 1n);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 4n, true);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
    await time.increaseTo(start + BUDGET + COOLDOWN);
    await close(f, "hardPauser");
  });

  it("suspend, early lift, then any other closure inside the cooldown is refused; inside a still-running episode it only joins", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "guardian", WITHDRAW);
    await time.increase(HOUR);
    await (await govern(f, liftCall(f, WITHDRAW))).wait();
    const liftedAt = await now();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(liftedAt);
    expect(s.nextClosureAt).to.equal(liftedAt + COOLDOWN);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectNoCloserUntil(f, liftedAt + COOLDOWN);
    await expectNoCloserUntil(f, liftedAt + COOLDOWN, liftedAt + COOLDOWN - 2n);

    await time.increaseTo(liftedAt + COOLDOWN);
    await close(f, "guardian", WITHDRAW_MULTISIG);
    const start = await now();
    await close(f, "hardPauser");
    await (await govern(f, liftCall(f, WITHDRAW_MULTISIG))).wait();
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    await time.increase(HOUR);
    await close(f, "governor", PUBLIC_CLAIM);
    expect(await f.registry.suspendedUntil(PUBLIC_CLAIM)).to.equal(
      start + BUDGET,
    );
    expect((await state(f)).hardPausedUntil).to.equal(start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 5n);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("hard pause, early lift, then a suspension inside the cooldown is refused", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPauser");
    await time.increase(2n * HOUR);
    await (await f.pool.connect(f.hardPauser).liftHardPause(GAS)).wait();
    const liftedAt = await now();
    expect((await state(f)).nextClosureAt).to.equal(liftedAt + COOLDOWN);
    await expectNoCloserUntil(f, liftedAt + COOLDOWN);
    await time.setNextBlockTimestamp(liftedAt + COOLDOWN);
    await close(f, "guardian", WITHDRAW);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(
      liftedAt + COOLDOWN + BUDGET,
    );
  });

  it("a suspension left from an expired episode does not carry into the next: lifting that episode's hard pause opens every exit and ends it", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "guardian", WITHDRAW);
    const first = await now();
    await time.increaseTo(first + BUDGET + COOLDOWN);
    await close(f, "hardPauser");
    const start = await now();
    expect((await state(f)).suspendedExits).to.equal(0n);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await (await f.pool.connect(f.hardPauser).liftHardPause(GAS)).wait();
    const liftedAt = await now();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(liftedAt);
    expect(s.nextClosureAt).to.equal(liftedAt + COOLDOWN);
    expect(liftedAt).to.be.lessThan(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
    await payOut(f, 10n);
    await expectNoCloserUntil(f, liftedAt + COOLDOWN);
  });

  it("lifting the hard pause early leaves a running suspension, and the episode, to its own end", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "guardian", PUBLIC_CLAIM);
    const start = await now();
    await close(f, "hardPauser");
    await (await f.pool.connect(f.hardPauser).liftHardPause(GAS)).wait();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(start + BUDGET);
    expect(s.nextClosureAt).to.equal(start + BUDGET + COOLDOWN);
    expect(await closedExits(f)).to.deep.equal([PUBLIC_CLAIM]);
    await close(f, "hardPauser");
    expect((await state(f)).hardPausedUntil).to.equal(start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 6n);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("a replacement activated mid-episode reopens its circuit, and suspending the replacement only rejoins the same episode", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPauser");
    const start = await now();
    await close(f, "guardian", WITHDRAW);
    await time.increase(10n * HOUR);
    const replacement = await replace(f, WITHDRAW);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
    expect((await state(f)).suspendedExits).to.equal(0n);
    await time.increase(10n * HOUR);
    await (
      await f.registry.connect(f.guardian).suspend(replacement, GAS)
    ).wait();
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 7n, true);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
  });

  it("a replacement that ends the episode's last closure starts the cooldown, so its own suspension is refused", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "guardian", WITHDRAW);
    await time.increase(HOUR);
    const replacement = await replace(f, WITHDRAW);
    const endedAt = await now();
    expect((await state(f)).nextClosureAt).to.equal(endedAt + COOLDOWN);
    await expect(f.registry.connect(f.guardian).suspend(replacement, GAS))
      .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
      .withArgs(endedAt + COOLDOWN);
    expect(await f.registry.suspensionUsed(replacement)).to.equal(false);
  });

  const CLOSERS: readonly { who: Closer; circuit: number }[] = [
    { who: "hardPauser", circuit: WITHDRAW },
    { who: "guardian", circuit: WITHDRAW },
    { who: "governor", circuit: WITHDRAW_MULTISIG },
    { who: "guardian", circuit: PUBLIC_CLAIM },
  ];
  const permutations = <T>(xs: readonly T[]): T[][] =>
    xs.length <= 1
      ? [[...xs]]
      : xs.flatMap((x, i) =>
          permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [
            x,
            ...p,
          ]),
        );

  it("every order of every closer and role (24 orders, 20 h apart) keeps every exit shut no later than the first closure plus 72 h", async function () {
    for (const order of permutations(CLOSERS)) {
      const f = await loadFixture(deployBudgetPool);
      const label = order.map((o) => `${o.who}:${o.circuit}`).join(" > ");
      let start = 0n;
      for (const step of order) {
        if (start !== 0n) await time.increase(20n * HOUR);
        await close(f, step.who, step.circuit);
        if (start === 0n) start = await now();
        expect(
          (await state(f)).closureEndsAt,
          `${label}: episode end`,
        ).to.equal(start + BUDGET);
      }
      expect(await closedExits(f), label).to.deep.equal([...EXITS]);
      await time.increaseTo(start + BUDGET - 1n);
      expect(await closedExits(f), label).to.deep.equal([...EXITS]);
      await time.increaseTo(start + BUDGET);
      expect(await closedExits(f), label).to.deep.equal([]);
    }
  });

  it("each closer under each role is refused through the whole cooldown and allowed again at its end", async function () {
    for (const first of CLOSERS) {
      const f = await deployBudgetPool();
      await close(f, first.who, first.circuit);
      const start = await now();
      await time.increaseTo(start + BUDGET);
      await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
      await expectNoCloserUntil(
        f,
        start + BUDGET + COOLDOWN,
        start + BUDGET + COOLDOWN - 2n,
      );
      await time.setNextBlockTimestamp(start + BUDGET + COOLDOWN);
      await close(f, "hardPauser");
      expect((await state(f)).closureEndsAt).to.equal(
        start + BUDGET + COOLDOWN + BUDGET,
      );
    }
  });

  it("opening stays free: the governor lifts and activates, and the hard pauser lifts, at any moment of an episode", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPauser");
    await close(f, "guardian", WITHDRAW);
    await close(f, "guardian", PUBLIC_CLAIM);
    await (await govern(f, liftCall(f, WITHDRAW))).wait();
    await replace(f, PUBLIC_CLAIM);
    await (await f.pool.connect(f.hardPauser).liftHardPause(GAS)).wait();
    expect(await closedExits(f)).to.deep.equal([]);
    await payOut(f, 8n);
  });

  it("the pool suspends only an exit circuit and only for the registry; a refused suspension records nothing", async function () {
    const f = await loadFixture(deployBudgetPool);
    const registryAddr = await f.registry.getAddress();
    await ethers.provider.send("hardhat_impersonateAccount", [registryAddr]);
    await ethers.provider.send("hardhat_setBalance", [
      registryAddr,
      "0x56BC75E2D63100000",
    ]);
    const asRegistry = f.pool.connect(await ethers.getSigner(registryAddr));
    for (const c of [0, 2, 3, 4, 7, 8, 9]) {
      await expect(asRegistry.setVerifier(c, ethers.ZeroAddress, GAS))
        .to.be.revertedWithCustomError(f.pool, "NotExitCircuit")
        .withArgs(c);
    }
    await expect(
      asRegistry.setVerifier(10, ethers.ZeroAddress, GAS),
    ).to.be.revertedWithCustomError(f.pool, "NotExitCircuit");
    await ethers.provider.send("hardhat_stopImpersonatingAccount", [
      registryAddr,
    ]);
    for (const who of [f.deployer, f.guardian, f.hardPauser, f.user]) {
      await expect(
        f.pool.connect(who).setVerifier(WITHDRAW, ethers.ZeroAddress, GAS),
      ).to.be.revertedWithCustomError(
        f.pool,
        "AccessControlUnauthorizedAccount",
      );
    }
    expect((await state(f)).closureEndsAt).to.equal(0n);

    await close(f, "hardPauser");
    await (await f.pool.connect(f.hardPauser).liftHardPause(GAS)).wait();
    const live = await f.registry.liveVerifier(WITHDRAW);
    await expect(
      f.registry.connect(f.guardian).suspend(live, GAS),
    ).to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown");
    expect(await f.registry.suspensionUsed(live)).to.equal(false);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
    expect((await state(f)).suspendedExits).to.equal(0n);
  });

  it("the registry refuses a pool that reports a closure end outside now..now + 72 h", async function () {
    const [, , guardian] = await ethers.getSigners();
    const timelock = await deployContract("TimelockController", [
      0,
      [guardian.address],
      [guardian.address],
      ethers.ZeroAddress,
    ]);
    const live = await (await deployContract("StubVerifier")).getAddress();
    const heldShut = await (
      await deployContract("RevertingVerifier")
    ).getAddress();
    const registry = (await deployContract("VerifierRegistry", [
      await timelock.getAddress(),
      0,
      guardian.address,
      heldShut,
      [
        {
          verifier: live,
          circuitId: WITHDRAW,
          statementVersion: 1,
          proofSystem: PROOF_SYSTEM,
          keyHash: ethers.id("withdraw"),
        },
      ],
    ])) as unknown as VerifierRegistry;
    const pool = await ethers.getContractAt(
      "MisreportingExitPool",
      await (await deployContract("MisreportingExitPool")).getAddress(),
    );
    for (let c = 0; c < 10; c++) {
      await pool.seed(c, c === WITHDRAW ? live : heldShut);
    }
    await (await registry.bindPool(await pool.getAddress())).wait();
    const asGuardian = registry.connect(guardian);
    for (const offset of [0n, BUDGET + 1n, -1n]) {
      const t = (await now()) + 10n;
      await pool.setReportedEnd(t + offset);
      await time.setNextBlockTimestamp(t);
      await expect(asGuardian.suspend(live, GAS))
        .to.be.revertedWithCustomError(registry, "SuspensionOutOfBounds")
        .withArgs(WITHDRAW, t + offset);
    }
    const t = (await now()) + 10n;
    await pool.setReportedEnd(t + BUDGET);
    await time.setNextBlockTimestamp(t);
    await (await asGuardian.suspend(live, GAS)).wait();
    expect(await registry.suspendedUntil(WITHDRAW)).to.equal(t + BUDGET);
  });

  it("a soft pause under a suspension keeps the other exits on the metered hatch, and the suspended one shut", async function () {
    const f = await loadFixture(deployBudgetPool);
    await (await f.pool.connect(f.pauser).pause(GAS)).wait();
    await close(f, "guardian", WITHDRAW);
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);
    await payOut(f, 9n, true);
    const reverts = await exitReverts(f);
    expect(reverts[WITHDRAW]).to.equal("ExitSuspended");
    expect(reverts[WITHDRAW_MULTISIG]).to.equal("InvalidInputsLength");
  });
});
