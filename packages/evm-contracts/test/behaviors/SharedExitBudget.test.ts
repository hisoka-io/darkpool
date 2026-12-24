import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  DarkPool__factory,
  type DarkPool,
  type Keystore,
  type MockERC20,
  type TimelockController,
  type VerifierRegistry,
} from "../../typechain-types";
import { keyGate, keyGateEntry } from "../helpers/complianceKey";
import { b32 } from "../helpers/settlementFixtures";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import {
  CIRCUIT,
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
  assetId,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { poolGuards } from "../helpers/poolGuards";

const HOUR = 3600n;
const BUDGET = 72n * HOUR;
const COOLDOWN = 72n * HOUR;
const WITHDRAW = 1;
const EXITS = [WITHDRAW] as const;
const PROOF_SYSTEM = ethers.id("test.stub");
const GAS = { gasLimit: 3_000_000 };
const CLOSED = ["HardPauseActive", "ExitSuspended"];
/** exitReverts' key for withdrawFee, which runs on the withdraw circuit. */
const FEE = -1;

async function deployContract(name: string, args: unknown[] = []) {
  const c = await (await ethers.getContractFactory(name)).deploy(...args);
  await c.waitForDeployment();
  return c;
}

/** A pool whose five slots hold distinct accept-all stubs, bound to a registry whose governor is a zero-delay Timelock,
 *  with a standby keystore the governor set there for the council's failover. */
async function deployBudgetPool() {
  const [deployer, gov, guardian, council, user, outsider] =
    await ethers.getSigners();
  const poseidon = await deployContract("Poseidon2");
  const stubs: string[] = [];
  for (let c = 0; c < 6; c++) {
    stubs.push(await (await deployContract("StubVerifier")).getAddress());
  }
  const keystore = (await deployContract("Keystore", [
    stubs[0],
    stubs[0],
    KEYSTORE_WINDOW,
  ])) as unknown as Keystore;
  const standby = (await deployContract("SeededKeystore", [
    stubs[0],
    stubs[0],
    KEYSTORE_WINDOW,
    await keystore.getAddress(),
    await keystore.currentRoot(),
  ])) as unknown as Keystore;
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
  const gate = await keyGate(COMPLIANCE_PK);
  const registry = (await deployContract("VerifierRegistry", [
    timelockAddr,
    0,
    guardian.address,
    council.address,
    heldShut,
    [
      ...stubs.map((verifier, circuitId) => ({
        verifier,
        circuitId,
        statementVersion: 1,
        proofSystem: PROOF_SYSTEM,
        keyHash: ethers.id(`key ${circuitId}`),
        kindMask: 0,
      })),
      keyGateEntry(gate[0], PROOF_SYSTEM),
    ],
  ])) as unknown as VerifierRegistry;
  const factory = await ethers.getContractFactory("DarkPool", {
    libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
  });
  const proxy = await upgrades.deployProxy(
    factory,
    [
      [
        ...stubs,
        await keystore.getAddress(),
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        deployer.address,
        guardian.address,
        deployer.address,
        await registry.getAddress(),
        council.address,
        ...gate,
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
    council,
    pauser: guardian,
    user,
    outsider,
    timelock,
    registry,
    pool,
    token,
    stubs,
    keystore,
    standby,
    asset: assetId(
      await token.getAddress(),
      (await ethers.provider.getNetwork()).chainId,
    ),
  };
  await (
    await pool.deposit(
      "0x",
      await depositStatement(pool, await token.getAddress(), 1000n),
      OPEN_CONTEXT,
    )
  ).wait();
  await (await pool.checkpoint()).wait();
  const target = await registry.getAddress();
  const setStandby = registry.interface.encodeFunctionData(
    "setStandbyKeystore",
    [await standby.getAddress(), true],
  );
  await (
    await timelock
      .connect(gov)
      .schedule(target, 0, setStandby, ethers.ZeroHash, ethers.ZeroHash, 0)
  ).wait();
  await (
    await timelock
      .connect(gov)
      .execute(target, 0, setStandby, ethers.ZeroHash, ethers.ZeroHash)
  ).wait();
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

type Closer = "hardPause" | "suspend" | "failover";

/** The security council closes every exit (hard pause), exit `circuit` alone (suspension), or switches spends to the
 *  governor's standby keystore (failover, which shuts nothing while the standby answers). */
async function close(
  f: Fixture,
  how: Closer,
  circuit: number = WITHDRAW,
): Promise<unknown> {
  if (how === "hardPause")
    return (await f.pool.connect(f.council).hardPause(GAS)).wait();
  if (how === "failover")
    return (await f.registry.connect(f.council).failoverKeystore(GAS)).wait();
  const live = await f.registry.liveVerifier(circuit);
  return (await f.registry.connect(f.council).suspend(live, GAS)).wait();
}

async function spendKeystore(f: Fixture): Promise<string> {
  const [keystore] = await f.pool.spendContext();
  return keystore;
}

/** The revert a call to each exit entrypoint meets first; closed exits fail in the modifier, open ones in the body. */
async function exitReverts(f: Fixture): Promise<Record<number, string>> {
  const pool = f.pool.connect(f.user);
  const out: Record<number, string> = {};
  for (const [circuit, send] of [
    [
      WITHDRAW,
      () => pool.withdraw.staticCall("0x", [], OPEN_CONTEXT, ethers.ZeroHash),
    ],
    [
      FEE,
      () =>
        pool.withdrawFee.staticCall("0x", [], OPEN_CONTEXT, ethers.ZeroHash),
    ],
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

/** The exit circuits shut now; the fee withdraw shares the withdraw circuit's hatch class, so it must agree. */
async function closedExits(f: Fixture): Promise<number[]> {
  const reverts = await exitReverts(f);
  expect(
    CLOSED.includes(reverts[FEE]),
    `withdrawFee (${reverts[FEE]}) against withdraw (${reverts[WITHDRAW]})`,
  ).to.equal(CLOSED.includes(reverts[WITHDRAW]));
  return EXITS.filter((c) => CLOSED.includes(reverts[c]));
}

async function state(f: Fixture) {
  const s = await poolGuards(f.pool).exitState();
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

/** A withdraw of `value` to the user that the stub verifier accepts, against the keystore spends read now: proof that
 *  the exit pays, not only that it opens. */
async function payOut(f: Fixture, value: bigint, at?: bigint) {
  const keystore = await ethers.getContractAt(
    "Keystore",
    await spendKeystore(f),
  );
  const words = await currentSpendWords(
    f.pool,
    keystore as unknown as Keystore,
  );
  // A withdraw mined at a pinned timestamp dates its proof there too, inside the keystore's window.
  if (at !== undefined) words.timeWord = ((words.timeWord >> 64n) << 64n) | at;
  const pi = spendStatement(CIRCUIT.WITHDRAW, words, {
    recipient: f.user.address,
    value,
    asset: f.asset,
    intent: ethers.ZeroHash,
  });
  const before = await f.token.balanceOf(f.user.address);
  await (
    await f.pool
      .connect(f.user)
      .withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash, GAS)
  ).wait();
  expect(await f.token.balanceOf(f.user.address)).to.equal(before + value);
}

/** Every closer the council holds is refused in a block at `at` (default: the next second). */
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
    expect(f.pool.connect(f.council).hardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
      .withArgs(nextClosureAt),
  );
  await attempt(() =>
    expect(f.registry.connect(f.council).failoverKeystore(GAS))
      .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
      .withArgs(nextClosureAt),
  );
  for (const c of EXITS) {
    const live = await f.registry.liveVerifier(c);
    if (await f.registry.suspensionUsed(live)) continue;
    await attempt(() =>
      expect(f.registry.connect(f.council).suspend(live, GAS))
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
          kindMask: 0,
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
    await close(f, "suspend", WITHDRAW);
    const start = await now();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(start + BUDGET);
    expect(s.nextClosureAt).to.equal(start + BUDGET + COOLDOWN);
    expect(s.suspendedExits).to.equal(1n << BigInt(WITHDRAW));
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    expect(await f.pool.verifier(WITHDRAW)).to.equal(live);
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);
    await expect(
      f.pool
        .connect(f.user)
        .withdraw.staticCall("0x", [], OPEN_CONTEXT, ethers.ZeroHash),
    )
      .to.be.revertedWithCustomError(f.pool, "ExitSuspended")
      .withArgs(WITHDRAW, start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 2n, start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("hard pause, then an exit suspension one minute before its end: the suspension ends with it", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPause");
    const start = await now();
    await time.increaseTo(start + BUDGET - 60n);
    await close(f, "suspend", WITHDRAW);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await time.increaseTo(start + BUDGET - 1n);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 3n, start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
  });

  it("a failover a day after a suspension joins its episode: spends read the standby until the end, then it lapses", async function () {
    const f = await loadFixture(deployBudgetPool);
    const initial = await spendKeystore(f);
    await close(f, "suspend", WITHDRAW);
    const start = await now();
    await time.increase(24n * HOUR);
    await close(f, "failover");
    expect(await spendKeystore(f)).to.equal(await f.standby.getAddress());
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    // Lifting the suspension leaves the failover running, so the episode keeps its end.
    await (await govern(f, liftCall(f, WITHDRAW))).wait();
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
    await payOut(f, 4n);
    await time.increaseTo(start + BUDGET - 1n);
    expect(await spendKeystore(f)).to.equal(await f.standby.getAddress());
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 4n, start + BUDGET);
    expect(await spendKeystore(f)).to.equal(initial);
    await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
    await time.increaseTo(start + BUDGET + COOLDOWN);
    await close(f, "hardPause");
  });

  it("suspend, early lift, then any other closure inside the cooldown is refused; inside a still-running episode it only joins", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "suspend", WITHDRAW);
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
    await close(f, "failover");
    const start = await now();
    await close(f, "hardPause");
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    await time.increase(HOUR);
    await (await f.pool.connect(f.council).liftHardPause(GAS)).wait();
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
    await close(f, "hardPause");
    expect((await state(f)).hardPausedUntil).to.equal(start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 5n, start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("hard pause, early lift, then a suspension inside the cooldown is refused", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPause");
    await time.increase(2n * HOUR);
    await (await f.pool.connect(f.council).liftHardPause(GAS)).wait();
    const liftedAt = await now();
    expect((await state(f)).nextClosureAt).to.equal(liftedAt + COOLDOWN);
    await expectNoCloserUntil(f, liftedAt + COOLDOWN);
    await time.setNextBlockTimestamp(liftedAt + COOLDOWN);
    await close(f, "suspend", WITHDRAW);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(
      liftedAt + COOLDOWN + BUDGET,
    );
  });

  it("a suspension left from an expired episode does not carry into the next: lifting that episode's hard pause opens every exit and ends it", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "suspend", WITHDRAW);
    const first = await now();
    await time.increaseTo(first + BUDGET + COOLDOWN);
    await close(f, "hardPause");
    const start = await now();
    expect((await state(f)).suspendedExits).to.equal(0n);
    expect(await closedExits(f)).to.deep.equal([...EXITS]);
    await (await f.pool.connect(f.council).liftHardPause(GAS)).wait();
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
    await close(f, "suspend", WITHDRAW);
    const start = await now();
    await close(f, "hardPause");
    await (await f.pool.connect(f.council).liftHardPause(GAS)).wait();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(start + BUDGET);
    expect(s.nextClosureAt).to.equal(start + BUDGET + COOLDOWN);
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);
    await close(f, "hardPause");
    expect((await state(f)).hardPausedUntil).to.equal(start + BUDGET);
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 6n, start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("a replacement activated mid-episode reopens its circuit, and suspending the replacement only rejoins the same episode", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPause");
    const start = await now();
    await close(f, "suspend", WITHDRAW);
    await time.increase(10n * HOUR);
    const replacement = await replace(f, WITHDRAW);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
    expect((await state(f)).suspendedExits).to.equal(0n);
    await time.increase(10n * HOUR);
    await (
      await f.registry.connect(f.council).suspend(replacement, GAS)
    ).wait();
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    // The live verifier is now the pinned replacement, which takes only its own proof: the exit opens, shown by
    // where a call fails, not by a payout.
    await time.increaseTo(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectNoCloserUntil(f, start + BUDGET + COOLDOWN);
  });

  it("a replacement that ends the episode's last closure starts the cooldown, so its own suspension is refused", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "suspend", WITHDRAW);
    await time.increase(HOUR);
    const replacement = await replace(f, WITHDRAW);
    const endedAt = await now();
    expect((await state(f)).nextClosureAt).to.equal(endedAt + COOLDOWN);
    await expect(f.registry.connect(f.council).suspend(replacement, GAS))
      .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
      .withArgs(endedAt + COOLDOWN);
    expect(await f.registry.suspensionUsed(replacement)).to.equal(false);
  });

  const CLOSERS: readonly { who: Closer; circuit: number }[] = [
    { who: "hardPause", circuit: WITHDRAW },
    { who: "suspend", circuit: WITHDRAW },
    { who: "failover", circuit: WITHDRAW },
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

  it("every order of every closer and role (6 orders, 20 h apart) keeps every exit shut and the failover running no later than the first closure plus 72 h", async function () {
    for (const order of permutations(CLOSERS)) {
      const f = await loadFixture(deployBudgetPool);
      const initial = await spendKeystore(f);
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
      expect(await spendKeystore(f), label).to.equal(
        await f.standby.getAddress(),
      );
      await time.increaseTo(start + BUDGET);
      expect(await closedExits(f), label).to.deep.equal([]);
      expect(await spendKeystore(f), label).to.equal(initial);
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
      await close(f, "hardPause");
      expect((await state(f)).closureEndsAt).to.equal(
        start + BUDGET + COOLDOWN + BUDGET,
      );
    }
  });

  it("opening stays free: the governor lifts and activates, and the council lifts, at any moment of an episode", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "hardPause");
    await close(f, "suspend", WITHDRAW);
    await close(f, "failover");
    await (await govern(f, liftCall(f, WITHDRAW))).wait();
    await replace(f, WITHDRAW);
    await (await f.pool.connect(f.council).liftHardPause(GAS)).wait();
    expect(await closedExits(f)).to.deep.equal([]);
    expect(await spendKeystore(f)).to.equal(await f.standby.getAddress());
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
    for (const c of [0, 2, 3, 4]) {
      await expect(asRegistry.setVerifier(c, ethers.ZeroAddress, GAS))
        .to.be.revertedWithCustomError(f.pool, "NotExitCircuit")
        .withArgs(c);
    }
    await expect(
      asRegistry.setVerifier(5, ethers.ZeroAddress, GAS),
    ).to.be.revertedWithCustomError(f.pool, "NotExitCircuit");
    await ethers.provider.send("hardhat_stopImpersonatingAccount", [
      registryAddr,
    ]);
    for (const who of [f.deployer, f.guardian, f.council, f.user]) {
      await expect(
        f.pool.connect(who).setVerifier(WITHDRAW, ethers.ZeroAddress, GAS),
      ).to.be.revertedWithCustomError(
        f.pool,
        "AccessControlUnauthorizedAccount",
      );
    }
    expect((await state(f)).closureEndsAt).to.equal(0n);

    await close(f, "hardPause");
    await (await f.pool.connect(f.council).liftHardPause(GAS)).wait();
    const live = await f.registry.liveVerifier(WITHDRAW);
    await expect(
      f.registry.connect(f.council).suspend(live, GAS),
    ).to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown");
    expect(await f.registry.suspensionUsed(live)).to.equal(false);
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
    expect((await state(f)).suspendedExits).to.equal(0n);
  });

  it("the registry refuses a pool that reports a closure end outside now..now + 72 h", async function () {
    const [, , guardian, council] = await ethers.getSigners();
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
      council.address,
      heldShut,
      [
        {
          verifier: live,
          circuitId: WITHDRAW,
          statementVersion: 1,
          proofSystem: PROOF_SYSTEM,
          keyHash: ethers.id("withdraw"),
          kindMask: 0,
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
    await pool.setHardPauser(council.address, true);
    await (await registry.bindPool(await pool.getAddress())).wait();
    const asCouncil = registry.connect(council);
    for (const offset of [0n, BUDGET + 1n, -1n]) {
      const t = (await now()) + 10n;
      await pool.setReportedEnd(t + offset);
      await time.setNextBlockTimestamp(t);
      await expect(asCouncil.suspend(live, GAS))
        .to.be.revertedWithCustomError(registry, "SuspensionOutOfBounds")
        .withArgs(WITHDRAW, t + offset);
    }
    const t = (await now()) + 10n;
    await pool.setReportedEnd(t + BUDGET);
    await time.setNextBlockTimestamp(t);
    await (await asCouncil.suspend(live, GAS)).wait();
    expect(await registry.suspendedUntil(WITHDRAW)).to.equal(t + BUDGET);
  });

  it("a soft pause under a suspension keeps withdraw and the fee withdraw shut, and both reopen to the metered hatch", async function () {
    const f = await loadFixture(deployBudgetPool);
    await (await f.pool.connect(f.pauser).pause(GAS)).wait();
    await close(f, "suspend", WITHDRAW);
    const start = await now();
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);
    const reverts = await exitReverts(f);
    expect(reverts[WITHDRAW]).to.equal("ExitSuspended");
    expect(reverts[FEE]).to.equal("ExitSuspended");
    await time.setNextBlockTimestamp(start + BUDGET);
    await payOut(f, 9n, start + BUDGET);
    expect(await f.pool.paused()).to.equal(true);
  });
});

describe("Signer split: every exit-closing switch belongs to the security council", function () {
  this.timeout(300_000);

  /** Every way a guardian could start, join, extend or lift a closure, each with its exact revert. */
  async function expectGuardianLocked(f: Fixture) {
    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    const before = await state(f);
    const g = f.guardian.address;
    await expect(f.pool.connect(f.guardian).hardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount")
      .withArgs(g, hardRole);
    await expect(f.pool.connect(f.guardian).liftHardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount")
      .withArgs(g, hardRole);
    await expect(f.registry.connect(f.guardian).failoverKeystore(GAS))
      .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
      .withArgs(g);
    for (const c of EXITS) {
      const live = await f.registry.liveVerifier(c);
      await expect(f.registry.connect(f.guardian).suspend(live, GAS))
        .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
        .withArgs(g);
      await expect(
        f.registry.connect(f.guardian).remove(live, GAS),
      ).to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected");
      const until = await f.registry.suspendedUntil(c);
      if (until > (await now())) {
        await expect(f.registry.connect(f.guardian).liftSuspension(c, GAS))
          .to.be.revertedWithCustomError(f.registry, "SuspensionRunning")
          .withArgs(c, until);
      }
    }
    expect(await state(f)).to.deep.equal(before);
  }

  it("a guardian alone can neither start, join, extend nor lift a closure", async function () {
    const f = await loadFixture(deployBudgetPool);
    await expectGuardianLocked(f);
    expect((await state(f)).closureEndsAt).to.equal(0n);
    expect(await closedExits(f)).to.deep.equal([]);

    await close(f, "suspend", WITHDRAW);
    const start = await now();
    await time.increase(HOUR);
    await expectGuardianLocked(f);
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);

    await close(f, "hardPause");
    await time.increase(HOUR);
    await expectGuardianLocked(f);
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);

    await time.increaseTo(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
    await expectGuardianLocked(f);
    await time.increaseTo(start + BUDGET + COOLDOWN);
    await expectGuardianLocked(f);
    expect((await state(f)).closureEndsAt).to.equal(start + BUDGET);
  });

  it("the governor holds no closing switch: its suspension reverts through the Timelock", async function () {
    const f = await loadFixture(deployBudgetPool);
    for (const c of EXITS) {
      const live = await f.registry.liveVerifier(c);
      await expect(govern(f, suspendCall(f, live)))
        .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
        .withArgs(await f.timelock.getAddress());
    }
    expect((await state(f)).closureEndsAt).to.equal(0n);
  });

  it("the council lifts its own suspension early, which ends the episode and starts the cooldown", async function () {
    const f = await loadFixture(deployBudgetPool);
    await close(f, "suspend", WITHDRAW);
    await time.increase(HOUR);
    await (
      await f.registry.connect(f.council).liftSuspension(WITHDRAW, GAS)
    ).wait();
    const liftedAt = await now();
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(liftedAt);
    expect(s.nextClosureAt).to.equal(liftedAt + COOLDOWN);
    expect(await closedExits(f)).to.deep.equal([]);
  });

  it("the guardian's soft pause never closes an exit and never touches the closure budget", async function () {
    const f = await loadFixture(deployBudgetPool);
    await (await f.pool.connect(f.pauser).pause(GAS)).wait();
    expect(await f.pool.paused()).to.equal(true);
    expect(await closedExits(f)).to.deep.equal([]);
    await payOut(f, 11n);
    await payOut(f, 12n);
    const s = await state(f);
    expect(s.closureEndsAt).to.equal(0n);
    expect(s.nextClosureAt).to.equal(0n);
    await close(f, "hardPause");
    expect((await state(f)).closureEndsAt).to.equal((await now()) + BUDGET);
  });

  it("the registry refuses a council that is zero, the guardian or the governor", async function () {
    const f = await loadFixture(deployBudgetPool);
    const timelockAddr = await f.timelock.getAddress();
    const heldShut = await f.registry.heldShutVerifier();
    const factory = await ethers.getContractFactory("VerifierRegistry");
    const build = (council: string) =>
      factory.deploy(
        timelockAddr,
        0,
        f.guardian.address,
        council,
        heldShut,
        [],
      );
    await expect(build(ethers.ZeroAddress)).to.be.revertedWithCustomError(
      factory,
      "ZeroAddress",
    );
    for (const council of [f.guardian.address, timelockAddr]) {
      await expect(build(council))
        .to.be.revertedWithCustomError(factory, "CouncilNotSeparate")
        .withArgs(council);
    }
  });

  it("bindPool refuses a pool whose hard pause is not the council's, or is also the guardian's", async function () {
    const [, , guardian, council] = await ethers.getSigners();
    const timelock = await deployContract("TimelockController", [
      0,
      [guardian.address],
      [guardian.address],
      ethers.ZeroAddress,
    ]);
    const heldShut = await (
      await deployContract("RevertingVerifier")
    ).getAddress();
    const fresh = async () => {
      const registry = (await deployContract("VerifierRegistry", [
        await timelock.getAddress(),
        0,
        guardian.address,
        council.address,
        heldShut,
        [],
      ])) as unknown as VerifierRegistry;
      const pool = await ethers.getContractAt(
        "MisreportingExitPool",
        await (await deployContract("MisreportingExitPool")).getAddress(),
      );
      for (let c = 0; c < 10; c++) await pool.seed(c, heldShut);
      return { registry, pool };
    };
    const a = await fresh();
    await expect(a.registry.bindPool(await a.pool.getAddress()))
      .to.be.revertedWithCustomError(a.registry, "CouncilNotHardPauser")
      .withArgs(council.address);
    await a.pool.setHardPauser(guardian.address, true);
    await expect(a.registry.bindPool(await a.pool.getAddress()))
      .to.be.revertedWithCustomError(a.registry, "CouncilNotHardPauser")
      .withArgs(council.address);
    await a.pool.setHardPauser(council.address, true);
    await expect(a.registry.bindPool(await a.pool.getAddress()))
      .to.be.revertedWithCustomError(a.registry, "GuardianIsHardPauser")
      .withArgs(guardian.address);
    expect(await a.registry.pool()).to.equal(ethers.ZeroAddress);

    const b = await fresh();
    await b.pool.setHardPauser(council.address, true);
    await (await b.registry.bindPool(await b.pool.getAddress())).wait();
    expect(await b.registry.pool()).to.equal(await b.pool.getAddress());
  });

  it("the governor rotates the council only once the old one lost the hard pause, never to the guardian or governor; the old council is then refused", async function () {
    const f = await loadFixture(deployBudgetPool);
    const timelockAddr = await f.timelock.getAddress();
    const rotate = (council: string) =>
      govern(
        f,
        f.registry.interface.encodeFunctionData("setSecurityCouncil", [
          council,
        ]),
      );
    for (const who of [f.guardian, f.council, f.outsider]) {
      await expect(
        f.registry.connect(who).setSecurityCouncil(f.outsider.address, GAS),
      )
        .to.be.revertedWithCustomError(f.registry, "NotGovernor")
        .withArgs(who.address);
    }
    await expect(rotate(ethers.ZeroAddress)).to.be.revertedWithCustomError(
      f.registry,
      "ZeroAddress",
    );
    for (const council of [f.guardian.address, timelockAddr]) {
      await expect(rotate(council))
        .to.be.revertedWithCustomError(f.registry, "CouncilNotSeparate")
        .withArgs(council);
    }
    await expect(rotate(f.outsider.address))
      .to.be.revertedWithCustomError(f.registry, "CouncilStillHardPauser")
      .withArgs(f.council.address);

    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    await expect(
      f.pool.connect(f.deployer).grantRole(hardRole, f.outsider.address, GAS),
    )
      .to.be.revertedWithCustomError(f.pool, "HardPauserNotCouncil")
      .withArgs(f.outsider.address, f.council.address);
    await (
      await f.pool.connect(f.deployer).revokeRole(hardRole, f.council.address)
    ).wait();
    await expect(rotate(f.outsider.address))
      .to.emit(f.registry, "SecurityCouncilChanged")
      .withArgs(f.council.address, f.outsider.address);
    await (
      await f.pool.connect(f.deployer).grantRole(hardRole, f.outsider.address)
    ).wait();
    expect(await f.registry.securityCouncil()).to.equal(f.outsider.address);
    await expect(
      f.pool.connect(f.deployer).grantRole(hardRole, f.council.address, GAS),
    )
      .to.be.revertedWithCustomError(f.pool, "HardPauserNotCouncil")
      .withArgs(f.council.address, f.outsider.address);

    const live = await f.registry.liveVerifier(WITHDRAW);
    await expect(f.registry.connect(f.council).suspend(live, GAS))
      .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
      .withArgs(f.council.address);
    await expect(f.pool.connect(f.council).hardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount")
      .withArgs(f.council.address, hardRole);
    await (await f.registry.connect(f.outsider).suspend(live, GAS)).wait();
    expect(await closedExits(f)).to.deep.equal([WITHDRAW]);
  });

  it("the governor cannot hand the guardian role to the council or to a hard pauser", async function () {
    const f = await loadFixture(deployBudgetPool);
    const setGuardian = (guardian: string) =>
      govern(
        f,
        f.registry.interface.encodeFunctionData("setGuardian", [guardian]),
      );
    await expect(setGuardian(f.council.address))
      .to.be.revertedWithCustomError(f.registry, "CouncilNotSeparate")
      .withArgs(f.council.address);
    await expect(setGuardian(f.user.address))
      .to.emit(f.registry, "GuardianChanged")
      .withArgs(f.guardian.address, f.user.address);

    const [, , guardian, council, , outsider] = await ethers.getSigners();
    const timelock = await deployContract("TimelockController", [
      0,
      [guardian.address],
      [guardian.address],
      ethers.ZeroAddress,
    ]);
    const timelockAddr = await timelock.getAddress();
    const heldShut = await (
      await deployContract("RevertingVerifier")
    ).getAddress();
    const registry = (await deployContract("VerifierRegistry", [
      timelockAddr,
      0,
      guardian.address,
      council.address,
      heldShut,
      [],
    ])) as unknown as VerifierRegistry;
    const pool = await ethers.getContractAt(
      "MisreportingExitPool",
      await (await deployContract("MisreportingExitPool")).getAddress(),
    );
    for (let c = 0; c < 10; c++) await pool.seed(c, heldShut);
    await pool.setHardPauser(council.address, true);
    await (await registry.bindPool(await pool.getAddress())).wait();
    await pool.setHardPauser(outsider.address, true);
    const data = registry.interface.encodeFunctionData("setGuardian", [
      outsider.address,
    ]);
    const salt = ethers.id("guardian is a hard pauser");
    const registryAddr = await registry.getAddress();
    await (
      await (timelock as unknown as TimelockController)
        .connect(guardian)
        .schedule(registryAddr, 0, data, ethers.ZeroHash, salt, 0)
    ).wait();
    await expect(
      (timelock as unknown as TimelockController)
        .connect(guardian)
        .execute(registryAddr, 0, data, ethers.ZeroHash, salt, GAS),
    )
      .to.be.revertedWithCustomError(registry, "GuardianIsHardPauser")
      .withArgs(outsider.address);
  });

  it("burning launch control ends the guardian's powers and leaves the council's bounded suspension", async function () {
    const f = await loadFixture(deployBudgetPool);
    await (await f.registry.connect(f.guardian).burnLaunchControl(GAS)).wait();
    expect(await f.registry.guardian()).to.equal(ethers.ZeroAddress);
    await close(f, "suspend", WITHDRAW);
    const start = await now();
    expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(start + BUDGET);
    await time.increaseTo(start + BUDGET);
    expect(await closedExits(f)).to.deep.equal([]);
  });
});
