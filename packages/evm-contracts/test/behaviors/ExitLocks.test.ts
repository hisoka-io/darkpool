import { expect } from "chai";
import type { Signer } from "ethers";
import { ethers, upgrades } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  DarkPool__factory,
  type ActionBatcher,
  type DarkPool,
  type Keystore,
  type MockERC20,
  type PriorVerifierRegistry,
  type TimelockController,
  type VerifierRegistry,
} from "../../typechain-types";
import { keyGate, keyGateEntry } from "../helpers/complianceKey";
import { b32, deployStubbedPool } from "../helpers/settlementFixtures";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import {
  CIRCUIT,
  CIRCUIT_POSTING,
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
  STATEMENT_LENGTH,
  assetId,
  currentSpendWords,
  depositStatement,
  feeActionParams,
  feeIntentHash,
  spendStatement,
} from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const DEPOSIT = CIRCUIT.DEPOSIT;
const WITHDRAW = CIRCUIT.WITHDRAW;
const CIRCUIT_COUNT = CIRCUIT_POSTING + 1;
const EXITS = [WITHDRAW] as const;
const PROOF_SYSTEM = ethers.id("test.stub");
const GAS = { gasLimit: 3_000_000 };
const FEE_DEPOSIT = 1_000n;
const FEE = 7n;
const PAYMENT_ID = ethers.id("relayer payment");

async function deployContract(name: string, args: unknown[] = []) {
  const c = await (await ethers.getContractFactory(name)).deploy(...args);
  await c.waitForDeployment();
  return c;
}

/** The genesis of the six stubs; `keyVerifier` adds the compliance key proof's slot, which the prior registry lacks. */
const genesisOf = (stubs: string[], keyVerifier?: string) => [
  ...stubs.map((verifier, circuitId) => ({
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
];

/**
 * A pool whose six circuit slots hold distinct accept-all stubs, reading a fresh stubbed keystore, administered by a zero-delay Timelock that is also the
 * registry's governor, and bound to `registryAddr` once it is deployed by `buildRegistry`.
 */
async function deployLockedPool<R>(
  buildRegistry: (
    timelock: string,
    guardian: string,
    council: string,
    heldShut: string,
    stubs: string[],
    keyVerifier: string,
  ) => Promise<R & { getAddress(): Promise<string> }>,
  hardPauserOf?: (council: string, outsider: string) => string,
) {
  const [deployer, gov, guardian, council, user, outsider, nextCouncil] =
    await ethers.getSigners();
  const poseidon = await deployContract("Poseidon2");
  const stubs: string[] = [];
  for (let c = 0; c < CIRCUIT_COUNT; c++) {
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
  const gate = await keyGate(COMPLIANCE_PK);
  const registry = await buildRegistry(
    timelockAddr,
    guardian.address,
    council.address,
    heldShut,
    stubs,
    gate[0],
  );
  const ksStub = await (await deployContract("StubVerifier")).getAddress();
  const keystore = await deployContract("Keystore", [
    ksStub,
    ksStub,
    KEYSTORE_WINDOW,
  ]);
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
        timelockAddr,
        guardian.address,
        timelockAddr,
        await registry.getAddress(),
        hardPauserOf === undefined
          ? council.address
          : hardPauserOf(council.address, outsider.address),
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
  return {
    deployer,
    gov,
    guardian,
    council,
    user,
    outsider,
    nextCouncil,
    timelock,
    timelockAddr,
    registry,
    pool,
    stubs,
    heldShut,
  };
}

async function deployCurrent() {
  const f = await deployLockedPool(
    async (timelock, guardian, council, heldShut, stubs, keyVerifier) =>
      (await deployContract("VerifierRegistry", [
        timelock,
        0,
        guardian,
        council,
        heldShut,
        genesisOf(stubs, keyVerifier),
      ])) as unknown as VerifierRegistry,
  );
  await (await f.registry.bindPool(await f.pool.getAddress())).wait();
  return f;
}

async function deployPrior() {
  const f = await deployLockedPool(
    async (timelock, guardian, _council, heldShut, stubs) =>
      (await deployContract("PriorVerifierRegistry", [
        timelock,
        0,
        guardian,
        heldShut,
        genesisOf(stubs),
      ])) as unknown as PriorVerifierRegistry,
  );
  await (await f.registry.bindPool(await f.pool.getAddress())).wait();
  return f;
}

interface Governed {
  timelock: TimelockController;
  gov: Signer;
  pool: DarkPool;
}

/** Runs the calls on their targets through the zero-delay Timelock in one batch. */
async function governBatch(
  f: Governed,
  calls: { target: string; data: string }[],
) {
  const targets = calls.map((c) => c.target);
  const values = calls.map(() => 0);
  const payloads = calls.map((c) => c.data);
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await (
    await f.timelock
      .connect(f.gov)
      .scheduleBatch(targets, values, payloads, ethers.ZeroHash, salt, 0)
  ).wait();
  return f.timelock
    .connect(f.gov)
    .executeBatch(targets, values, payloads, ethers.ZeroHash, salt, {
      gasLimit: 6_000_000,
    });
}

const registryCall = async (
  f: { registry: { getAddress(): Promise<string> } },
  data: string,
) => ({ target: await f.registry.getAddress(), data });
const grantHard = async (f: Governed, account: string) => ({
  target: await f.pool.getAddress(),
  data: f.pool.interface.encodeFunctionData("grantRole", [
    await f.pool.HARD_PAUSER_ROLE(),
    account,
  ]),
});
const revokeHard = async (f: Governed, account: string) => ({
  target: await f.pool.getAddress(),
  data: f.pool.interface.encodeFunctionData("revokeRole", [
    await f.pool.HARD_PAUSER_ROLE(),
    account,
  ]),
});

/** The revert each exit entrypoint (withdraw, withdrawFee) meets first on an empty statement; an open exit fails in
 *  its body: withdraw on the length, withdrawFee on the paired action it reads before the inputs. */
async function exitReverts(pool: DarkPool): Promise<string[]> {
  const out: string[] = [];
  for (const send of [
    () => pool.withdraw.staticCall("0x", [], OPEN_CONTEXT, ethers.ZeroHash),
    () => pool.withdrawFee.staticCall("0x", [], OPEN_CONTEXT, ethers.ZeroHash),
  ]) {
    try {
      await send();
      out.push("(none)");
    } catch (e) {
      const data = (e as { data?: string }).data;
      out.push(
        typeof data === "string" && data !== "0x"
          ? (pool.interface.parseError(data)?.name ?? data.slice(0, 10))
          : "(no data)",
      );
    }
  }
  return out;
}

const ALL_OPEN = ["InvalidInputsLength", "FeeNotPaired"];

describe("Exit lock A: after initialize the hard pause goes only to the registry's security council", function () {
  this.timeout(300_000);

  it("refuses every grant to an account other than the council, whoever it is", async function () {
    const f = await loadFixture(deployCurrent);
    const refused = [
      f.outsider.address,
      f.user.address,
      f.deployer.address,
      f.timelockAddr,
      await f.registry.getAddress(),
      f.nextCouncil.address,
    ];
    for (const account of refused) {
      await expect(governBatch(f, [await grantHard(f, account)]), account)
        .to.be.revertedWithCustomError(f.pool, "HardPauserNotCouncil")
        .withArgs(account, f.council.address);
    }
    await expect(
      governBatch(f, [await grantHard(f, f.guardian.address)]),
    ).to.be.revertedWithCustomError(f.pool, "HardPauserIsPauser");
    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    for (const account of [...refused, f.guardian.address]) {
      expect(await f.pool.hasRole(hardRole, account), account).to.equal(false);
    }
    expect(await f.pool.hasRole(hardRole, f.council.address)).to.equal(true);
  });

  it("grants the council the role again after a revoke, and revoke and renounce stay free", async function () {
    const f = await loadFixture(deployCurrent);
    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    await (
      await governBatch(f, [await revokeHard(f, f.council.address)])
    ).wait();
    expect(await f.pool.hasRole(hardRole, f.council.address)).to.equal(false);
    await expect(governBatch(f, [await grantHard(f, f.council.address)]))
      .to.emit(f.pool, "RoleGranted")
      .withArgs(hardRole, f.council.address, f.timelockAddr);
    await expect(
      f.pool.connect(f.council).renounceRole(hardRole, f.council.address),
    )
      .to.emit(f.pool, "RoleRevoked")
      .withArgs(hardRole, f.council.address, f.council.address);
    expect(await f.pool.hasRole(hardRole, f.council.address)).to.equal(false);
    await expect(f.pool.connect(f.council).hardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount")
      .withArgs(f.council.address, hardRole);
  });

  it("rotates the council in one Timelock batch (revoke, setSecurityCouncil, grant) and refuses every other order", async function () {
    const f = await loadFixture(deployCurrent);
    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    const rotate = await registryCall(
      f,
      f.registry.interface.encodeFunctionData("setSecurityCouncil", [
        f.nextCouncil.address,
      ]),
    );
    await expect(governBatch(f, [rotate]))
      .to.be.revertedWithCustomError(f.registry, "CouncilStillHardPauser")
      .withArgs(f.council.address);
    await expect(
      governBatch(f, [await grantHard(f, f.nextCouncil.address), rotate]),
    )
      .to.be.revertedWithCustomError(f.pool, "HardPauserNotCouncil")
      .withArgs(f.nextCouncil.address, f.council.address);
    await expect(
      governBatch(f, [
        rotate,
        await revokeHard(f, f.council.address),
        await grantHard(f, f.nextCouncil.address),
      ]),
    )
      .to.be.revertedWithCustomError(f.registry, "CouncilStillHardPauser")
      .withArgs(f.council.address);
    expect(await f.registry.securityCouncil()).to.equal(f.council.address);

    await expect(
      governBatch(f, [
        await revokeHard(f, f.council.address),
        rotate,
        await grantHard(f, f.nextCouncil.address),
      ]),
    )
      .to.emit(f.registry, "SecurityCouncilChanged")
      .withArgs(f.council.address, f.nextCouncil.address);
    expect(await f.registry.securityCouncil()).to.equal(f.nextCouncil.address);
    expect(await f.pool.hasRole(hardRole, f.nextCouncil.address)).to.equal(
      true,
    );
    expect(await f.pool.hasRole(hardRole, f.council.address)).to.equal(false);
    await expect(f.pool.connect(f.council).hardPause(GAS))
      .to.be.revertedWithCustomError(f.pool, "AccessControlUnauthorizedAccount")
      .withArgs(f.council.address, hardRole);
    await expect(governBatch(f, [await grantHard(f, f.council.address)]))
      .to.be.revertedWithCustomError(f.pool, "HardPauserNotCouncil")
      .withArgs(f.council.address, f.nextCouncil.address);
    await (await f.pool.connect(f.nextCouncil).hardPause(GAS)).wait();
    expect(await exitReverts(f.pool)).to.deep.equal([
      "HardPauseActive",
      "HardPauseActive",
    ]);
  });

  it("initialize refuses a hard pauser other than the council its registry names, so bindPool finds the council alone", async function () {
    const [deployer, , , council, , outsider] = await ethers.getSigners();
    const abi = DarkPool__factory.connect(ethers.ZeroAddress, deployer);
    const current = async (
      timelock: string,
      guardian: string,
      councilAddr: string,
      heldShut: string,
      stubs: string[],
      keyVerifier: string,
    ) =>
      (await deployContract("VerifierRegistry", [
        timelock,
        0,
        guardian,
        councilAddr,
        heldShut,
        genesisOf(stubs, keyVerifier),
      ])) as unknown as VerifierRegistry;
    await expect(deployLockedPool(current, (_council, other) => other))
      .to.be.revertedWithCustomError(abi, "HardPauserNotCouncil")
      .withArgs(outsider.address, council.address);

    const f = await loadFixture(deployCurrent);
    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    const holders = new Set<string>();
    const grants = await f.pool.queryFilter(
      f.pool.filters.RoleGranted(hardRole),
    );
    for (const g of grants) holders.add(g.args.account);
    expect([...holders]).to.deep.equal([f.council.address]);
    await expect(governBatch(f, [await grantHard(f, f.user.address)]))
      .to.be.revertedWithCustomError(f.pool, "HardPauserNotCouncil")
      .withArgs(f.user.address, f.council.address);
  });

  it("initialize leaves the hard pauser as given when the registry names no council, and every later grant is refused", async function () {
    const f = await deployLockedPool(
      async (timelock, guardian, _council, heldShut, stubs) =>
        (await deployContract("PriorVerifierRegistry", [
          timelock,
          0,
          guardian,
          heldShut,
          genesisOf(stubs),
        ])) as unknown as PriorVerifierRegistry,
      (_council, outsider) => outsider,
    );
    const hardRole = await f.pool.HARD_PAUSER_ROLE();
    expect(await f.pool.hasRole(hardRole, f.outsider.address)).to.equal(true);
    await expect(governBatch(f, [await grantHard(f, f.council.address)]))
      .to.be.revertedWithCustomError(f.pool, "RegistryUnreadable")
      .withArgs(await f.registry.getAddress());
  });

  it("fails closed when the bound registry cannot name a council: an EOA, a short or out-of-range answer, or none bound", async function () {
    const plain = await deployStubbedPool();
    const hardRole = await plain.darkPool.HARD_PAUSER_ROLE();
    await expect(
      plain.darkPool
        .connect(plain.admin)
        .grantRole(hardRole, plain.user.address, GAS),
    )
      .to.be.revertedWithCustomError(plain.darkPool, "RegistryUnreadable")
      .withArgs(plain.upgrader.address);

    const malformed = await deployLockedPool(async () =>
      deployContract("MalformedRegistry"),
    );
    await expect(
      governBatch(malformed, [
        await grantHard(malformed, malformed.council.address),
      ]),
    )
      .to.be.revertedWithCustomError(malformed.pool, "RegistryUnreadable")
      .withArgs(await malformed.registry.getAddress());

    const dirty = await deployLockedPool(async () =>
      deployContract("DirtyWordRegistry"),
    );
    await expect(
      governBatch(dirty, [await grantHard(dirty, dirty.council.address)]),
    )
      .to.be.revertedWithCustomError(dirty.pool, "RegistryUnreadable")
      .withArgs(await dirty.registry.getAddress());

    const [admin, pauser, upgrader, user] = await ethers.getSigners();
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const libraries = await deployDarkPoolLibraries(await pos.getAddress());
    const baseline = await upgrades.deployProxy(
      await ethers.getContractFactory("DarkPoolStorageBaseline", {
        libraries: {
          DarkPoolAdmin: libraries.DarkPoolAdmin,
          OutflowLedger: libraries.OutflowLedger,
        },
      }),
      [admin.address, pauser.address, upgrader.address, upgrader.address],
      { kind: "uups", unsafeAllow: ["external-library-linking"] },
    );
    const upgraded = DarkPool__factory.connect(
      await (
        await upgrades.upgradeProxy(
          baseline,
          await ethers.getContractFactory("DarkPool", {
            libraries: await deployDarkPoolLibraries(await pos.getAddress()),
            signer: upgrader,
          }),
          { kind: "uups", unsafeAllow: ["external-library-linking"] },
        )
      ).getAddress(),
      admin,
    );
    await expect(upgraded.grantRole(hardRole, user.address, GAS))
      .to.be.revertedWithCustomError(upgraded, "RegistryUnreadable")
      .withArgs(ethers.ZeroAddress);
    expect(await upgraded.hasRole(hardRole, user.address)).to.equal(false);
  });
});

describe("Exit lock B: an exit slot takes only the writing registry's live verifier", function () {
  this.timeout(300_000);

  it("refuses an older registry's held-shut suspension of every exit circuit, from its guardian or its governor", async function () {
    const f = await loadFixture(deployPrior);
    for (const c of EXITS) {
      const live = await f.registry.liveVerifier(c);
      expect(await f.pool.verifier(c)).to.equal(live);
      await expect(f.registry.connect(f.guardian).suspend(live, GAS))
        .to.be.revertedWithCustomError(f.pool, "ExitVerifierNotLive")
        .withArgs(c, f.heldShut, live);
      await expect(
        governBatch(f, [
          await registryCall(
            f,
            f.registry.interface.encodeFunctionData("suspend", [live]),
          ),
        ]),
      )
        .to.be.revertedWithCustomError(f.pool, "ExitVerifierNotLive")
        .withArgs(c, f.heldShut, live);
      expect(await f.pool.verifier(c)).to.equal(live);
      expect(await f.registry.suspendedUntil(c)).to.equal(0n);
    }
    expect(await exitReverts(f.pool)).to.deep.equal(ALL_OPEN);
  });

  it("lets the older registry activate an exit replacement and remove a live non-exit verifier", async function () {
    const f = await loadFixture(deployPrior);
    const statement = Array.from(
      { length: STATEMENT_LENGTH[CIRCUIT.WITHDRAW] },
      (_, i) => b32(BigInt(i) + 3n),
    );
    const proof = ethers.hexlify(ethers.randomBytes(64));
    const replacement = await (
      await deployContract("PinnedProofVerifier", [
        ethers.keccak256(proof),
        ethers.keccak256(ethers.concat(statement)),
      ])
    ).getAddress();
    await expect(
      governBatch(f, [
        await registryCall(
          f,
          f.registry.interface.encodeFunctionData("register", [
            {
              verifier: replacement,
              circuitId: WITHDRAW,
              statementVersion: 1,
              proofSystem: PROOF_SYSTEM,
              keyHash: ethers.id("replacement"),
            },
            proof,
            statement,
          ]),
        ),
        await registryCall(
          f,
          f.registry.interface.encodeFunctionData("activate", [replacement]),
        ),
      ]),
    )
      .to.emit(f.pool, "VerifierUpdated")
      .withArgs(WITHDRAW, f.stubs[WITHDRAW], replacement);
    expect(await f.pool.verifier(WITHDRAW)).to.equal(replacement);

    await expect(f.registry.connect(f.guardian).remove(f.stubs[DEPOSIT], GAS))
      .to.emit(f.pool, "VerifierUpdated")
      .withArgs(DEPOSIT, f.stubs[DEPOSIT], f.heldShut);
  });

  it("keeps the current registry's suspension, lift and replacement working on every exit circuit", async function () {
    const f = await loadFixture(deployCurrent);
    for (const c of EXITS) {
      const live = await f.registry.liveVerifier(c);
      await expect(f.registry.connect(f.council).suspend(live, GAS)).to.emit(
        f.pool,
        "ExitCircuitSuspended",
      );
      expect(await f.pool.verifier(c)).to.equal(live);
    }
    expect(await exitReverts(f.pool)).to.deep.equal([
      "ExitSuspended",
      "ExitSuspended",
    ]);
    for (const c of EXITS) {
      await expect(
        f.registry.connect(f.council).liftSuspension(c, GAS),
      ).to.emit(f.pool, "ExitCircuitReopened");
    }
    expect(await exitReverts(f.pool)).to.deep.equal(ALL_OPEN);
    const statement = Array.from(
      { length: STATEMENT_LENGTH[CIRCUIT.WITHDRAW] },
      (_, i) => b32(BigInt(i) + 5n),
    );
    const proof = ethers.hexlify(ethers.randomBytes(64));
    const replacement = await (
      await deployContract("PinnedProofVerifier", [
        ethers.keccak256(proof),
        ethers.keccak256(ethers.concat(statement)),
      ])
    ).getAddress();
    await expect(
      governBatch(f, [
        await registryCall(
          f,
          f.registry.interface.encodeFunctionData("register", [
            {
              verifier: replacement,
              circuitId: WITHDRAW,
              statementVersion: 1,
              proofSystem: PROOF_SYSTEM,
              keyHash: ethers.id("replacement"),
              kindMask: 0,
            },
            proof,
            statement,
          ]),
        ),
        await registryCall(
          f,
          f.registry.interface.encodeFunctionData("activate", [replacement]),
        ),
      ]),
    )
      .to.emit(f.pool, "VerifierUpdated")
      .withArgs(WITHDRAW, f.stubs[WITHDRAW], replacement);
  });

  it("checks a fee withdraw with the replacement withdraw verifier, refusing a proof only the old stub accepted", async function () {
    const f = await loadFixture(deployCurrent);
    const poolAddr = await f.pool.getAddress();
    const token = (await deployContract("MockERC20", [
      "Fee",
      "FEE",
      18,
    ])) as unknown as MockERC20;
    const tokenAddr = await token.getAddress();
    const batcher = (await deployContract(
      "ActionBatcher",
    )) as unknown as ActionBatcher;
    const recipient = await (
      await deployContract("AcceptingRecipient")
    ).getAddress();
    await (await token.mint(await batcher.getAddress(), FEE_DEPOSIT)).wait();
    const keystore = (await ethers.getContractAt(
      "Keystore",
      (await f.pool.spendContext())[0],
    )) as unknown as Keystore;
    const chainId = (await ethers.provider.getNetwork()).chainId;

    const depositPi = await depositStatement(f.pool, tokenAddr, FEE_DEPOSIT);
    const intent = feeIntentHash(
      BigInt(depositPi[0]),
      BigInt(depositPi[3]),
      PAYMENT_ID,
    );
    const w = await currentSpendWords(f.pool, keystore);
    w.actionParams = feeActionParams(recipient, intent);
    const fee = spendStatement(CIRCUIT.WITHDRAW, w, {
      recipient,
      value: FEE,
      asset: assetId(tokenAddr, chainId),
      intent,
    });
    expect(fee.length).to.equal(STATEMENT_LENGTH[CIRCUIT.WITHDRAW]);
    const proof = ethers.hexlify(ethers.randomBytes(64));
    const replacement = await (
      await deployContract("PinnedProofVerifier", [
        ethers.keccak256(proof),
        ethers.keccak256(ethers.concat(fee)),
      ])
    ).getAddress();
    await expect(
      governBatch(f, [
        await registryCall(
          f,
          f.registry.interface.encodeFunctionData("register", [
            {
              verifier: replacement,
              circuitId: WITHDRAW,
              statementVersion: 1,
              proofSystem: PROOF_SYSTEM,
              keyHash: ethers.id("fee replacement"),
              kindMask: 0,
            },
            proof,
            fee,
          ]),
        ),
        await registryCall(
          f,
          f.registry.interface.encodeFunctionData("activate", [replacement]),
        ),
      ]),
    )
      .to.emit(f.pool, "VerifierUpdated")
      .withArgs(WITHDRAW, f.stubs[WITHDRAW], replacement);

    const depositThenFee = (feeProof: string) =>
      batcher.run(
        [tokenAddr, poolAddr, poolAddr],
        [
          token.interface.encodeFunctionData("approve", [
            poolAddr,
            FEE_DEPOSIT,
          ]),
          f.pool.interface.encodeFunctionData("deposit", [
            "0x",
            depositPi,
            OPEN_CONTEXT,
          ]),
          f.pool.interface.encodeFunctionData("withdrawFee", [
            feeProof,
            fee,
            OPEN_CONTEXT,
            PAYMENT_ID,
          ]),
        ],
      );
    await expect(
      depositThenFee(ethers.hexlify(ethers.randomBytes(64))),
    ).to.be.revertedWithCustomError(f.pool, "InvalidProof");
    await expect(depositThenFee(proof)).to.changeTokenBalance(
      token,
      recipient,
      FEE,
    );
  });

  it("refuses a writer that reports another live verifier or cannot answer, and leaves non-exit slots to the role", async function () {
    const plain = await deployStubbedPool();
    const { darkPool, upgrader: writer } = plain;
    const stub = await (await deployContract("StubVerifier")).getAddress();
    for (const c of EXITS) {
      await expect(darkPool.connect(writer).setVerifier(c, stub, GAS))
        .to.be.revertedWithCustomError(darkPool, "RegistryUnreadable")
        .withArgs(writer.address);
    }
    await expect(
      darkPool.connect(writer).setVerifier(DEPOSIT, stub, GAS),
    ).to.emit(darkPool, "VerifierUpdated");

    const role = ethers.id("VERIFIER_REGISTRY_ROLE");
    const standIn = await ethers.getContractAt(
      "RegistryStandIn",
      await (await deployContract("RegistryStandIn")).getAddress(),
    );
    const malformed = await ethers.getContractAt(
      "MalformedRegistry",
      await (await deployContract("MalformedRegistry")).getAddress(),
    );
    const poolAddr = await darkPool.getAddress();
    for (const holder of [standIn, malformed]) {
      await (
        await darkPool
          .connect(writer)
          .grantRole(role, await holder.getAddress())
      ).wait();
    }
    const live = await darkPool.verifier(WITHDRAW);
    await (await standIn.setLive(WITHDRAW, live)).wait();
    await expect(standIn.writeUnrecorded(poolAddr, WITHDRAW, stub, GAS))
      .to.be.revertedWithCustomError(darkPool, "ExitVerifierNotLive")
      .withArgs(WITHDRAW, stub, live);
    await expect(malformed.writeSlot(poolAddr, WITHDRAW, stub, GAS))
      .to.be.revertedWithCustomError(darkPool, "RegistryUnreadable")
      .withArgs(await malformed.getAddress());
    await expect(standIn.writeSlot(poolAddr, WITHDRAW, stub, GAS))
      .to.emit(darkPool, "VerifierUpdated")
      .withArgs(WITHDRAW, live, stub);
    await expect(
      standIn.writeUnrecorded(poolAddr, WITHDRAW, ethers.ZeroAddress, GAS),
    ).to.emit(darkPool, "ExitCircuitSuspended");
  });
});
