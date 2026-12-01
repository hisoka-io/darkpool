import { expect } from "chai";
import { readFileSync } from "fs";
import { resolve } from "path";
import { ethers, upgrades } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  DarkPool__factory,
  VerifierRegistry__factory,
  type DarkPool,
  type MockERC20,
  type TimelockController,
  type VerifierRegistry,
} from "../../typechain-types";
import {
  COMPLIANCE_PK,
  evenYEphemeral,
  makeDeposit,
  mintSelfNote,
  newSeededTree,
  userSpendScalar,
} from "../helpers/fixtures";
import { addressToFr, packParents, toFr } from "@hisoka/wallets";
import {
  proveDeposit,
  proveWithdraw,
  type WithdrawInputs,
} from "@hisoka/prover";
import { ULTRAHONK_PROOF_SYSTEM, verifierVkHash } from "../../scripts/deploy";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

const DELAY = 3600;
const VERIFIER_REGISTRY_ROLE = ethers.id("VERIFIER_REGISTRY_ROLE");
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const STANDARD = [
  "DepositVerifier",
  "WithdrawVerifier",
  "TransferVerifier",
  "JoinVerifier",
  "SplitVerifier",
  "PublicClaimVerifier",
] as const;
const DEPOSIT = 0;
const WITHDRAW = 1;
const TRANSFER = 2;
const PUBLIC_CLAIM = 5;
const WITHDRAW_MULTISIG = 6;
const STATUS_ACTIVE = 1n;
const STATUS_REMOVED = 2n;
const EXIT_SUSPENSION = 72n * 3600n;
const CIRCUIT_SOURCES = [
  ...STANDARD,
  "WithdrawMultisigVerifier",
  "TransferMultisigVerifier",
  "SplitMultisigVerifier",
  "JoinMultisigVerifier",
] as const;

interface Registration {
  verifier: string;
  circuitId: number;
  statementVersion: number;
  proofSystem: string;
  keyHash: string;
}

interface ProofPair {
  proof: string;
  statement: string[];
}

const statementHash = (statement: readonly string[]): string =>
  ethers.keccak256(ethers.concat([...statement]));

function registration(
  verifier: string,
  circuitId: number,
  name: string,
): Registration {
  const keyHash = verifierVkHash(`contracts/verifiers/${name}.sol`);
  if (keyHash === null) throw new Error(`${name}.sol declares no VK_HASH`);
  return {
    verifier,
    circuitId,
    statementVersion: 1,
    proofSystem: ULTRAHONK_PROOF_SYSTEM,
    keyHash,
  };
}

async function deployHonk(name: string): Promise<string> {
  const verifier = await (
    await ethers.getContractFactory(
      `contracts/verifiers/${name}.sol:HonkVerifier`,
    )
  ).deploy();
  await verifier.waitForDeployment();
  return verifier.getAddress();
}

async function deployContract(name: string, args: unknown[] = []) {
  const contract = await (
    await ethers.getContractFactory(name)
  ).deploy(...args);
  await contract.waitForDeployment();
  return contract;
}

async function deployRegistryPool() {
  const [deployer, gov, guardian, alice, outsider, council] =
    await ethers.getSigners();
  const poseidon = await deployContract("Poseidon2");
  const standard: string[] = [];
  for (const name of STANDARD) standard.push(await deployHonk(name));
  const heldShut = await (
    await deployContract("RevertingVerifier")
  ).getAddress();
  const timelock = (await deployContract("TimelockController", [
    DELAY,
    [gov.address],
    [gov.address],
    ethers.ZeroAddress,
  ])) as unknown as TimelockController;
  const timelockAddr = await timelock.getAddress();
  const genesis = standard.map((v, i) => registration(v, i, STANDARD[i]));
  const registry = (await deployContract("VerifierRegistry", [
    timelockAddr,
    DELAY,
    guardian.address,
    council.address,
    heldShut,
    genesis,
  ])) as unknown as VerifierRegistry;
  const registryAddr = await registry.getAddress();
  const factory = await ethers.getContractFactory("DarkPool", {
    libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
  });
  const proxy = await upgrades.deployProxy(
    factory,
    [
      [
        ...standard,
        heldShut,
        heldShut,
        heldShut,
        heldShut,
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        timelockAddr,
        guardian.address,
        timelockAddr,
        registryAddr,
        council.address,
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
    "Reg",
    "REG",
    18,
  ])) as unknown as MockERC20;
  await token.mint(alice.address, ethers.parseEther("1000"));
  return {
    deployer,
    gov,
    guardian,
    alice,
    outsider,
    council,
    timelock,
    timelockAddr,
    registry,
    registryAddr,
    pool,
    token,
    standard,
    heldShut,
  };
}

type Fixture = Awaited<ReturnType<typeof deployRegistryPool>>;

/** Schedules `data` on the registry through the Timelock; the returned thunk executes it. */
async function schedule(f: Fixture, data: string) {
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await (
    await f.timelock
      .connect(f.gov)
      .schedule(f.registryAddr, 0, data, ethers.ZeroHash, salt, DELAY)
  ).wait();
  return () =>
    f.timelock
      .connect(f.gov)
      .execute(f.registryAddr, 0, data, ethers.ZeroHash, salt);
}

async function govern(f: Fixture, data: string) {
  const execute = await schedule(f, data);
  await time.increase(DELAY);
  return execute();
}

/** Lowers the Timelock's own minimum delay to `shorter` through a full-delay operation. */
async function cutDelay(f: Fixture, shorter: number) {
  const updateDelay = f.timelock.interface.encodeFunctionData("updateDelay", [
    shorter,
  ]);
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await (
    await f.timelock
      .connect(f.gov)
      .schedule(f.timelockAddr, 0, updateDelay, ethers.ZeroHash, salt, DELAY)
  ).wait();
  await time.increase(DELAY);
  await (
    await f.timelock
      .connect(f.gov)
      .execute(f.timelockAddr, 0, updateDelay, ethers.ZeroHash, salt)
  ).wait();
  expect(await f.timelock.getMinDelay()).to.equal(BigInt(shorter));
}

/** Schedules `data` on the registry with the Timelock's current, shorter delay and returns the execute call. */
async function governWithDelay(f: Fixture, data: string, delay: number) {
  const salt = ethers.hexlify(ethers.randomBytes(32));
  await (
    await f.timelock
      .connect(f.gov)
      .schedule(f.registryAddr, 0, data, ethers.ZeroHash, salt, delay)
  ).wait();
  await time.increase(delay);
  return f.timelock
    .connect(f.gov)
    .execute(f.registryAddr, 0, data, ethers.ZeroHash, salt);
}

const registerCall = (f: Fixture, r: Registration, pair: ProofPair): string =>
  f.registry.interface.encodeFunctionData("register", [
    r,
    pair.proof,
    pair.statement,
  ]);

let depositPairCache: Promise<ProofPair> | undefined;
/** One real deposit proof; a verifier is stateless, so any pool's deposit verifier accepts it. */
function depositPair(f: Fixture): Promise<ProofPair> {
  depositPairCache ??= (async () => {
    const eph = evenYEphemeral(9001n);
    const built = await mintSelfNote(
      eph,
      100n,
      await userSpendScalar(f.alice),
      addressToFr(await f.token.getAddress()),
    );
    const p = await proveDeposit({
      compliancePk: COMPLIANCE_PK,
      note: built.note,
      eph,
    });
    return { proof: ethers.hexlify(p.proof), statement: p.publicInputs };
  })();
  return depositPairCache;
}

/** A deposit into the pool, then the inputs that withdraw 40 of its 100 to alice. */
async function withdrawInputs(f: Fixture): Promise<WithdrawInputs> {
  const dep = await makeDeposit(f.pool, f.token, f.alice, 100n);
  const tree = await newSeededTree();
  await tree.insert(dep.commitment);
  const index = Number(await f.pool.getNextLeafIndex()) - 1;
  const changeEph = evenYEphemeral(4321n + BigInt(index));
  const change = await mintSelfNote(
    changeEph,
    60n,
    dep.spendScalar,
    addressToFr(await f.token.getAddress()),
    packParents([{ leafIndex: index }, { leafIndex: 0 }]),
  );
  if (index !== 1) {
    throw new Error(
      `withdrawInputs mirrors genesis plus one deposit, but the deposit landed at leaf ${index}`,
    );
  }
  return {
    withdrawValue: toFr(40n),
    recipient: addressToFr(f.alice.address),
    intentHash: toFr(0n),
    compliancePk: COMPLIANCE_PK,
    oldNote: dep.built.note,
    spendScalar: dep.spendScalar,
    oldNoteIndex: index,
    oldNotePath: tree.getMerklePath(index),
    changeNote: change.note,
    changeEph,
  };
}

const depositEntry = (verifier: string): Registration =>
  registration(verifier, DEPOSIT, "DepositVerifier");

async function freshDepositVerifier(): Promise<Registration> {
  return depositEntry(await deployHonk("DepositVerifier"));
}

describe("VerifierRegistry: the only writer of the pool's verifier slots", function () {
  this.timeout(300_000);

  describe("entries, key binding and the statement-first check", function () {
    it("records each genesis verifier live with its VK_HASH as key hash; unlisted circuits sit held shut", async function () {
      const f = await loadFixture(deployRegistryPool);
      for (let c = 0; c < 10; c++) {
        const live = await f.registry.liveVerifier(c);
        expect(await f.pool.verifier(c), `slot ${c}`).to.equal(
          c < STANDARD.length ? live : f.heldShut,
        );
        if (c >= STANDARD.length) {
          expect(live, `circuit ${c}`).to.equal(ethers.ZeroAddress);
          continue;
        }
        expect(live).to.equal(f.standard[c]);
        const e = await f.registry.entry(live);
        expect(e.status).to.equal(STATUS_ACTIVE);
        expect(e.circuitId).to.equal(BigInt(c));
        expect(e.statementVersion).to.equal(1n);
        expect(e.proofSystem).to.equal(ULTRAHONK_PROOF_SYSTEM);
        const source = readFileSync(
          resolve(__dirname, `../../contracts/verifiers/${STANDARD[c]}.sol`),
          "utf8",
        );
        expect(source).to.contain(`uint256 constant VK_HASH = ${e.keyHash};`);
      }
    });

    it("verify accepts a real proof for its statement and rejects a changed statement word", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      const live = f.standard[DEPOSIT];
      expect(
        await f.registry.verify(live, pair.statement, pair.proof),
      ).to.equal(true);
      const changed = [...pair.statement];
      changed[4] = ethers.toBeHex(BigInt(changed[4]) + 1n, 32);
      await expect(f.registry.verify(live, changed, pair.proof)).to.be.reverted;
    });

    it("the verifier key is bound: a deposit proof fails against the public-claim verifier of the same statement length", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      expect(pair.statement.length).to.equal(13);
      await expect(
        f.registry.verify(f.standard[PUBLIC_CLAIM], pair.statement, pair.proof),
      ).to.be.reverted;
    });

    it("verify applies the pool's canonical-field rule and refuses an unknown or removed entry", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      const aliased = [...pair.statement];
      aliased[4] = ethers.toBeHex(BigInt(aliased[4]) + BN254_FR, 32);
      await expect(
        f.registry.verify(f.standard[DEPOSIT], aliased, pair.proof),
      ).to.be.revertedWithCustomError(f.registry, "NonCanonicalField");
      await expect(
        f.registry.verify(f.outsider.address, pair.statement, pair.proof),
      )
        .to.be.revertedWithCustomError(f.registry, "NotActive")
        .withArgs(f.outsider.address);
      await (
        await f.registry.connect(f.guardian).remove(f.standard[DEPOSIT])
      ).wait();
      await expect(
        f.registry.verify(f.standard[DEPOSIT], pair.statement, pair.proof),
      )
        .to.be.revertedWithCustomError(f.registry, "NotActive")
        .withArgs(f.standard[DEPOSIT]);
    });

    it("holds several entries per circuit, one live: a standby waits until activated and the old one stays a standby", async function () {
      const f = await loadFixture(deployRegistryPool);
      const r = await freshDepositVerifier();
      await govern(f, registerCall(f, r, await depositPair(f)));
      expect((await f.registry.entry(r.verifier)).status).to.equal(
        STATUS_ACTIVE,
      );
      expect(await f.registry.liveVerifier(DEPOSIT)).to.equal(
        f.standard[DEPOSIT],
      );
      expect(await f.pool.verifier(DEPOSIT)).to.equal(f.standard[DEPOSIT]);

      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("activate", [r.verifier]),
        ),
      )
        .to.emit(f.pool, "VerifierUpdated")
        .withArgs(DEPOSIT, f.standard[DEPOSIT], r.verifier);
      expect(await f.registry.liveVerifier(DEPOSIT)).to.equal(r.verifier);
      expect(await f.pool.verifier(DEPOSIT)).to.equal(r.verifier);
      expect((await f.registry.entry(f.standard[DEPOSIT])).status).to.equal(
        STATUS_ACTIVE,
      );
      await makeDeposit(f.pool, f.token, f.alice, 10n);
    });
  });

  describe("adding waits the governor's full delay", function () {
    it("a registration executes through the Timelock only once the delay has passed", async function () {
      const f = await loadFixture(deployRegistryPool);
      const r = await freshDepositVerifier();
      const execute = await schedule(
        f,
        registerCall(f, r, await depositPair(f)),
      );
      await expect(execute()).to.be.revertedWithCustomError(
        f.timelock,
        "TimelockUnexpectedOperationState",
      );
      await time.increase(DELAY - 10);
      await expect(execute()).to.be.revertedWithCustomError(
        f.timelock,
        "TimelockUnexpectedOperationState",
      );
      await time.increase(10);
      await expect(execute())
        .to.emit(f.registry, "VerifierRegistered")
        .withArgs(r.verifier, DEPOSIT, r.proofSystem, r.keyHash, 1);
    });

    it("nobody but the governor registers or activates: not the guardian, the deployer or an outsider", async function () {
      const f = await loadFixture(deployRegistryPool);
      const r = await freshDepositVerifier();
      const pair = await depositPair(f);
      for (const caller of [f.guardian, f.deployer, f.outsider]) {
        await expect(
          f.registry.connect(caller).register(r, pair.proof, pair.statement),
        )
          .to.be.revertedWithCustomError(f.registry, "NotGovernor")
          .withArgs(caller.address);
        await expect(f.registry.connect(caller).activate(f.standard[DEPOSIT]))
          .to.be.revertedWithCustomError(f.registry, "NotGovernor")
          .withArgs(caller.address);
      }
    });

    it("refuses to add while the governor's minimum delay is below the floor, and refuses such a governor at construction", async function () {
      const f = await loadFixture(deployRegistryPool);
      const shorter = DELAY / 2;
      await cutDelay(f, shorter);

      const r = await freshDepositVerifier();
      await expect(
        governWithDelay(f, registerCall(f, r, await depositPair(f)), shorter),
      )
        .to.be.revertedWithCustomError(f.registry, "GovernorDelayTooShort")
        .withArgs(shorter, DELAY);

      const factory = await ethers.getContractFactory("VerifierRegistry");
      await expect(
        factory.deploy(
          f.timelockAddr,
          DELAY,
          f.guardian.address,
          f.council.address,
          f.heldShut,
          [],
        ),
      )
        .to.be.revertedWithCustomError(factory, "GovernorDelayTooShort")
        .withArgs(shorter, DELAY);
    });

    it("refuses to activate a standby while the governor's minimum delay is below the floor", async function () {
      const f = await loadFixture(deployRegistryPool);
      const r = await freshDepositVerifier();
      await govern(f, registerCall(f, r, await depositPair(f)));
      const shorter = DELAY / 2;
      await cutDelay(f, shorter);
      await expect(
        governWithDelay(
          f,
          f.registry.interface.encodeFunctionData("activate", [r.verifier]),
          shorter,
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "GovernorDelayTooShort")
        .withArgs(shorter, DELAY);
      expect(await f.pool.verifier(DEPOSIT)).to.equal(f.standard[DEPOSIT]);
    });

    it("refuses to activate the verifier that is already live", async function () {
      const f = await loadFixture(deployRegistryPool);
      const live = f.standard[DEPOSIT];
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("activate", [live])),
      )
        .to.be.revertedWithCustomError(f.registry, "AlreadyLive")
        .withArgs(live);
    });

    it("pins each circuit's statement length to the pool's and refuses a preflight of another length", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pinned = [13, 17, 24, 14, 22, 13, 17, 24, 22, 14];
      for (let c = 0; c < 10; c++) {
        const source = readFileSync(
          resolve(
            __dirname,
            `../../contracts/verifiers/${CIRCUIT_SOURCES[c]}.sol`,
          ),
          "utf8",
        );
        const total = /uint256 constant NUMBER_PUBLIC_INPUTS = (\d+);/.exec(
          source,
        );
        const pairing = /uint256 constant PAIRING_POINTS_SIZE = (\d+);/.exec(
          source,
        );
        if (total === null || pairing === null) {
          throw new Error(
            `${CIRCUIT_SOURCES[c]}.sol declares no public-input or pairing-point count`,
          );
        }
        expect(Number(total[1]) - Number(pairing[1]), `circuit ${c}`).to.equal(
          pinned[c],
        );
        expect(await f.registry.statementLength(c), `circuit ${c}`).to.equal(
          BigInt(pinned[c]),
        );
      }
      await expect(f.registry.statementLength(10))
        .to.be.revertedWithCustomError(f.registry, "UnknownCircuitId")
        .withArgs(10);

      const deposit = await deployHonk("DepositVerifier");
      await expect(
        govern(
          f,
          registerCall(
            f,
            registration(deposit, WITHDRAW, "WithdrawVerifier"),
            await depositPair(f),
          ),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "StatementLengthMismatch")
        .withArgs(WITHDRAW, 13, 17);
    });
  });

  describe("removal is instant and only restricts", function () {
    it("the guardian removes a live verifier in one transaction: the slot is held shut and that circuit stops", async function () {
      const f = await loadFixture(deployRegistryPool);
      const v = f.standard[DEPOSIT];
      await expect(f.registry.connect(f.guardian).remove(v))
        .to.emit(f.registry, "VerifierRemoved")
        .withArgs(v, DEPOSIT, true, f.guardian.address)
        .and.to.emit(f.pool, "VerifierUpdated")
        .withArgs(DEPOSIT, v, f.heldShut);
      expect(await f.pool.verifier(DEPOSIT)).to.equal(f.heldShut);
      expect(await f.registry.liveVerifier(DEPOSIT)).to.equal(
        ethers.ZeroAddress,
      );
      expect((await f.registry.entry(v)).status).to.equal(STATUS_REMOVED);
      const stub = await ethers.getContractAt("RevertingVerifier", f.heldShut);
      await expect(
        makeDeposit(f.pool, f.token, f.alice, 10n),
      ).to.be.revertedWithCustomError(stub, "VerifierNotConfigured");
    });

    it("a removed verifier never returns: it cannot be activated or registered again", async function () {
      const f = await loadFixture(deployRegistryPool);
      const v = f.standard[TRANSFER];
      await (await f.registry.connect(f.guardian).remove(v)).wait();
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("activate", [v])),
      )
        .to.be.revertedWithCustomError(f.registry, "NotActive")
        .withArgs(v);
      await expect(
        govern(
          f,
          registerCall(
            f,
            registration(v, TRANSFER, "TransferVerifier"),
            await depositPair(f),
          ),
        ),
      )
        .to.be.revertedWithCustomError(f.registry, "AlreadyRegistered")
        .withArgs(v);
      await expect(f.registry.connect(f.guardian).remove(v))
        .to.be.revertedWithCustomError(f.registry, "NotActive")
        .withArgs(v);
    });

    it("the exit verifiers cannot be removed by anyone while live, but governance can replace one", async function () {
      const f = await loadFixture(deployRegistryPool);
      const w = f.standard[WITHDRAW];
      const exits = [WITHDRAW, PUBLIC_CLAIM, WITHDRAW_MULTISIG];
      for (const c of exits) {
        expect(await f.registry.isExitCircuit(c), `circuit ${c}`).to.equal(
          true,
        );
      }
      expect(await f.registry.isExitCircuit(10)).to.equal(false);
      for (let c = 0; c < 10; c++) {
        if (exits.includes(c)) continue;
        expect(await f.registry.isExitCircuit(c), `circuit ${c}`).to.equal(
          false,
        );
      }
      await expect(f.registry.connect(f.guardian).remove(w))
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(WITHDRAW, w);
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("remove", [w])),
      )
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(WITHDRAW, w);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(w);
      const claim = f.standard[PUBLIC_CLAIM];
      await expect(f.registry.connect(f.guardian).remove(claim))
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(PUBLIC_CLAIM, claim);

      const inputs = await withdrawInputs(f);
      const p = await proveWithdraw(inputs);
      const replacement = registration(
        await deployHonk("WithdrawVerifier"),
        WITHDRAW,
        "WithdrawVerifier",
      );
      await govern(
        f,
        registerCall(f, replacement, {
          proof: ethers.hexlify(p.proof),
          statement: p.publicInputs,
        }),
      );
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [
          replacement.verifier,
        ]),
      );
      await expect(f.registry.connect(f.guardian).remove(w))
        .to.emit(f.registry, "VerifierRemoved")
        .withArgs(w, WITHDRAW, false, f.guardian.address);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(replacement.verifier);
      await (
        await f.pool.connect(f.alice).withdraw(p.proof, p.publicInputs)
      ).wait();
    });

    it("only the guardian or the governor removes; nobody but the registry writes a pool slot", async function () {
      const f = await loadFixture(deployRegistryPool);
      for (const caller of [f.deployer, f.outsider, f.alice]) {
        await expect(f.registry.connect(caller).remove(f.standard[DEPOSIT]))
          .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
          .withArgs(caller.address);
      }
      for (const caller of [f.deployer, f.guardian, f.outsider]) {
        await expect(f.pool.connect(caller).setVerifier(DEPOSIT, f.heldShut))
          .to.be.revertedWithCustomError(
            f.pool,
            "AccessControlUnauthorizedAccount",
          )
          .withArgs(caller.address, VERIFIER_REGISTRY_ROLE);
      }
    });

    it("the Timelock, as pool admin and upgrader, can neither set a slot nor hand the registry role to anyone", async function () {
      const f = await loadFixture(deployRegistryPool);
      expect(await f.pool.hasRole(ethers.ZeroHash, f.timelockAddr)).to.equal(
        true,
      );
      expect(
        await f.pool.hasRole(ethers.id("UPGRADER_ROLE"), f.timelockAddr),
      ).to.equal(true);
      expect(
        await f.pool.hasRole(VERIFIER_REGISTRY_ROLE, f.registryAddr),
      ).to.equal(true);
      expect(await f.pool.getRoleAdmin(VERIFIER_REGISTRY_ROLE)).to.equal(
        VERIFIER_REGISTRY_ROLE,
      );
      const poolAddr = await f.pool.getAddress();
      for (const data of [
        f.pool.interface.encodeFunctionData("setVerifier", [
          DEPOSIT,
          f.heldShut,
        ]),
        f.pool.interface.encodeFunctionData("grantRole", [
          VERIFIER_REGISTRY_ROLE,
          f.timelockAddr,
        ]),
      ]) {
        const salt = ethers.hexlify(ethers.randomBytes(32));
        await (
          await f.timelock
            .connect(f.gov)
            .schedule(poolAddr, 0, data, ethers.ZeroHash, salt, DELAY)
        ).wait();
        await time.increase(DELAY);
        await expect(
          f.timelock
            .connect(f.gov)
            .execute(poolAddr, 0, data, ethers.ZeroHash, salt),
        )
          .to.be.revertedWithCustomError(
            f.pool,
            "AccessControlUnauthorizedAccount",
          )
          .withArgs(f.timelockAddr, VERIFIER_REGISTRY_ROLE);
      }
    });
  });

  describe("an exit circuit's live verifier is suspended, never removed, and for at most 72 h", function () {
    it("withdraw_multisig's live verifier cannot be removed by the guardian or the governor, only suspended by the council", async function () {
      const f = await loadFixture(deployRegistryPool);
      const p = await proveWithdraw(await withdrawInputs(f));
      const pair = {
        proof: ethers.hexlify(p.proof),
        statement: p.publicInputs,
      };
      const pinned = await (
        await deployContract("PinnedProofVerifier", [
          ethers.keccak256(pair.proof),
          statementHash(pair.statement),
        ])
      ).getAddress();
      await govern(
        f,
        registerCall(
          f,
          registration(pinned, WITHDRAW_MULTISIG, "WithdrawMultisigVerifier"),
          pair,
        ),
      );
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [pinned]),
      );
      expect(await f.pool.verifier(WITHDRAW_MULTISIG)).to.equal(pinned);
      await expect(f.registry.connect(f.guardian).remove(pinned))
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(WITHDRAW_MULTISIG, pinned);
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("remove", [pinned])),
      )
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(WITHDRAW_MULTISIG, pinned);
      await expect(f.registry.connect(f.council).suspend(pinned))
        .to.emit(f.pool, "ExitCircuitSuspended")
        .and.not.to.emit(f.pool, "VerifierUpdated");
      expect(await f.pool.verifier(WITHDRAW_MULTISIG)).to.equal(pinned);
    });

    it("the council suspends the live withdraw verifier instantly; it reopens by itself 72 h later, anyone then clears the record, and it is suspendable once", async function () {
      const f = await loadFixture(deployRegistryPool);
      const p = await proveWithdraw(await withdrawInputs(f));
      const w = f.standard[WITHDRAW];
      expect(await f.registry.EXIT_SUSPENSION()).to.equal(EXIT_SUSPENSION);
      const tx = await f.registry.connect(f.council).suspend(w);
      const block = await ethers.provider.getBlock(
        (await tx.wait())!.blockNumber,
      );
      const until = BigInt(block!.timestamp) + EXIT_SUSPENSION;
      await expect(tx)
        .to.emit(f.registry, "VerifierSuspended")
        .withArgs(WITHDRAW, w, until, f.council.address)
        .and.to.emit(f.pool, "ExitCircuitSuspended")
        .withArgs(WITHDRAW, until);
      expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(until);
      expect(await f.registry.liveVerifier(WITHDRAW)).to.equal(w);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(w);
      await expect(f.pool.connect(f.alice).withdraw(p.proof, p.publicInputs))
        .to.be.revertedWithCustomError(f.pool, "ExitSuspended")
        .withArgs(WITHDRAW, until);

      await time.increaseTo(until - 2n);
      await expect(f.registry.connect(f.outsider).liftSuspension(WITHDRAW))
        .to.be.revertedWithCustomError(f.registry, "SuspensionRunning")
        .withArgs(WITHDRAW, until);
      await time.setNextBlockTimestamp(until);
      await (
        await f.pool.connect(f.alice).withdraw(p.proof, p.publicInputs)
      ).wait();
      const lift = await f.registry
        .connect(f.outsider)
        .liftSuspension(WITHDRAW);
      console.log(
        `      suspend ${(await tx.wait())?.gasUsed} gas, liftSuspension ${(await lift.wait())?.gasUsed} gas`,
      );
      await expect(lift)
        .to.emit(f.registry, "SuspensionLifted")
        .withArgs(WITHDRAW, w, f.outsider.address)
        .and.not.to.emit(f.pool, "ExitCircuitReopened");
      expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(w);

      await expect(f.registry.connect(f.council).suspend(w))
        .to.be.revertedWithCustomError(f.registry, "SuspensionAlreadyUsed")
        .withArgs(w);
      await expect(f.registry.connect(f.outsider).liftSuspension(WITHDRAW))
        .to.be.revertedWithCustomError(f.registry, "NotSuspended")
        .withArgs(WITHDRAW);
    });

    it("only a live exit verifier is suspendable, by the council alone; the governor lifts early and an activation ends a suspension", async function () {
      const f = await loadFixture(deployRegistryPool);
      const p = await proveWithdraw(await withdrawInputs(f));
      await expect(f.registry.connect(f.council).suspend(f.standard[DEPOSIT]))
        .to.be.revertedWithCustomError(f.registry, "NotExitCircuit")
        .withArgs(DEPOSIT);
      await expect(f.registry.connect(f.council).suspend(f.outsider.address))
        .to.be.revertedWithCustomError(f.registry, "NotActive")
        .withArgs(f.outsider.address);
      for (const caller of [f.outsider, f.guardian, f.gov]) {
        await expect(f.registry.connect(caller).suspend(f.standard[WITHDRAW]))
          .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
          .withArgs(caller.address);
      }

      const replacement = registration(
        await deployHonk("WithdrawVerifier"),
        WITHDRAW,
        "WithdrawVerifier",
      );
      await govern(
        f,
        registerCall(f, replacement, {
          proof: ethers.hexlify(p.proof),
          statement: p.publicInputs,
        }),
      );
      await expect(f.registry.connect(f.council).suspend(replacement.verifier))
        .to.be.revertedWithCustomError(f.registry, "NotLive")
        .withArgs(replacement.verifier);

      const claim = f.standard[PUBLIC_CLAIM];
      await (await f.registry.connect(f.council).suspend(claim)).wait();
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("liftSuspension", [
            PUBLIC_CLAIM,
          ]),
        ),
      )
        .to.emit(f.registry, "SuspensionLifted")
        .withArgs(PUBLIC_CLAIM, claim, f.timelockAddr)
        .and.to.emit(f.pool, "ExitCircuitReopened")
        .withArgs(PUBLIC_CLAIM);
      expect(await f.pool.verifier(PUBLIC_CLAIM)).to.equal(claim);

      const [, nextClosureAt] = await f.pool.exitState();
      await expect(f.registry.connect(f.council).suspend(f.standard[WITHDRAW]))
        .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
        .withArgs(nextClosureAt);
      await time.increaseTo(nextClosureAt);
      await (
        await f.registry.connect(f.council).suspend(f.standard[WITHDRAW])
      ).wait();
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [
          replacement.verifier,
        ]),
      );
      expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(replacement.verifier);
      await expect(f.registry.connect(f.outsider).liftSuspension(WITHDRAW))
        .to.be.revertedWithCustomError(f.registry, "NotSuspended")
        .withArgs(WITHDRAW);
      await (
        await f.pool.connect(f.alice).withdraw(p.proof, p.publicInputs)
      ).wait();
    });
  });

  describe("preflight: a new verifier must accept a valid proof and reject two tampered copies", function () {
    it("registers a fresh real verifier with a real proof, at a measured gas cost", async function () {
      const f = await loadFixture(deployRegistryPool);
      const r = await freshDepositVerifier();
      const receipt = await (
        await govern(f, registerCall(f, r, await depositPair(f)))
      ).wait();
      expect((await f.registry.entry(r.verifier)).keyHash).to.equal(r.keyHash);
      console.log(
        `      register (real deposit verifier, via Timelock): ${receipt?.gasUsed} gas`,
      );
    });

    it("refuses a verifier that accepts everything (tampered statement accepted)", async function () {
      const f = await loadFixture(deployRegistryPool);
      const stub = await (await deployContract("StubVerifier")).getAddress();
      await expect(
        govern(f, registerCall(f, depositEntry(stub), await depositPair(f))),
      )
        .to.be.revertedWithCustomError(
          f.registry,
          "PreflightAcceptedTamperedStatement",
        )
        .withArgs(stub);
    });

    it("refuses a verifier that ignores the proof bytes (tampered proof accepted)", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      const lazy = await (
        await deployContract("StatementOnlyVerifier", [
          statementHash(pair.statement),
        ])
      ).getAddress();
      await expect(govern(f, registerCall(f, depositEntry(lazy), pair)))
        .to.be.revertedWithCustomError(
          f.registry,
          "PreflightAcceptedTamperedProof",
        )
        .withArgs(lazy);
    });

    it("refuses a verifier that rejects the valid proof, including the right backend for the wrong circuit", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      const rejecting = await (
        await deployContract("FalseVerifier")
      ).getAddress();
      const wrongCircuit = await deployHonk("PublicClaimVerifier");
      for (const verifier of [rejecting, wrongCircuit]) {
        await expect(govern(f, registerCall(f, depositEntry(verifier), pair)))
          .to.be.revertedWithCustomError(f.registry, "PreflightRejectedValid")
          .withArgs(verifier);
      }
    });

    it("an under-funded tampered call is not mistaken for a rejection", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      const burner = await (
        await deployContract("GasBurningVerifier", [
          ethers.keccak256(pair.proof),
          statementHash(pair.statement),
        ])
      ).getAddress();
      await expect(govern(f, registerCall(f, depositEntry(burner), pair)))
        .to.be.revertedWithCustomError(f.registry, "PreflightOutOfGas")
        .withArgs(burner);
    });

    it("refuses bad metadata, a non-canonical or empty preflight, the held-shut stub, an EOA and an unknown circuit", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pair = await depositPair(f);
      const r = await freshDepositVerifier();
      const aliased = [...pair.statement];
      aliased[0] = ethers.toBeHex(BigInt(aliased[0]) + BN254_FR, 32);
      const cases: [Registration, ProofPair, string, unknown[]][] = [
        [
          { ...r, proofSystem: ethers.ZeroHash },
          pair,
          "InvalidMetadata",
          [r.verifier],
        ],
        [
          { ...r, keyHash: ethers.ZeroHash },
          pair,
          "InvalidMetadata",
          [r.verifier],
        ],
        [{ ...r, statementVersion: 2 }, pair, "StatementVersionMismatch", [2]],
        [{ ...r, circuitId: 10 }, pair, "UnknownCircuitId", [10]],
        [
          { ...r, verifier: f.heldShut },
          pair,
          "HeldShutVerifierNotRegistrable",
          [],
        ],
        [
          { ...r, verifier: f.outsider.address },
          pair,
          "NoCode",
          [f.outsider.address],
        ],
        [
          { ...r, verifier: f.standard[DEPOSIT] },
          pair,
          "AlreadyRegistered",
          [f.standard[DEPOSIT]],
        ],
        [r, { ...pair, statement: aliased }, "NonCanonicalField", []],
        [
          r,
          { ...pair, statement: [] },
          "StatementLengthMismatch",
          [DEPOSIT, 0, 13],
        ],
        [
          r,
          { ...pair, proof: "0x" + "00".repeat(31) },
          "PreflightInputTooShort",
          [],
        ],
      ];
      for (const [reg, p, error, args] of cases) {
        await expect(govern(f, registerCall(f, reg, p)), error)
          .to.be.revertedWithCustomError(f.registry, error)
          .withArgs(...args);
      }
    });
  });

  describe("launch control burns for good", function () {
    it("after the guardian burns it, nobody holds instant removal or the emergency declaration; the governor keeps its delayed removal and the council its bounded suspension", async function () {
      const f = await loadFixture(deployRegistryPool);
      await expect(f.registry.connect(f.guardian).burnLaunchControl())
        .to.emit(f.registry, "LaunchControlBurned")
        .withArgs(f.guardian.address)
        .and.to.emit(f.registry, "GuardianChanged")
        .withArgs(f.guardian.address, ethers.ZeroAddress);
      expect(await f.registry.guardian()).to.equal(ethers.ZeroAddress);
      expect(await f.registry.launchControlBurned()).to.equal(true);
      for (const caller of [f.guardian, f.deployer, f.outsider, f.gov]) {
        await expect(f.registry.connect(caller).remove(f.standard[DEPOSIT]))
          .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
          .withArgs(caller.address);
        await expect(f.registry.connect(caller).declareCryptographicEmergency())
          .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
          .withArgs(caller.address);
        await expect(f.registry.connect(caller).burnLaunchControl())
          .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
          .withArgs(caller.address);
        await expect(f.registry.connect(caller).suspend(f.standard[WITHDRAW]))
          .to.be.revertedWithCustomError(f.registry, "NotSecurityCouncil")
          .withArgs(caller.address);
      }
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData(
            "declareCryptographicEmergency",
          ),
        ),
      ).to.be.revertedWithCustomError(f.registry, "LaunchControlIsBurned");
      expect(await f.registry.cryptographicEmergencySince()).to.equal(0n);
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("setGuardian", [
            f.guardian.address,
          ]),
        ),
      ).to.be.revertedWithCustomError(f.registry, "LaunchControlIsBurned");
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("burnLaunchControl")),
      ).to.be.revertedWithCustomError(f.registry, "LaunchControlIsBurned");
      expect(await f.registry.guardian()).to.equal(ethers.ZeroAddress);

      await govern(
        f,
        f.registry.interface.encodeFunctionData("remove", [
          f.standard[DEPOSIT],
        ]),
      );
      expect(await f.pool.verifier(DEPOSIT)).to.equal(f.heldShut);
    });

    it("governance may burn it on the roadmap step, and may hand it to a new guardian before then", async function () {
      const f = await loadFixture(deployRegistryPool);
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("setGuardian", [
            f.outsider.address,
          ]),
        ),
      )
        .to.emit(f.registry, "GuardianChanged")
        .withArgs(f.guardian.address, f.outsider.address);
      await expect(f.registry.connect(f.guardian).remove(f.standard[DEPOSIT]))
        .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
        .withArgs(f.guardian.address);
      await expect(
        f.registry.connect(f.guardian).setGuardian(f.guardian.address),
      ).to.be.revertedWithCustomError(f.registry, "NotGovernor");
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("setGuardian", [
            ethers.ZeroAddress,
          ]),
        ),
      ).to.be.revertedWithCustomError(f.registry, "ZeroAddress");
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("burnLaunchControl")),
      )
        .to.emit(f.registry, "LaunchControlBurned")
        .withArgs(f.timelockAddr);
      expect(await f.registry.guardian()).to.equal(ethers.ZeroAddress);
      await expect(f.registry.connect(f.outsider).remove(f.standard[DEPOSIT]))
        .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
        .withArgs(f.outsider.address);
    });

    it("a cryptographic emergency is declared once, instantly, and nothing withdraws it", async function () {
      const f = await loadFixture(deployRegistryPool);
      expect(await f.registry.cryptographicEmergencySince()).to.equal(0n);
      await expect(
        f.registry.connect(f.outsider).declareCryptographicEmergency(),
      )
        .to.be.revertedWithCustomError(f.registry, "NotGuardianOrGovernor")
        .withArgs(f.outsider.address);
      const tx = await f.registry
        .connect(f.guardian)
        .declareCryptographicEmergency();
      await expect(tx)
        .to.emit(f.registry, "CryptographicEmergencyDeclared")
        .withArgs(f.guardian.address);
      const block = await ethers.provider.getBlock(
        (await tx.wait())!.blockNumber,
      );
      const since = await f.registry.cryptographicEmergencySince();
      expect(since).to.equal(BigInt(block!.timestamp));
      await expect(
        f.registry.connect(f.guardian).declareCryptographicEmergency(),
      )
        .to.be.revertedWithCustomError(f.registry, "EmergencyAlreadyDeclared")
        .withArgs(since);
    });

    it("every state-changing registry function is classified: governor adds, guardian-or-governor restricts, the council closes, one bind", function () {
      const declared: string[] = [];
      VerifierRegistry__factory.createInterface().forEachFunction((fn) => {
        if (fn.stateMutability !== "view" && fn.stateMutability !== "pure")
          declared.push(fn.name);
      });
      expect(declared.sort()).to.deep.equal(
        [
          "activate",
          "bindPool",
          "burnLaunchControl",
          "declareCryptographicEmergency",
          "liftSuspension",
          "register",
          "remove",
          "setGuardian",
          "setSecurityCouncil",
          "suspend",
        ].sort(),
      );
    });
  });

  describe("router safety: replay protection is the nullifier, never the proof bytes", function () {
    it("two different valid proofs of one withdraw statement cannot both spend, before or after a verifier swap", async function () {
      const f = await loadFixture(deployRegistryPool);
      const inputs = await withdrawInputs(f);
      const first = await proveWithdraw(inputs);
      const second = await proveWithdraw(inputs);
      expect(ethers.hexlify(second.proof)).to.not.equal(
        ethers.hexlify(first.proof),
      );
      expect(second.publicInputs).to.deep.equal(first.publicInputs);
      const live = f.standard[WITHDRAW];
      expect(
        await f.registry.verify(live, first.publicInputs, first.proof),
      ).to.equal(true);
      expect(
        await f.registry.verify(live, second.publicInputs, second.proof),
      ).to.equal(true);

      await (
        await f.pool.connect(f.alice).withdraw(first.proof, first.publicInputs)
      ).wait();
      await expect(
        f.pool.connect(f.alice).withdraw(second.proof, second.publicInputs),
      ).to.be.revertedWithCustomError(f.pool, "NullifierAlreadySpent");

      const replacement = registration(
        await deployHonk("WithdrawVerifier"),
        WITHDRAW,
        "WithdrawVerifier",
      );
      await govern(
        f,
        registerCall(f, replacement, {
          proof: ethers.hexlify(second.proof),
          statement: second.publicInputs,
        }),
      );
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [
          replacement.verifier,
        ]),
      );
      expect(await f.pool.verifier(WITHDRAW)).to.equal(replacement.verifier);
      await expect(
        f.pool.connect(f.alice).withdraw(second.proof, second.publicInputs),
      ).to.be.revertedWithCustomError(f.pool, "NullifierAlreadySpent");
    });

    it("one tree serves every verifier: a note minted under the old verifier spends under its replacement", async function () {
      const f = await loadFixture(deployRegistryPool);
      const inputs = await withdrawInputs(f);
      const p = await proveWithdraw(inputs);
      const replacement = registration(
        await deployHonk("WithdrawVerifier"),
        WITHDRAW,
        "WithdrawVerifier",
      );
      await govern(
        f,
        registerCall(f, replacement, {
          proof: ethers.hexlify(p.proof),
          statement: p.publicInputs,
        }),
      );
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [
          replacement.verifier,
        ]),
      );
      await expect(f.pool.connect(f.alice).withdraw(p.proof, p.publicInputs))
        .to.emit(f.pool, "NullifierSpent")
        .withArgs(p.publicInputs[5]);
    });

    it("one user-facing backend per circuit: once another entry is live, proofs only it accepts are what the pool takes", async function () {
      const f = await loadFixture(deployRegistryPool);
      const pinnedPair = await depositPair(f);
      const pinned = await (
        await deployContract("PinnedProofVerifier", [
          ethers.keccak256(pinnedPair.proof),
          statementHash(pinnedPair.statement),
        ])
      ).getAddress();
      await govern(f, registerCall(f, depositEntry(pinned), pinnedPair));
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [pinned]),
      );
      expect(await f.pool.verifier(DEPOSIT)).to.equal(pinned);
      expect((await f.registry.entry(f.standard[DEPOSIT])).status).to.equal(
        STATUS_ACTIVE,
      );
      await expect(
        makeDeposit(f.pool, f.token, f.alice, 10n),
      ).to.be.revertedWithCustomError(f.pool, "InvalidProof");
    });
  });

  describe("binding the pool", function () {
    async function unboundRegistry() {
      const f = await loadFixture(deployRegistryPool);
      const registry = (await deployContract("VerifierRegistry", [
        f.timelockAddr,
        DELAY,
        f.guardian.address,
        f.council.address,
        f.heldShut,
        f.standard.map((v, i) => registration(v, i, STANDARD[i])),
      ])) as unknown as VerifierRegistry;
      return { f, registry };
    }

    it("binds once, only from the deployer, only to a pool that granted it the role and whose slots match", async function () {
      const { f, registry } = await unboundRegistry();
      const poolAddr = await f.pool.getAddress();
      await expect(registry.connect(f.outsider).bindPool(poolAddr))
        .to.be.revertedWithCustomError(registry, "NotBinder")
        .withArgs(f.outsider.address);
      await expect(registry.bindPool(poolAddr))
        .to.be.revertedWithCustomError(registry, "RegistryRoleMissing")
        .withArgs(poolAddr);
      await expect(registry.bindPool(f.outsider.address))
        .to.be.revertedWithCustomError(registry, "NoCode")
        .withArgs(f.outsider.address);
      await expect(f.registry.bindPool(poolAddr)).to.be.revertedWithCustomError(
        f.registry,
        "PoolAlreadyBound",
      );
      await expect(
        registry.connect(f.guardian).remove(f.standard[DEPOSIT]),
      ).to.be.revertedWithCustomError(registry, "PoolNotBound");
    });

    it("refuses a pool whose slots differ from the registry's record", async function () {
      const [deployer, hardPauser, guardian] = await ethers.getSigners();
      const poseidon = await deployContract("Poseidon2");
      const heldShut = await (
        await deployContract("RevertingVerifier")
      ).getAddress();
      const timelock = await deployContract("TimelockController", [
        0,
        [deployer.address],
        [deployer.address],
        ethers.ZeroAddress,
      ]);
      const deposit = await deployHonk("DepositVerifier");
      const registry = (await deployContract("VerifierRegistry", [
        await timelock.getAddress(),
        0,
        guardian.address,
        hardPauser.address,
        heldShut,
        [registration(deposit, DEPOSIT, "DepositVerifier")],
      ])) as unknown as VerifierRegistry;
      const other = await deployHonk("DepositVerifier");
      const factory = await ethers.getContractFactory("DarkPool", {
        libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
      });
      const slots = [other, ...Array<string>(9).fill(heldShut)];
      const proxy = await upgrades.deployProxy(
        factory,
        [
          [
            ...slots,
            COMPLIANCE_PK[0],
            COMPLIANCE_PK[1],
            0,
            deployer.address,
            guardian.address,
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
      await expect(registry.bindPool(await proxy.getAddress()))
        .to.be.revertedWithCustomError(registry, "PoolSlotMismatch")
        .withArgs(DEPOSIT, deposit, other);
    });

    it("refuses a genesis that lists one circuit twice or names a zero governor or guardian", async function () {
      const [deployer, council, guardian] = await ethers.getSigners();
      const heldShut = await (
        await deployContract("RevertingVerifier")
      ).getAddress();
      const timelock = await (
        await deployContract("TimelockController", [
          0,
          [deployer.address],
          [deployer.address],
          ethers.ZeroAddress,
        ])
      ).getAddress();
      const a = registration(
        await deployHonk("DepositVerifier"),
        DEPOSIT,
        "DepositVerifier",
      );
      const b = registration(
        await deployHonk("DepositVerifier"),
        DEPOSIT,
        "DepositVerifier",
      );
      const factory = await ethers.getContractFactory("VerifierRegistry");
      await expect(
        factory.deploy(
          timelock,
          0,
          guardian.address,
          council.address,
          heldShut,
          [a, b],
        ),
      )
        .to.be.revertedWithCustomError(factory, "GenesisCircuitTaken")
        .withArgs(DEPOSIT);
      await expect(
        factory.deploy(
          ethers.ZeroAddress,
          0,
          guardian.address,
          council.address,
          heldShut,
          [],
        ),
      ).to.be.revertedWithCustomError(factory, "ZeroAddress");
      await expect(
        factory.deploy(
          timelock,
          0,
          ethers.ZeroAddress,
          council.address,
          heldShut,
          [],
        ),
      ).to.be.revertedWithCustomError(factory, "ZeroAddress");
      await expect(
        factory.deploy(
          timelock,
          0,
          guardian.address,
          council.address,
          guardian.address,
          [],
        ),
      )
        .to.be.revertedWithCustomError(factory, "NoCode")
        .withArgs(guardian.address);
    });

    it("the pool refuses a zero registry at initialize", async function () {
      const [deployer, hardPauser, guardian] = await ethers.getSigners();
      const poseidon = await deployContract("Poseidon2");
      const stub = await (await deployContract("StubVerifier")).getAddress();
      const factory = await ethers.getContractFactory("DarkPool", {
        libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
      });
      await expect(
        upgrades.deployProxy(
          factory,
          [
            [
              ...Array<string>(10).fill(stub),
              COMPLIANCE_PK[0],
              COMPLIANCE_PK[1],
              0,
              deployer.address,
              guardian.address,
              deployer.address,
              ethers.ZeroAddress,
              hardPauser.address,
            ],
          ],
          {
            kind: "uups",
            initializer: "initialize",
            unsafeAllow: ["external-library-linking"],
          },
        ),
      ).to.be.revertedWithCustomError(factory, "ZeroVerifierRegistry");
    });
  });
});
