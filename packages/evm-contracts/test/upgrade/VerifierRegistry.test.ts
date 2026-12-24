import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  VerifierRegistry__factory,
  type DarkPool,
  type MockERC20,
  type TimelockController,
  type VerifierRegistry,
} from "../../typechain-types";
import { KEY_7G, b32, proofOf } from "../kage/pairFixtures";
import {
  CIRCUIT_COMPLIANCE_KEY,
  COMPLIANCE_KEY_LENGTH,
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
} from "../helpers/statement";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Spender } from "../helpers/noteActions";
import {
  GROTH16_PROOF_SYSTEM,
  loadCircuitKeys,
} from "../../scripts/circuit-keys";
import { revertName } from "../../scripts/circuit-table";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { poolGuards } from "../helpers/poolGuards";
import { SCALAR_ORDER } from "../helpers/groth16";
import {
  deployVerifier,
  deployVerifierAddress,
  publicWordCount,
  verifierKeyHash,
} from "../helpers/verifiers";

const DELAY = 3600;
const VERIFIER_REGISTRY_ROLE = ethers.id("VERIFIER_REGISTRY_ROLE");
const STANDARD = [
  "DepositVerifier",
  "WithdrawVerifier",
  "TransferVerifier",
  "JoinVerifier",
  "SplitVerifier",
  "PostingVerifier",
] as const;
const CIRCUIT_COUNT = STANDARD.length;
// The second proof's one-word slot, and the first id with no statement length (CircuitIds.sol).
const CIRCUIT_DUAL_PROOF = 6;
const RESERVED_ID = 13;
const DEPOSIT = 0;
const WITHDRAW = 1;
const TRANSFER = 2;
const STATUS_ACTIVE = 1n;
const STATUS_REMOVED = 2n;
const EXIT_SUSPENSION = 72n * 3600n;

interface Registration {
  verifier: string;
  circuitId: number;
  statementVersion: number;
  proofSystem: string;
  keyHash: string;
  kindMask: number;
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
  return {
    verifier,
    circuitId,
    statementVersion: 1,
    proofSystem: GROTH16_PROOF_SYSTEM,
    keyHash: verifierKeyHash(name),
    kindMask: 0,
  };
}

async function deployContract(name: string, args: unknown[] = []) {
  const contract = await (
    await ethers.getContractFactory(name)
  ).deploy(...args);
  await contract.waitForDeployment();
  return contract;
}

/**
 * A pool on the generated verifiers whose admin and upgrader are a Timelock, with the registry as its only verifier
 * writer and the council as its hard pauser. Deployed fresh for every test: the real-proof pool keeps a mirror of the
 * tree in memory, which a chain snapshot would not roll back.
 */
async function deployRegistryPool() {
  const [deployer, gov, guardian, alice, outsider, council] =
    await ethers.getSigners();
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
  let registry: VerifierRegistry | undefined;
  let standard: string[] = [];
  const rp = await RealProofPool.deploy({
    admin: deployer,
    pauser: guardian,
    upgrader: deployer,
    hardPauser: council,
    complianceSecret: 0xc0ffee5n,
    governor: timelockAddr,
    registryFor: async (verifiers, complianceKeyVerifier) => {
      standard = [...verifiers];
      registry = (await deployContract("VerifierRegistry", [
        timelockAddr,
        DELAY,
        guardian.address,
        council.address,
        heldShut,
        [
          ...verifiers.map((v, i) => registration(v, i, STANDARD[i])),
          registration(
            complianceKeyVerifier,
            CIRCUIT_COMPLIANCE_KEY,
            "ComplianceKeyVerifier",
          ),
        ],
      ])) as unknown as VerifierRegistry;
      return registry.getAddress();
    },
  });
  if (registry === undefined) throw new Error("the registry was not deployed");
  const pool: DarkPool = rp.pool;
  await (await registry.bindPool(await pool.getAddress())).wait();
  const owner = await keySpender(0xa11cen, 0x8a11cen);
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
    registryAddr: await registry.getAddress(),
    pool,
    token: rp.token as MockERC20,
    standard,
    heldShut,
    rp,
    owner,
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
    const { proof } = await f.rp.depositProof(f.owner, 100n);
    return {
      proof: ethers.hexlify(proof.proof),
      statement: proof.publicInputs,
    };
  })();
  return depositPairCache;
}

/** Lands a deposit of 100 and proves a withdraw of 40 of it to alice. */
async function withdrawPair(f: Fixture) {
  const input = await f.rp.landDeposit("deposit", f.owner, 100n);
  const { proof, change } = await f.rp.withdrawProof({
    input,
    value: 40n,
    recipient: f.alice.address,
  });
  return { proof, change, input };
}

/** The same spend proved again at the current block time, for a withdraw landed past the first proof's life. */
async function reproveWithdraw(
  f: Fixture,
  input: Awaited<ReturnType<typeof withdrawPair>>["input"],
  change: Awaited<ReturnType<typeof withdrawPair>>["change"],
) {
  const { proof } = await f.rp.withdrawProof({
    input,
    value: 40n,
    recipient: f.alice.address,
    change,
  });
  return proof;
}

function withdraw(
  f: Fixture,
  p: { proof: Uint8Array | string; publicInputs: string[] },
) {
  return f.pool
    .connect(f.alice)
    .withdraw(p.proof, p.publicInputs, OPEN_CONTEXT, ethers.ZeroHash);
}

const depositEntry = (verifier: string): Registration =>
  registration(verifier, DEPOSIT, "DepositVerifier");

async function freshDepositVerifier(): Promise<Registration> {
  return depositEntry(await deployVerifierAddress("DepositVerifier"));
}

/** A keystore on accept-all verifiers, for pools that never spend. */
const KEY_7G_PROOF = proofOf([b32(KEY_7G[0]), b32(KEY_7G[1])]);

/** The compliance key verifier of these pools: it takes the hash of the key's two words as the proof. */
async function keyVerifier(): Promise<string> {
  return (
    await (await ethers.getContractFactory("KeyHashVerifier")).deploy()
  ).getAddress();
}

async function stubKeystore(): Promise<string> {
  const stub = await (await deployContract("StubVerifier")).getAddress();
  return (
    await deployContract("Keystore", [stub, stub, KEYSTORE_WINDOW])
  ).getAddress();
}

/** Deposits through the pool's live deposit verifier. */
function deposit(f: Fixture, owner: Spender = f.owner) {
  return f.rp.landDeposit("deposit", owner, 10n);
}

describe("VerifierRegistry: the only writer of the pool's verifier slots", function () {
  this.timeout(300_000);

  describe("entries, key binding and the statement-first check", function () {
    it("records each genesis verifier live with its VK_HASH as key hash, one per pool circuit", async function () {
      const f = await deployRegistryPool();
      expect(await f.registry.CIRCUIT_COUNT()).to.equal(16n);
      for (let c = 0; c < CIRCUIT_COUNT; c++) {
        const live = await f.registry.liveVerifier(c);
        expect(await f.pool.verifier(c), `slot ${c}`).to.equal(live);
        expect(live).to.equal(f.standard[c]);
        const e = await f.registry.entry(live);
        expect(e.status).to.equal(STATUS_ACTIVE);
        expect(e.circuitId).to.equal(BigInt(c));
        expect(e.statementVersion).to.equal(1n);
        expect(e.proofSystem).to.equal(GROTH16_PROOF_SYSTEM);
        expect(e.keyHash).to.equal(
          [...loadCircuitKeys().values()].find(
            (k) => k.contract === STANDARD[c],
          )?.vkHash,
        );
      }
    });

    it("verify accepts a real proof for its statement and rejects a changed statement word", async function () {
      const f = await deployRegistryPool();
      const pair = await depositPair(f);
      const live = f.standard[DEPOSIT];
      expect(
        await f.registry.verify(live, pair.statement, pair.proof),
      ).to.equal(true);
      const changed = [...pair.statement];
      changed[4] = ethers.toBeHex(BigInt(changed[4]) + 1n, 32);
      expect(await f.registry.verify(live, changed, pair.proof)).to.equal(
        false,
      );
    });

    it("the verifier key is bound: a deposit proof fails against the keystore-rotate verifier of the same statement length", async function () {
      const f = await deployRegistryPool();
      const pair = await depositPair(f);
      expect(pair.statement.length).to.equal(12);
      const rotate = await deployVerifier("KeystoreRotateVerifier");
      expect(
        await rotate
          .getFunction("verify")
          .staticCall(pair.proof, pair.statement),
      ).to.equal(false);
      expect(
        await f.registry.verify(
          f.standard[DEPOSIT],
          pair.statement,
          pair.proof,
        ),
      ).to.equal(true);
    });

    it("verify applies the pool's canonical-field rule and refuses an unknown or removed entry", async function () {
      const f = await deployRegistryPool();
      const pair = await depositPair(f);
      const aliased = [...pair.statement];
      aliased[4] = ethers.toBeHex(BigInt(aliased[4]) + SCALAR_ORDER, 32);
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
      const f = await deployRegistryPool();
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
      await deposit(f);
    });
  });

  describe("adding waits the governor's full delay", function () {
    it("a registration executes through the Timelock only once the delay has passed", async function () {
      const f = await deployRegistryPool();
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
        .withArgs(r.verifier, DEPOSIT, r.proofSystem, r.keyHash, 1, 0);
    });

    it("nobody but the governor registers or activates: not the guardian, the deployer or an outsider", async function () {
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
      const live = f.standard[DEPOSIT];
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("activate", [live])),
      )
        .to.be.revertedWithCustomError(f.registry, "AlreadyLive")
        .withArgs(live);
    });

    it("pins each circuit's statement length to the pool's and refuses a preflight of another length", async function () {
      const f = await deployRegistryPool();
      const pinned = [12, 18, 26, 16, 22, 10];
      for (let c = 0; c < CIRCUIT_COUNT; c++) {
        expect(publicWordCount(STANDARD[c]), `circuit ${c}`).to.equal(
          pinned[c],
        );
        expect(await f.registry.statementLength(c), `circuit ${c}`).to.equal(
          BigInt(pinned[c]),
        );
      }
      expect(await f.registry.statementLength(CIRCUIT_DUAL_PROOF)).to.equal(1n);
      expect(await f.registry.statementLength(CIRCUIT_COMPLIANCE_KEY)).to.equal(
        BigInt(COMPLIANCE_KEY_LENGTH),
      );
      expect(publicWordCount("ComplianceKeyVerifier")).to.equal(
        COMPLIANCE_KEY_LENGTH,
      );
      await expect(f.registry.statementLength(RESERVED_ID))
        .to.be.revertedWithCustomError(f.registry, "UnknownCircuitId")
        .withArgs(RESERVED_ID);

      const deposit = await deployVerifierAddress("DepositVerifier");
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
        .withArgs(WITHDRAW, 12, 18);
    });
  });

  describe("removal is instant and only restricts", function () {
    it("the guardian removes a live verifier in one transaction: the slot is held shut and that circuit stops", async function () {
      const f = await deployRegistryPool();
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
      await expect(deposit(f)).to.be.revertedWithCustomError(
        stub,
        "VerifierNotConfigured",
      );
    });

    it("a removed verifier never returns: it cannot be activated or registered again", async function () {
      const f = await deployRegistryPool();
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

    it("the exit verifier cannot be removed by anyone while live, but governance can replace it", async function () {
      const f = await deployRegistryPool();
      const w = f.standard[WITHDRAW];
      for (let c = 0; c < CIRCUIT_COUNT; c++) {
        expect(await f.registry.isExitCircuit(c), `circuit ${c}`).to.equal(
          c === WITHDRAW,
        );
      }
      expect(await f.registry.isExitCircuit(CIRCUIT_COUNT)).to.equal(false);
      await expect(f.registry.connect(f.guardian).remove(w))
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(WITHDRAW, w);
      await expect(
        govern(f, f.registry.interface.encodeFunctionData("remove", [w])),
      )
        .to.be.revertedWithCustomError(f.registry, "ExitVerifierProtected")
        .withArgs(WITHDRAW, w);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(w);

      const { proof: p } = await withdrawPair(f);
      const replacement = registration(
        await deployVerifierAddress("WithdrawVerifier"),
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
      await (await withdraw(f, p)).wait();
    });

    it("only the guardian or the governor removes; nobody but the registry writes a pool slot", async function () {
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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
    it("the council suspends the live withdraw verifier instantly; it reopens by itself 72 h later, anyone then clears the record, and it is suspendable once", async function () {
      const f = await deployRegistryPool();
      const { proof: p, change, input } = await withdrawPair(f);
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
      await expect(withdraw(f, p))
        .to.be.revertedWithCustomError(f.pool, "ExitSuspended")
        .withArgs(WITHDRAW, until);

      await time.increaseTo(until - 2n);
      await expect(f.registry.connect(f.outsider).liftSuspension(WITHDRAW))
        .to.be.revertedWithCustomError(f.registry, "SuspensionRunning")
        .withArgs(WITHDRAW, until);
      const late = await reproveWithdraw(f, input, change);
      await time.setNextBlockTimestamp(until);
      await (await withdraw(f, late)).wait();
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
      const f = await deployRegistryPool();
      const { proof: p, change, input } = await withdrawPair(f);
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
        await deployVerifierAddress("WithdrawVerifier"),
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

      const w = f.standard[WITHDRAW];
      await (await f.registry.connect(f.council).suspend(w)).wait();
      await expect(
        govern(
          f,
          f.registry.interface.encodeFunctionData("liftSuspension", [WITHDRAW]),
        ),
      )
        .to.emit(f.registry, "SuspensionLifted")
        .withArgs(WITHDRAW, w, f.timelockAddr)
        .and.to.emit(f.pool, "ExitCircuitReopened")
        .withArgs(WITHDRAW);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(w);

      // The lift ended the episode, so the next closure waits out the cooldown, whichever verifier it names.
      await govern(
        f,
        f.registry.interface.encodeFunctionData("activate", [
          replacement.verifier,
        ]),
      );
      const [, nextClosureAt] = await poolGuards(f.pool).exitState();
      await expect(f.registry.connect(f.council).suspend(replacement.verifier))
        .to.be.revertedWithCustomError(f.pool, "HardPauseCoolingDown")
        .withArgs(nextClosureAt);
      await time.increaseTo(nextClosureAt);
      await (
        await f.registry.connect(f.council).suspend(replacement.verifier)
      ).wait();
      await govern(f, f.registry.interface.encodeFunctionData("activate", [w]));
      expect(await f.registry.suspendedUntil(WITHDRAW)).to.equal(0n);
      expect(await f.pool.verifier(WITHDRAW)).to.equal(w);
      await expect(f.registry.connect(f.outsider).liftSuspension(WITHDRAW))
        .to.be.revertedWithCustomError(f.registry, "NotSuspended")
        .withArgs(WITHDRAW);
      await (await withdraw(f, await reproveWithdraw(f, input, change))).wait();
    });
  });

  describe("preflight: a new verifier must accept a valid proof and reject two tampered copies", function () {
    it("registers a fresh real verifier with a real proof, at a measured gas cost", async function () {
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
      const pair = await depositPair(f);
      const rejecting = await (
        await deployContract("FalseVerifier")
      ).getAddress();
      const wrongCircuit = await deployVerifierAddress(
        "KeystoreRotateVerifier",
      );
      for (const verifier of [rejecting, wrongCircuit]) {
        await expect(govern(f, registerCall(f, depositEntry(verifier), pair)))
          .to.be.revertedWithCustomError(f.registry, "PreflightRejectedValid")
          .withArgs(verifier);
      }
    });

    it("an under-funded tampered call is not mistaken for a rejection", async function () {
      const f = await deployRegistryPool();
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

    it("no gas limit turns a verifier that answers false when its precompile runs dry into a registration", async function () {
      const f = await deployRegistryPool();
      const pair = await depositPair(f);
      const gated = await (
        await deployContract("PrecompileGatedVerifier")
      ).getAddress();
      expect(
        await (
          await ethers.getContractAt("PrecompileGatedVerifier", gated)
        ).verify(pair.proof, pair.statement),
      ).to.equal(true);
      const asGovernor = f.registry.connect(
        await ethers.getImpersonatedSigner(await f.registry.governor()),
      );
      const seen = new Set<string>();
      for (let gas = 200_000n; gas <= 900_000n; gas += 5_000n) {
        const refusal = await asGovernor.register
          .staticCall(depositEntry(gated), pair.proof, pair.statement, {
            gasLimit: gas,
          })
          .then(
            () => "registered",
            (e: unknown) => revertName(f.registry, e) ?? "out of gas",
          );
        expect(refusal, `gas ${gas}`).to.not.equal("registered");
        seen.add(refusal);
      }
      expect([...seen].sort()).to.include.members([
        "PreflightAcceptedTamperedStatement",
        "PreflightRejectedValid",
      ]);
    });

    it("refuses bad metadata, a non-canonical or empty preflight, the held-shut stub, an EOA and an unknown circuit", async function () {
      const f = await deployRegistryPool();
      const pair = await depositPair(f);
      const r = await freshDepositVerifier();
      const aliased = [...pair.statement];
      aliased[0] = ethers.toBeHex(BigInt(aliased[0]) + SCALAR_ORDER, 32);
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
        [
          { ...r, kindMask: 1 << 1 },
          pair,
          "InvalidKindMask",
          [DEPOSIT, 1 << 1],
        ],
        [
          { ...r, circuitId: RESERVED_ID },
          pair,
          "UnknownCircuitId",
          [RESERVED_ID],
        ],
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
          [DEPOSIT, 0, 12],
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
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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
      const f = await deployRegistryPool();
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

    it("every state-changing registry function is classified: the governor adds, the guardian or governor restricts, the council closes or fails over, one bind", function () {
      const declared: string[] = [];
      VerifierRegistry__factory.createInterface().forEachFunction((fn) => {
        if (fn.stateMutability !== "view" && fn.stateMutability !== "pure")
          declared.push(fn.name);
      });
      expect(declared.sort()).to.deep.equal(
        [
          "activate",
          "adoptStandbyKeystore",
          "announce",
          "bindPool",
          "burnLaunchControl",
          "declareCryptographicEmergency",
          "enableSettlementModule",
          "failoverKeystore",
          "liftSuspension",
          "refreshStandbyKeystore",
          "register",
          "registerPairModule",
          "registerSettlementModule",
          "remove",
          "replacePairModuleVerifier",
          "replaceSettlementModuleVerifier",
          "setGuardian",
          "setSecurityCouncil",
          "setStandbyKeystore",
          "suspend",
        ].sort(),
      );
    });
  });

  describe("router safety: replay protection is the nullifier, never the proof bytes", function () {
    it("two different valid proofs of one withdraw statement cannot both spend, before or after a verifier swap", async function () {
      const f = await deployRegistryPool();
      const { proof: first, change, input } = await withdrawPair(f);
      const { proof: second } = await f.rp.withdrawProof({
        input,
        value: 40n,
        recipient: f.alice.address,
        change,
      });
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

      await (await withdraw(f, first)).wait();
      await expect(withdraw(f, second)).to.be.revertedWithCustomError(
        f.pool,
        "NullifierAlreadySpent",
      );

      const replacement = registration(
        await deployVerifierAddress("WithdrawVerifier"),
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
      await expect(withdraw(f, second)).to.be.revertedWithCustomError(
        f.pool,
        "NullifierAlreadySpent",
      );
    });

    it("one tree serves every verifier: a note minted under the old verifier spends under its replacement", async function () {
      const f = await deployRegistryPool();
      const { proof: p } = await withdrawPair(f);
      const replacement = registration(
        await deployVerifierAddress("WithdrawVerifier"),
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
      await expect(withdraw(f, p))
        .to.emit(f.pool, "NullifierSpent")
        .withArgs(p.publicInputs[8]);
    });

    it("one user-facing backend per circuit: once another entry is live, proofs only it accepts are what the pool takes", async function () {
      const f = await deployRegistryPool();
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
      await expect(deposit(f)).to.be.revertedWithCustomError(
        f.pool,
        "InvalidProof",
      );
    });
  });

  describe("binding the pool", function () {
    async function unboundRegistry() {
      const f = await deployRegistryPool();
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
      const deposit = await deployVerifierAddress("DepositVerifier");
      const registry = (await deployContract("VerifierRegistry", [
        await timelock.getAddress(),
        0,
        guardian.address,
        hardPauser.address,
        heldShut,
        [registration(deposit, DEPOSIT, "DepositVerifier")],
      ])) as unknown as VerifierRegistry;
      const other = await deployVerifierAddress("DepositVerifier");
      const factory = await ethers.getContractFactory("DarkPool", {
        libraries: await deployDarkPoolLibraries(await poseidon.getAddress()),
      });
      const slots = [
        other,
        ...Array<string>(CIRCUIT_COUNT - 1).fill(heldShut),
        await stubKeystore(),
      ];
      const proxy = await upgrades.deployProxy(
        factory,
        [
          [
            ...slots,
            KEY_7G[0],
            KEY_7G[1],
            0,
            deployer.address,
            guardian.address,
            deployer.address,
            await registry.getAddress(),
            hardPauser.address,
            await keyVerifier(),
            KEY_7G_PROOF,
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
        await deployVerifierAddress("DepositVerifier"),
        DEPOSIT,
        "DepositVerifier",
      );
      const b = registration(
        await deployVerifierAddress("DepositVerifier"),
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
              ...Array<string>(CIRCUIT_COUNT).fill(stub),
              await stubKeystore(),
              KEY_7G[0],
              KEY_7G[1],
              0,
              deployer.address,
              guardian.address,
              deployer.address,
              ethers.ZeroAddress,
              hardPauser.address,
              await keyVerifier(),
              KEY_7G_PROOF,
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
