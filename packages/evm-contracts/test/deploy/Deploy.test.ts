import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers, network } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  NO_BOUND,
  PAIR_SIDE_WORDS,
  decodeModuleRegistration,
  deploy,
  kageModuleLayout,
  kageModuleRegistration,
  readPairPreflight,
  type DeployResult,
  type GovernanceCall,
  type ModuleLayout,
} from "../../scripts/deploy";
import { scheduledKageRegistrationProblems } from "../../scripts/check-kage-module";
import {
  fundingReadiness,
  readinessRecord,
} from "../../scripts/funding-readiness";
import {
  loadCircuitKeys,
  loadHonestProof,
  requireVerifierAnswers,
} from "../../scripts/circuit-keys";
import { loadCircuitTable } from "../../scripts/circuit-table";
import { KEY_7G } from "../helpers/complianceKey";
import { IPoolGuards__factory } from "../../typechain-types";

const STAGE0 = 7 * 24 * 3600;
const QUEUE_DELAY = 24 * 3600;
const FREEZE_SUNSET_SECS = 300 * 24 * 3600;
const DEPOSIT_CAP = 100_000_000n;
const POOL_CAP = 1_000_000_000n;
const INSTANT_BUDGET = 50_000_000n;
const DAILY_LIMIT = 200_000_000n;

interface Record_ {
  contracts: Record<string, string>;
  guards: { freezeSunsetAt: string | null };
  keystore: { live: string; standby: string; seedRoot: string };
  governance: {
    timelock: string;
    queue: {
      calls: GovernanceCall[];
      batch: {
        targets: string[];
        values: string[];
        payloads: string[];
        predecessor: string;
        salt: string;
        operationId: string;
      };
    };
  };
  verifierSlots: {
    circuitId: number;
    address: string | null;
    heldShut: boolean;
  }[];
  kage: {
    settlement: string;
    verifier: string;
    registrationQueued: boolean;
    moduleLayout: Record<string, number>;
  };
}

/** The message `body` rejects with; fails the test when it resolves. */
async function failure(body: () => Promise<unknown>): Promise<string> {
  try {
    await body();
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  expect.fail("expected a rejection");
}

async function quietly<T>(body: () => Promise<T>): Promise<T> {
  const log = console.log;
  console.log = () => undefined;
  try {
    return await body();
  } finally {
    console.log = log;
  }
}

describe("deploy.ts on the in-process chain", function () {
  this.timeout(600_000);
  let snapshot: string;
  let gov: HardhatEthersSigner;
  let guardian: HardhatEthersSigner;
  let council: HardhatEthersSigner;
  let freezer: HardhatEthersSigner;
  let token: string;
  let result: DeployResult;
  let record: Record_;
  const saved = {
    config: process.env.DEPLOY_CONFIG,
    dir: process.env.DEPLOYMENTS_DIR,
  };

  function writeConfig(inputs: Record<string, unknown>): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-config-"));
    const file = path.join(dir, "hardhat.json");
    fs.writeFileSync(
      file,
      JSON.stringify({ network: network.name, chainId: 31337, inputs }),
    );
    return file;
  }

  before(async function () {
    snapshot = (await network.provider.send("evm_snapshot", [])) as string;
    [, gov, guardian, council, freezer] = await ethers.getSigners();
    const mock = await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Launch", "LCH", 6);
    token = await mock.getAddress();
    process.env.DEPLOY_CONFIG = writeConfig({
      GOV_SAFE: gov.address,
      GUARDIAN_SAFE: guardian.address,
      SECURITY_COUNCIL_SAFE: council.address,
      TIMELOCK_MIN_DELAY_SECS: STAGE0,
      ADMIN_TRANSFER_DELAY_SECS: STAGE0,
      KEYSTORE_ROOT_WINDOW_SECS: 21600,
      COMPLIANCE_PUBLIC_KEY_X: KEY_7G[0].toString(),
      COMPLIANCE_PUBLIC_KEY_Y: KEY_7G[1].toString(),
      NOX_STACK: "off",
      KAGE_MODULE: "on",
      ENTRY_POLICY: "allowlist",
      ENTRY_CAPS: { [token]: POOL_CAP.toString() },
      GUARD_PER_DEPOSIT_CAPS: { [token]: DEPOSIT_CAP.toString() },
      GUARD_OUTFLOW_LIMITS: { [token]: `${INSTANT_BUDGET},${DAILY_LIMIT}` },
      GUARD_EXIT_QUEUE_DELAY_SECS: QUEUE_DELAY,
      GUARD_FREEZE_SAFE: freezer.address,
      GUARD_FREEZE_TRIGGERS: "published freeze triggers, local test",
      GUARD_FREEZE_SUNSET_SECS: FREEZE_SUNSET_SECS,
    });
    process.env.DEPLOYMENTS_DIR = fs.mkdtempSync(
      path.join(os.tmpdir(), "deployments-"),
    );
    result = await quietly(() => deploy());
    record = result.deployment as unknown as Record_;
  });

  after(async function () {
    process.env.DEPLOY_CONFIG = saved.config;
    process.env.DEPLOYMENTS_DIR = saved.dir;
    if (saved.config === undefined) delete process.env.DEPLOY_CONFIG;
    if (saved.dir === undefined) delete process.env.DEPLOYMENTS_DIR;
    await network.provider.send("evm_revert", [snapshot]);
  });

  it("wires every circuit id from the table: generated verifiers live, rule ids held shut, the second proof empty", async function () {
    const table = loadCircuitTable();
    const pool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const registry = await ethers.getContractAt(
      "VerifierRegistry",
      record.contracts.verifierRegistry,
    );
    expect(record.verifierSlots.map((s) => s.circuitId)).to.deep.equal(
      table.slots.map((s) => s.circuitId),
    );
    for (const slot of record.verifierSlots) {
      const want = slot.heldShut ? ethers.ZeroAddress : slot.address;
      expect(
        await pool.verifier(slot.circuitId),
        `pool slot ${slot.circuitId}`,
      ).to.equal(want);
      expect(
        await registry.liveVerifier(slot.circuitId),
        `registry slot ${slot.circuitId}`,
      ).to.equal(want);
    }
    expect(
      record.verifierSlots.filter((s) => s.heldShut).map((s) => s.circuitId),
    ).to.deep.equal([6, 8, 9, 10, 11, 12]);
  });

  it("spends through the Keystore and seeds the successor from the root the live keystore holds", async function () {
    const pool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const live = await ethers.getContractAt("Keystore", record.keystore.live);
    const standby = await ethers.getContractAt(
      "SeededKeystore",
      record.keystore.standby,
    );
    expect((await pool.spendContext())[0]).to.equal(record.keystore.live);
    expect(await standby.predecessor()).to.equal(record.keystore.live);
    expect(await standby.seedRoot()).to.equal(await live.currentRoot());
    expect(await standby.registerVerifier()).to.equal(
      await live.registerVerifier(),
    );
    expect(await standby.rotateVerifier()).to.equal(
      await live.rotateVerifier(),
    );
  });

  it("leaves the deployer no power over the Timelock or the pool", async function () {
    const [deployer] = await ethers.getSigners();
    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
    );
    const pool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    for (const role of [
      ethers.ZeroHash,
      await timelock.PROPOSER_ROLE(),
      await timelock.EXECUTOR_ROLE(),
    ]) {
      expect(await timelock.hasRole(role, deployer.address)).to.equal(false);
    }
    expect(
      await pool.hasRole(await pool.UPGRADER_ROLE(), deployer.address),
    ).to.equal(false);
  });

  it("queues the standby, the listings, the guards, the policy install and the pool's opening as one Timelock batch", async function () {
    const { calls, batch } = record.governance.queue;
    const exitQueue = record.contracts.exitQueue;
    expect(calls.map((c) => c.label)).to.deep.equal([
      "set the seeded successor as the registry's standby keystore",
      `list ${token}`,
      `cap ${token} at ${DEPOSIT_CAP} per deposit and ${POOL_CAP} in the pool, raw units`,
      `bind the exit queue ${exitQueue}`,
      `limit ${token} outflow to ${INSTANT_BUDGET} at once and ${DAILY_LIMIT} a day, raw units`,
      `grant the freeze to ${freezer.address}`,
      `end the freeze power at ${record.guards.freezeSunsetAt}`,
      "install the entry policy on the pool",
      "open the pool: lift the guardian's launch soft pause",
    ]);
    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
    );
    expect(
      await timelock.hashOperationBatch(
        batch.targets,
        batch.values,
        batch.payloads,
        batch.predecessor,
        batch.salt,
      ),
    ).to.equal(batch.operationId);
    const registry = await ethers.getContractAt(
      "VerifierRegistry",
      record.contracts.verifierRegistry,
    );
    const pool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const policy = await ethers.getContractAt(
      "AssetEntryPolicy",
      record.contracts.assetEntryPolicy,
    );
    expect(await registry.standbyKeystore()).to.equal(ethers.ZeroAddress);
    expect(await pool.assetPolicy()).to.equal(ethers.ZeroAddress);
    const readiness = readinessRecord(result.deployment);
    const open = async () =>
      (await fundingReadiness(readiness, ethers.provider))
        .filter((c) => !c.ok)
        .map((c) => c.label);
    expect(await open()).to.deep.equal([
      "governance batch executed",
      "registry holds a standby keystore",
      "pool consults the recorded entry policy",
      `asset ${token} admitted at its recorded caps`,
      "pool pays through the recorded exit queue",
      `asset ${token} outflow limits as recorded`,
      "the recorded freeze Safe holds the freeze",
      "the freeze power ends at the recorded sunset, still ahead",
    ]);

    await timelock
      .connect(gov)
      .scheduleBatch(
        batch.targets,
        batch.values,
        batch.payloads,
        batch.predecessor,
        batch.salt,
        STAGE0,
      );
    await time.increase(STAGE0);
    const args = [
      batch.targets,
      batch.values,
      batch.payloads,
      batch.predecessor,
      batch.salt,
    ] as const;
    // The batch opens the pool, so it cannot run before the guardian's launch pause has shut it.
    await expect(
      timelock.connect(gov).executeBatch.staticCall(...args),
    ).to.be.revertedWithCustomError(pool, "ExpectedPause");
    await pool.connect(guardian).pause();
    await timelock.connect(gov).executeBatch(...args);

    expect(await pool.paused()).to.equal(false);
    expect(await registry.standbyKeystore()).to.equal(record.keystore.standby);
    expect(await pool.assetPolicy()).to.equal(
      record.contracts.assetEntryPolicy,
    );
    const rule = await policy.ruleOf(token);
    expect(rule.allowed).to.equal(true);
    expect([rule.capped, rule.depositCap, rule.poolCap]).to.deep.equal([
      true,
      DEPOSIT_CAP,
      POOL_CAP,
    ]);
    const guards = IPoolGuards__factory.connect(
      record.contracts.darkPool,
      ethers.provider,
    );
    expect(await guards.exitQueue()).to.equal(exitQueue);
    expect(await guards.outflowLimits(token)).to.deep.equal([
      INSTANT_BUDGET,
      DAILY_LIMIT,
    ]);
    expect(
      await pool.hasRole(ethers.id("FREEZER_ROLE"), freezer.address),
    ).to.equal(true);
    const [, , sunsetAt] = await guards.freezeState();
    expect(sunsetAt.toString()).to.equal(record.guards.freezeSunsetAt);
    const queue = await ethers.getContractAt("ExitQueue", exitQueue);
    expect([await queue.pool(), await queue.delay()]).to.deep.equal([
      record.contracts.darkPool,
      BigInt(QUEUE_DELAY),
    ]);
    expect(await open()).to.deep.equal([]);

    // Governance replaces the standby with a freshly seeded successor; readiness follows the chain, not the record.
    const live = await ethers.getContractAt("Keystore", record.keystore.live);
    const refreshed = await (
      await ethers.getContractFactory("SeededKeystore")
    ).deploy(
      await live.registerVerifier(),
      await live.rotateVerifier(),
      await live.rootWindow(),
      record.keystore.live,
      await live.currentRoot(),
    );
    const refreshedAddr = await refreshed.getAddress();
    const setStandby = registry.interface.encodeFunctionData(
      "setStandbyKeystore",
      [refreshedAddr, true],
    );
    const salt = ethers.id("refresh the standby");
    const target = await registry.getAddress();
    await timelock
      .connect(gov)
      .schedule(target, 0, setStandby, ethers.ZeroHash, salt, STAGE0);
    await time.increase(STAGE0);
    await timelock
      .connect(gov)
      .execute(target, 0, setStandby, ethers.ZeroHash, salt);
    expect(await registry.standbyKeystore()).to.equal(refreshedAddr);
    expect(await open()).to.deep.equal([]);

    // The council's failover now reaches the standby, and only it; readiness reads the failover as open.
    await registry.connect(council).failoverKeystore();
    expect((await pool.spendContext())[0]).to.equal(refreshedAddr);
    expect(await open()).to.deep.equal([
      "pool spends through the recorded keystore",
      "standby continues the keystore the pool spends through",
    ]);

    // Once chain time reaches the sunset, the freeze power is spent and readiness reads it as open.
    await time.increaseTo(BigInt(record.guards.freezeSunsetAt ?? "0"));
    expect(await open()).to.include(
      "the freeze power ends at the recorded sunset, still ahead",
    );
  });

  it("deploys one Kage module on the pool and records its layout from the module", async function () {
    const settlement = await ethers.getContractAt(
      "KageSettlement",
      record.kage.settlement,
    );
    const registry = await ethers.getContractAt(
      "VerifierRegistry",
      record.contracts.verifierRegistry,
    );
    expect(await settlement.DARK_POOL()).to.equal(record.contracts.darkPool);
    expect(await registry.settlementModuleOf(record.kage.verifier)).to.equal(
      ethers.ZeroAddress,
    );
    expect(record.kage.registrationQueued).to.equal(false);
    expect(record.kage.moduleLayout).to.deep.equal({
      nullifierCount: Number(await settlement.NULLIFIER_COUNT()),
      outputCount: Number(await settlement.OUTPUT_COUNT()),
      extraCount: Number(await settlement.EXTRA_COUNT()),
      maxPast: Number(NO_BOUND),
      maxFuture: Number(NO_BOUND),
    });
  });

  it("checks a scheduled Kage registration call against the record", async function () {
    const layout = Object.fromEntries(
      Object.entries(record.kage.moduleLayout).map(([k, v]) => [k, BigInt(v)]),
    ) as unknown as ModuleLayout;
    const side = (seed: number) => ({
      proof: ethers.toBeHex(seed),
      publicInputs: Array.from({ length: PAIR_SIDE_WORDS }, (_, i) =>
        ethers.toBeHex(seed * 100 + i, 32),
      ),
    });
    const preflight = { a: side(1), b: side(2), other: side(3) };
    const registryAddr = record.contracts.verifierRegistry;
    const call = (l: ModuleLayout, verifier = record.kage.verifier) => {
      const c = kageModuleRegistration(
        registryAddr,
        record.kage.settlement,
        verifier,
        l,
        preflight,
      );
      return { target: c.target, value: 0n, data: c.data };
    };
    const check = (calls: { target: string; value: bigint; data: string }[]) =>
      scheduledKageRegistrationProblems(
        calls,
        registryAddr,
        record.kage.settlement,
        record.kage.verifier,
        layout,
      );
    expect(check([call(layout)])).to.deep.equal([]);
    expect(
      check([
        { target: registryAddr, value: 0n, data: "0x1234" },
        call(layout),
      ]),
    ).to.deep.equal([]);
    expect(check([call({ ...layout, maxPast: 0n })])).to.deep.equal([
      "maxPast is 0, expected 4294967295",
    ]);
    expect(
      check([call(layout, record.contracts.revertingVerifier)])[0],
    ).to.contain("module verifier is");
    expect(check([call(layout), call(layout)])[0]).to.contain(
      "2 settlement-module registrations",
    );
    expect(
      check([{ ...call(layout), target: record.contracts.darkPool }])[0],
    ).to.contain("expected VerifierRegistry");
  });

  it("encodes the registration as the registry's pair call, and reads a one-proof registration as another layout", async function () {
    const registry = await ethers.getContractAt(
      "VerifierRegistry",
      record.contracts.verifierRegistry,
    );
    const { settlement, verifier } = record.kage;
    const sides = [1, 2, 3].map((n) => ({
      proof: ethers.toBeHex(n),
      publicInputs: Array<string>(PAIR_SIDE_WORDS).fill(ethers.toBeHex(n, 32)),
    }));
    const layout = await kageModuleLayout(
      await ethers.getContractAt("KageSettlement", settlement),
    );
    const { data } = kageModuleRegistration(
      record.contracts.verifierRegistry,
      settlement,
      verifier,
      layout,
      { a: sides[0], b: sides[1], other: sides[2] },
    );
    expect(data).to.equal(
      registry.interface.encodeFunctionData("registerPairModule", [
        settlement,
        verifier,
        NO_BOUND,
        NO_BOUND,
        sides[0],
        sides[1],
        sides[2],
      ]),
    );
    expect(decodeModuleRegistration(data)).to.deep.equal({
      controller: settlement,
      verifier,
      layout,
    });
    const oneProof = decodeModuleRegistration(
      registry.interface.encodeFunctionData("registerSettlementModule", [
        settlement,
        verifier,
        2,
        6,
        6,
        NO_BOUND,
        NO_BOUND,
        "0x01",
        [],
      ]),
    );
    expect(oneProof?.layout.extraCount).to.equal(6n);
    expect(decodeModuleRegistration("0x1234")).to.equal(null);
  });

  it("reads a preflight file only when it holds three side proofs of 34 words", function () {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "preflight-"));
    const file = path.join(dir, "preflight.json");
    const side = {
      proof: "0x01",
      publicInputs: Array<string>(PAIR_SIDE_WORDS).fill(ethers.ZeroHash),
    };
    const write = (doc: unknown) => fs.writeFileSync(file, JSON.stringify(doc));
    const good = { a: side, b: side, other: side };
    write(good);
    expect(readPairPreflight(file)).to.deep.equal(good);
    write({ a: side, b: side });
    expect(() => readPairPreflight(file)).to.throw('"other" does not');
    write({ ...good, b: { ...side, publicInputs: [] } });
    expect(() => readPairPreflight(file)).to.throw(
      '"b" holds 0 public inputs; the side statement has 34',
    );
    write(side);
    expect(() => readPairPreflight(file)).to.throw('"a" does not');
  });

  it("starts the pool with the configured compliance key under the generated key verifier, and records every library", async function () {
    const pool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    expect(await pool.complianceKey()).to.deep.equal([...KEY_7G, 1n]);
    const guards = IPoolGuards__factory.connect(
      record.contracts.darkPool,
      ethers.provider,
    );
    expect(await guards.complianceKeyVerifier()).to.equal(
      record.contracts.complianceKeyVerifier,
    );
    const key = loadCircuitKeys().get("compliance_key")!;
    await requireVerifierAnswers(
      "ComplianceKeyVerifier",
      record.contracts.complianceKeyVerifier,
      ethers.provider,
      loadHonestProof(path.join(__dirname, "../.."), "compliance_key", key),
    );
    for (const name of [
      "poseidon2",
      "darkPoolAdmin",
      "darkPoolModules",
      "outflowLedger",
    ])
      expect(
        await ethers.provider.getCode(record.contracts[name]),
        name,
      ).to.not.equal("0x");
  });

  it("aborts before the renounce when the topology is mis-wired", async function () {
    process.env.DEPLOYMENTS_DIR = fs.mkdtempSync(
      path.join(os.tmpdir(), "deployments-"),
    );
    const error = await failure(() =>
      quietly(() =>
        deploy({
          afterGovernanceWiring: async (ctx) =>
            ctx.grantCanceller(ctx.guardianSafe),
        }),
      ),
    );
    expect(error).to.contain(
      "DarkPool PAUSER does NOT hold Timelock CANCELLER",
    );
  });

  it("refuses a flag naming a public chain while connected to the local one", async function () {
    process.env.DEPLOY_TO_CHAIN_ID = "11155111";
    try {
      expect(await failure(() => deploy())).to.contain(
        "names a chain other than the connected local chain",
      );
    } finally {
      delete process.env.DEPLOY_TO_CHAIN_ID;
    }
  });
});
