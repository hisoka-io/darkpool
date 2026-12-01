import { expect } from "chai";
import { artifacts, ethers, network } from "hardhat";
import * as fs from "fs";
import * as path from "path";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import * as os from "os";
import { proveDeposit } from "@hisoka/prover";
import {
  Fr,
  addressToFr,
  computePsi,
  demDecrypt,
  leaf,
  recoverEvenY,
} from "@hisoka/wallets";
import {
  assertShareMatches,
  parseShare,
  parseTranscript,
  partialDecrypt,
  serializeTranscript,
  thresholdCek,
  verifyTranscript,
} from "@hisoka/wallets/threshold";
import {
  assertNoPriorDeployment,
  deploy,
  deploymentBaseName,
  governanceDelays,
  writeNewFile,
  type DeployOptions,
} from "../../scripts/deploy";
import {
  DARK_POOL_LIBRARIES,
  darkPoolLinkProblems,
  libraryCodeProblems,
  type DarkPoolLibraryName,
} from "../../scripts/darkpool-libraries";
import {
  prepareSharesDir,
  runComplianceCeremony,
  type CeremonyRunResult,
} from "../../scripts/compliance-ceremony";
import {
  sharedTestCeremony,
  writeTestCeremony,
} from "../helpers/complianceCeremony";
import {
  evenYEphemeral,
  mintSelfNote,
  userSpendScalar,
} from "../helpers/fixtures";

// Every deploy in this file writes here, so no other run's record, latest pointer or secret can be read back.
const DEPLOY_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-script-"));
const SHARES_PARENT = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-shares-"));
after(function () {
  fs.rmSync(DEPLOY_DIR, { recursive: true, force: true });
  fs.rmSync(SHARES_PARENT, { recursive: true, force: true });
});
const GOV_SAFE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const GUARDIAN_SAFE = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const COUNCIL_SAFE = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65";
const THIRD_PARTY = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const DEFAULT_ADMIN_ROLE = ethers.ZeroHash;
const SEVEN_DAYS = 7n * 24n * 60n * 60n;

interface Record {
  meta: {
    network: string;
    chainId: number;
    deployer: string;
    postRenounceVerified: boolean;
  };
  governance: {
    timelock: string;
    timelockMinDelaySeconds: number;
    adminTransferDelaySeconds: number;
    govSafe: string;
    guardianSafe: string;
    securityCouncilSafe: string;
  };
  compliance: {
    source: string;
    publicKeyX: string;
    publicKeyY: string;
    ceremony: { transcriptFile: string; transcriptSha256: string } | null;
  };
  contracts: Record_<string>;
  constructorArgs: Record_<unknown[]>;
  contractCodeHashes: Record_<string>;
  proxySlots: Record_<{ impl: string; admin: string }>;
  proxyImplementationCodeHashes: Record_<string>;
  vkHashes: Record_<string>;
  circuitHashes: Record_<string>;
  versions: { solidity: unknown[]; solidityOverrides: Record_<unknown> };
}
type Record_<T> = { [k: string]: T };

/**
 * Drives the real deployment in-process, against the same chain this test then asserts on, and captures
 * its operator output. A child process would get its own ephemeral chain and the addresses it reported
 * would resolve to nothing here.
 *
 * The script is the sole production deployment path and had no test at all, which is how a
 * self-contradictory assertion pair survived in it.
 */
async function runDeploy(
  env: Record_<string>,
  options: DeployOptions = {},
): Promise<{ ok: boolean; output: string }> {
  const sourced = [
    "COMPLIANCE_CEREMONY_FILE",
    "COMPLIANCE_PUBLIC_KEY_X",
    "LOCAL_TEST_COMPLIANCE_SECRET_KEY",
    "COMPLIANCE_SECRET_KEY",
  ].some((k) => (env[k] ?? "") !== "");
  if (!sourced) {
    env = {
      ...env,
      COMPLIANCE_CEREMONY_FILE: (await sharedTestCeremony()).file,
    };
  }
  if (!("SECURITY_COUNCIL_SAFE" in env)) {
    env = { ...env, SECURITY_COUNCIL_SAFE: COUNCIL_SAFE };
  }
  const saved: Record_<string | undefined> = {};
  for (const [k, v] of Object.entries({
    DEPLOYMENTS_DIR: DEPLOY_DIR,
    ...env,
  })) {
    saved[k] = process.env[k];
    if (v === "") delete process.env[k];
    else process.env[k] = v;
  }
  const lines: string[] = [];
  const realLog = console.log;
  console.log = (...args: unknown[]) => {
    lines.push(args.map(String).join(" "));
  };
  try {
    await deploy(options);
    return { ok: true, output: lines.join("\n") };
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return { ok: false, output: `${lines.join("\n")}\n${message}` };
  } finally {
    console.log = realLog;
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

async function expectPreTransactionFailure(
  env: Record_<string>,
  expectedMessage: string,
): Promise<void> {
  const [deployer] = await ethers.getSigners();
  const blockBefore = await ethers.provider.getBlockNumber();
  const nonceBefore = await ethers.provider.getTransactionCount(
    deployer.address,
  );
  const result = await runDeploy({ GOV_SAFE, GUARDIAN_SAFE, ...env });
  expect(result.ok).to.equal(false);
  expect(result.output).to.contain(expectedMessage);
  expect(result.output).to.not.contain("Step 1: Poseidon2");
  expect(await ethers.provider.getBlockNumber()).to.equal(blockBefore);
  expect(await ethers.provider.getTransactionCount(deployer.address)).to.equal(
    nonceBefore,
  );
}

function latestRecord(): Record {
  return JSON.parse(
    fs.readFileSync(path.join(DEPLOY_DIR, "hardhat-latest.json"), "utf8"),
  ) as Record;
}

describe("deploy script", function () {
  this.timeout(600000);

  let result: { ok: boolean; output: string };
  let record: Record;
  let ceremony: CeremonyRunResult;

  before(async function () {
    ceremony = await runComplianceCeremony({
      chainId: 31337n,
      networkName: "hardhat",
      threshold: 3,
      committeeSize: 5,
      sharesDir: path.join(SHARES_PARENT, "main"),
      deploymentsDir: DEPLOY_DIR,
    });
    result = await runDeploy({
      GOV_SAFE,
      GUARDIAN_SAFE,
      STAKING_TOKEN: "",
      COMPLIANCE_CEREMONY_FILE: ceremony.transcriptFile,
    });
    if (result.ok) record = latestRecord();
  });

  it("runs to completion", function () {
    expect(result.ok, result.output.slice(-2000)).to.equal(true);
    expect(result.output).to.contain("DEPLOYMENT COMPLETE");
  });

  it("does not label an ephemeral local deployment as requiring a private backup", function () {
    expect(result.output).to.contain("Local ephemeral deployment");
    expect(result.output).to.not.contain("REQUIRED BACKUP");
  });

  it("checks the governance topology BEFORE the irreversible renounce", function () {
    const preflight = result.output.indexOf("Step 9: Preflight");
    const renounce = result.output.indexOf("Renouncing deployer's Timelock");
    const verified = result.output.indexOf("Governance topology verified");
    expect(preflight).to.be.greaterThan(-1);
    // Ordering is the property. Validating after the renounce leaves a failure nobody can repair.
    expect(preflight).to.be.lessThan(verified);
    expect(verified).to.be.lessThan(renounce);
  });

  it("pins every holder of every role before the renounce and again after it", function () {
    const preflight = result.output.indexOf(
      "[ok] Every role on Timelock, DarkPool, NoxRegistry, NoxRewardPool and ComplianceRegistry is held by exactly",
    );
    const renounce = result.output.indexOf("Renouncing deployer's Timelock");
    const recheck = result.output.indexOf(
      "[ok] Every role on Timelock, DarkPool, NoxRegistry, NoxRewardPool and ComplianceRegistry is still held",
    );
    expect(preflight).to.be.greaterThan(-1);
    expect(preflight).to.be.lessThan(renounce);
    expect(recheck).to.be.greaterThan(renounce);
    expect(result.output).to.contain(
      "[ok] Timelock has no scheduled or executed operation; proxy implementations are unchanged",
    );
    expect(record.meta.postRenounceVerified).to.equal(true);
  });

  it("deploys every contract and records an address for each", function () {
    for (const key of [
      "poseidon2",
      "darkPool",
      "noxRegistry",
      "noxRewardPool",
      "noxSandboxImplementation",
      "noxEntryPoint",
      "howlPaymentAdapter",
      "howlMultisigPaymentAdapter",
      "bundleExecutor",
      "complianceRegistry",
      "stakingToken",
    ]) {
      expect(record.contracts[key], key).to.match(/^0x[0-9a-fA-F]{40}$/);
    }
    for (const key of Object.keys(record.contracts)) {
      if (key === "uniswapAdaptor") continue;
      expect(record.contracts[key], key).to.not.equal(ethers.ZeroAddress);
    }
  });

  it("wires the immutable paid-execution contracts and classifies the local fee asset", async function () {
    const pool = await ethers.getContractAt(
      "NoxRewardPool",
      record.contracts.noxRewardPool,
    );
    const entryPoint = await ethers.getContractAt(
      "NoxEntryPoint",
      record.contracts.noxEntryPoint,
    );
    const adapter = await ethers.getContractAt(
      "HowlPaymentAdapter",
      record.contracts.howlPaymentAdapter,
    );
    const multisigAdapter = await ethers.getContractAt(
      "HowlPaymentAdapter",
      record.contracts.howlMultisigPaymentAdapter,
    );
    const executor = await ethers.getContractAt(
      "BundleExecutor",
      record.contracts.bundleExecutor,
    );

    expect(await entryPoint.REWARD_POOL()).to.equal(
      record.contracts.noxRewardPool,
    );
    expect(await entryPoint.SANDBOX_IMPLEMENTATION()).to.equal(
      record.contracts.noxSandboxImplementation,
    );
    expect(await adapter.DARK_POOL()).to.equal(record.contracts.darkPool);
    expect(await adapter.ENTRY_POINT()).to.equal(
      record.contracts.noxEntryPoint,
    );
    expect(await adapter.MULTISIG()).to.equal(false);
    expect(await multisigAdapter.DARK_POOL()).to.equal(
      record.contracts.darkPool,
    );
    expect(await multisigAdapter.ENTRY_POINT()).to.equal(
      record.contracts.noxEntryPoint,
    );
    expect(await multisigAdapter.MULTISIG()).to.equal(true);
    expect(await executor.DARK_POOL()).to.equal(record.contracts.darkPool);
    expect(
      await pool.hasRole(
        await pool.ENTRYPOINT_ROLE(),
        record.contracts.noxEntryPoint,
      ),
    ).to.equal(true);
    expect(await pool.isSupportedAsset(record.contracts.stakingToken)).to.equal(
      true,
    );
    expect(
      await pool.isAssetClassified(record.contracts.stakingToken),
    ).to.equal(true);
  });

  it("records constructor arguments and deployed code hashes for every current contract", async function () {
    expect(record.constructorArgs.noxEntryPoint).to.deep.equal([
      record.contracts.noxRewardPool,
      record.contracts.noxSandboxImplementation,
    ]);
    expect(record.constructorArgs.howlPaymentAdapter).to.deep.equal([
      record.contracts.darkPool,
      record.contracts.noxEntryPoint,
      false,
    ]);
    expect(record.constructorArgs.howlMultisigPaymentAdapter).to.deep.equal([
      record.contracts.darkPool,
      record.contracts.noxEntryPoint,
      true,
    ]);
    expect(record.constructorArgs.bundleExecutor).to.deep.equal([
      record.contracts.darkPool,
    ]);

    for (const [name, address] of Object.entries(record.contracts)) {
      if (address === "") continue;
      const code = await ethers.provider.getCode(address);
      expect(code, name).to.not.equal("0x");
      expect(record.contractCodeHashes[name], name).to.equal(
        ethers.keccak256(code),
      );
    }
    for (const [name, slots] of Object.entries(record.proxySlots)) {
      const implementationCode = await ethers.provider.getCode(slots.impl);
      expect(implementationCode, `${name} implementation`).to.not.equal("0x");
      expect(record.proxyImplementationCodeHashes[name], name).to.equal(
        ethers.keccak256(implementationCode),
      );
      expect(slots.admin).to.equal(ethers.ZeroAddress);
    }
  });

  it("links the DarkPool implementation to exactly the libraries it records", async function () {
    expect(result.output).to.contain(
      "[ok] DarkPool implementation links exactly Poseidon2, DarkPoolAdmin and PublicMemoLib as deployed",
    );
    const libraries = {
      Poseidon2: record.contracts.poseidon2,
      DarkPoolAdmin: record.contracts.darkPoolAdmin,
      PublicMemoLib: record.contracts.publicMemoLib,
    };
    for (const [name, address] of Object.entries(libraries)) {
      expect(address, name).to.match(/^0x[0-9a-fA-F]{40}$/);
    }
    expect(
      darkPoolLinkProblems(
        await ethers.provider.getCode(record.proxySlots.darkPool.impl),
        (await artifacts.readArtifact("DarkPool")).deployedLinkReferences,
        libraries,
      ),
    ).to.deep.equal([]);
    expect(result.output).to.contain(
      "[ok] Poseidon2, DarkPoolAdmin and PublicMemoLib run their compiled code, linked as deployed",
    );
    for (const [name, source] of Object.entries(DARK_POOL_LIBRARIES)) {
      const artifact = await artifacts.readArtifact(`${source}:${name}`);
      expect(
        libraryCodeProblems(
          name as DarkPoolLibraryName,
          await ethers.provider.getCode(libraries[name as DarkPoolLibraryName]),
          artifact.deployedBytecode,
          artifact.deployedLinkReferences,
          libraries,
        ),
        name,
      ).to.deep.equal([]);
    }
  });

  // Circuit ids are positional in initialize, so "every slot is non-zero" passes under a reorder of
  // verifierPaths, and the record mislabels it identically so it cannot detect the swap either. Binding
  // each slot to the VK_HASH of the circuit it is supposed to hold is what makes a reorder visible.
  const EXPECTED_SLOTS = [
    "DepositVerifier",
    "WithdrawVerifier",
    "TransferVerifier",
    "JoinVerifier",
    "SplitVerifier",
    "PublicClaimVerifier",
    "WithdrawMultisigVerifier",
    "TransferMultisigVerifier",
    "SplitMultisigVerifier",
    "JoinMultisigVerifier",
  ];

  it("binds every circuit id to the verifier that circuit's VK_HASH belongs to", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    expect(Object.keys(record.vkHashes)).to.have.length(11);

    for (let circuitId = 0; circuitId < EXPECTED_SLOTS.length; circuitId++) {
      const name = EXPECTED_SLOTS[circuitId];
      const address = await darkPool.verifier(circuitId);
      expect(address, `circuit ${circuitId}`).to.not.equal(ethers.ZeroAddress);

      const vkHash = record.vkHashes[name];
      expect(vkHash, name).to.match(/^0x[0-9a-fA-F]{64}$/);

      // The VK hash is a PUSH32 immediate in the deployed verifier, so the deployed code at this slot
      // must literally contain it. A reordered array puts some other circuit's verifier here and this
      // fails.
      const code = await ethers.provider.getCode(address);
      expect(
        code.includes(vkHash.slice(2).toLowerCase()),
        `circuit ${circuitId} should hold ${name} (vkHash ${vkHash})`,
      ).to.equal(true);
    }
    expect(await darkPool.verifier(EXPECTED_SLOTS.length)).to.equal(
      ethers.ZeroAddress,
    );
  });

  it("deploys the Kage verifier for its settlement module, outside the circuit-id slots", async function () {
    const code = await ethers.provider.getCode(record.contracts.kageVerifier);
    const vkHash = record.vkHashes["KageVerifier"];
    expect(vkHash).to.match(/^0x[0-9a-fA-F]{64}$/);
    expect(code.includes(vkHash.slice(2).toLowerCase())).to.equal(true);
  });

  it("puts every privileged role with its intended holder and nobody else", async function () {
    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
    );
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const deployer = record.meta.deployer;

    const CANCELLER = await timelock.CANCELLER_ROLE();
    const PROPOSER = await timelock.PROPOSER_ROLE();
    const EXECUTOR = await timelock.EXECUTOR_ROLE();
    const PAUSER = await darkPool.PAUSER_ROLE();
    const UPGRADER = await darkPool.UPGRADER_ROLE();

    expect(await timelock.hasRole(PROPOSER, GOV_SAFE)).to.equal(true);
    expect(await timelock.hasRole(EXECUTOR, GOV_SAFE)).to.equal(true);
    expect(await timelock.hasRole(CANCELLER, GOV_SAFE)).to.equal(true);

    // The separation. The pauser must not be able to veto its own unpause, and OZ hands CANCELLER to
    // every proposer automatically, so this is the check that catches a guardian added as a proposer.
    expect(await timelock.hasRole(CANCELLER, GUARDIAN_SAFE)).to.equal(false);
    expect(await darkPool.hasRole(PAUSER, GUARDIAN_SAFE)).to.equal(true);

    // Every switch that can block an exit sits with the security council alone.
    const HARD_PAUSER = await darkPool.HARD_PAUSER_ROLE();
    const registry = await ethers.getContractAt(
      "VerifierRegistry",
      record.contracts.verifierRegistry,
    );
    expect(await darkPool.hasRole(HARD_PAUSER, COUNCIL_SAFE)).to.equal(true);
    for (const other of [GOV_SAFE, GUARDIAN_SAFE, record.governance.timelock]) {
      expect(await darkPool.hasRole(HARD_PAUSER, other), other).to.equal(false);
    }
    expect(await registry.securityCouncil()).to.equal(COUNCIL_SAFE);
    expect(await registry.guardian()).to.equal(GUARDIAN_SAFE);
    for (const role of [PROPOSER, EXECUTOR, CANCELLER, DEFAULT_ADMIN_ROLE]) {
      expect(await timelock.hasRole(role, COUNCIL_SAFE), role).to.equal(false);
    }
    expect(record.governance.securityCouncilSafe).to.equal(COUNCIL_SAFE);
    expect(record.constructorArgs.verifierRegistry.slice(0, 4)).to.deep.equal([
      record.governance.timelock,
      String(record.governance.timelockMinDelaySeconds),
      GUARDIAN_SAFE,
      COUNCIL_SAFE,
    ]);

    expect(
      await darkPool.hasRole(DEFAULT_ADMIN_ROLE, record.governance.timelock),
    ).to.equal(true);
    expect(
      await darkPool.hasRole(UPGRADER, record.governance.timelock),
    ).to.equal(true);

    // No EOA retains anything.
    for (const role of [PROPOSER, EXECUTOR, CANCELLER, DEFAULT_ADMIN_ROLE]) {
      expect(await timelock.hasRole(role, deployer)).to.equal(false);
    }
    for (const role of [PAUSER, UPGRADER, DEFAULT_ADMIN_ROLE]) {
      expect(await darkPool.hasRole(role, deployer)).to.equal(false);
    }
  });

  it("records the compliance key that the pool was actually initialized with", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const [x, y] = await darkPool.complianceKey();
    expect(x.toString()).to.equal(record.compliance.publicKeyX);
    expect(y.toString()).to.equal(record.compliance.publicKeyY);
  });

  it("seeds the genesis leaf bound to this chain", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    // Genesis occupies index 0, so real notes start at 1.
    expect(await darkPool.getNextLeafIndex()).to.be.greaterThan(0n);
    expect(record.meta.chainId).to.equal(
      Number(network.config.chainId ?? 31337),
    );
  });

  it("carries the storage-layout manifest that lists this run's proxies", function () {
    // upgrades-core locates the file itself (a dev-instance file for the in-process chain, its own chain-table
    // name on a public chain), so the record cannot embed another chain's or another run's layout.
    const manifest = (
      record as unknown as {
        openzeppelinManifest: { proxies: { address: string }[] } | null;
      }
    ).openzeppelinManifest;
    expect(manifest).to.be.an("object");
    const listed = (manifest?.proxies ?? []).map((proxy) =>
      ethers.getAddress(proxy.address),
    );
    for (const key of ["darkPool", "noxRegistry", "noxRewardPool"]) {
      expect(listed, key).to.include(record.contracts[key]);
    }
  });

  it("defaults both governance delays to the 7-day stage-0 exit window", async function () {
    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
    );
    expect(await timelock.getMinDelay()).to.equal(SEVEN_DAYS);
    for (const [name, key] of [
      ["DarkPool", "darkPool"],
      ["NoxRegistry", "noxRegistry"],
      ["NoxRewardPool", "noxRewardPool"],
    ] as const) {
      const contract = await ethers.getContractAt(name, record.contracts[key]);
      expect(await contract.defaultAdminDelay(), name).to.equal(SEVEN_DAYS);
    }
    expect(record.governance.timelockMinDelaySeconds).to.equal(
      Number(SEVEN_DAYS),
    );
    expect(record.governance.adminTransferDelaySeconds).to.equal(
      Number(SEVEN_DAYS),
    );
    expect(result.output).to.not.contain("below the");
  });

  it("writes a record with real circuit provenance and resolved compiler settings", function () {
    expect(Object.keys(record.circuitHashes)).to.have.length(12);
    for (const [name, hash] of Object.entries(record.circuitHashes)) {
      expect(hash, name).to.not.equal("NOT_FOUND");
    }
    // Resolved from the loaded config, so each overridden contract records its own optimizer setting.
    expect(record.versions.solidity)
      .to.be.an("array")
      .with.length.greaterThan(0);
    expect(
      Object.keys(record.versions.solidityOverrides).length,
    ).to.be.greaterThan(0);
  });

  it("writes this run's record and ceremony copy under one unique name, and no secret", function () {
    const deployFile = /Deployment record: (\S+)/.exec(result.output)?.[1];
    const copied = / copied to (\S+)/.exec(result.output)?.[1];
    expect(deployFile, "record path").to.be.a("string");
    expect(copied, "ceremony copy path").to.be.a("string");
    expect(path.dirname(deployFile as string)).to.equal(DEPLOY_DIR);
    const base = path.basename(deployFile as string, ".json");
    expect(base).to.match(
      /^hardhat-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}-[0-9a-f]{8}$/,
    );
    expect(copied).to.equal(
      path.join(DEPLOY_DIR, `${base}.compliance-ceremony.json`),
    );
    expect(fs.readFileSync(copied as string, "utf8")).to.equal(
      fs.readFileSync(ceremony.transcriptFile, "utf8"),
    );
    expect(record.compliance.ceremony?.transcriptSha256).to.equal(
      ceremony.transcriptSha256,
    );
    expect(
      fs.readdirSync(DEPLOY_DIR).filter((f) => /secret|share/.test(f)),
    ).to.deep.equal([]);
    expect(
      JSON.parse(fs.readFileSync(deployFile as string, "utf8")),
    ).to.deep.equal(latestRecord());
  });

  it("binds the pool to the DKG key: t share holders open a deposited note, t-1 cannot", async function () {
    const transcriptText = fs.readFileSync(ceremony.transcriptFile, "utf8");
    const verified = await verifyTranscript(parseTranscript(transcriptText), {
      chainId: 31337n,
    });
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const [onChainX, onChainY] = await darkPool.complianceKey();
    expect([onChainX, onChainY]).to.deep.equal([...verified.complianceKey]);
    expect(record.compliance.source).to.equal("ceremony");

    const shares = ceremony.shareFiles.map((file) => {
      expect(fs.statSync(file).mode & 0o777, file).to.equal(0o600);
      const share = parseShare(fs.readFileSync(file, "utf8"));
      assertShareMatches(share, verified, ceremony.transcriptSha256);
      return share;
    });
    expect(shares.map((s) => s.id)).to.deep.equal([1n, 2n, 3n, 4n, 5n]);

    const [, user] = await ethers.getSigners();
    const amount = 1_234_567n;
    const token = await ethers.getContractAt(
      "MockERC20",
      record.contracts.stakingToken,
    );
    await token.mint(user.address, amount);
    const eph = evenYEphemeral(ethers.toBigInt(ethers.randomBytes(16)));
    const compliancePk: [bigint, bigint] = [
      verified.complianceKey[0],
      verified.complianceKey[1],
    ];
    const built = await mintSelfNote(
      eph,
      amount,
      await userSpendScalar(user),
      addressToFr(record.contracts.stakingToken),
      undefined,
      compliancePk,
    );
    const proof = await proveDeposit({
      compliancePk,
      note: built.note,
      eph,
    });
    await token.connect(user).approve(record.contracts.darkPool, amount);
    const receipt = await (
      await darkPool.connect(user).deposit(proof.proof, proof.publicInputs)
    ).wait();
    const newNote = receipt?.logs
      .map((log) => {
        try {
          return darkPool.interface.parseLog(log);
        } catch {
          return null;
        }
      })
      .find((parsed) => parsed?.name === "NewNote");
    expect(newNote, "NewNote event").to.not.equal(undefined);
    const ephPub = recoverEvenY(BigInt(newNote!.args.ephemeralPK_x));
    const ciphertext = (newNote!.args.packedCiphertext as string[]).map(
      (c) => new Fr(BigInt(c)),
    );

    const partials = await Promise.all(
      [shares[4], shares[0], shares[2]].map((s) =>
        partialDecrypt(s.id, s.share, ephPub),
      ),
    );
    const cek = await thresholdCek(
      ephPub,
      partials,
      verified.verificationKeys,
      verified.threshold,
    );
    const plaintext = await demDecrypt(cek, ciphertext);
    const commitment = await leaf({
      noteVersion: plaintext[0],
      assetId: plaintext[1],
      noteType: plaintext[2],
      conditionsHash: plaintext[3],
      value: plaintext[4].toBigInt(),
      owner: plaintext[5],
      psi: await computePsi(cek),
      parents: plaintext[6],
    });
    expect(ethers.toBeHex(commitment.toBigInt(), 32)).to.equal(
      newNote!.args.commitment,
    );
    expect(plaintext[4].toBigInt()).to.equal(amount);

    let belowThreshold = "";
    try {
      await thresholdCek(
        ephPub,
        partials.slice(0, 2),
        verified.verificationKeys,
        verified.threshold,
      );
    } catch (e) {
      belowThreshold = e instanceof Error ? e.message : String(e);
    }
    expect(belowThreshold).to.contain("2 valid partials, need >= 3");
  });
});

describe("deploy script file naming", function () {
  let dir: string;

  beforeEach(function () {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-names-"));
  });

  afterEach(function () {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("gives two runs in the same millisecond different names", function () {
    const now = new Date("2026-10-27T12:34:56.789Z");
    const first = deploymentBaseName("arbitrumSepolia", now);
    const second = deploymentBaseName("arbitrumSepolia", now);
    expect(first).to.match(
      /^arbitrumSepolia-2026-10-27T12-34-56-789-[0-9a-f]{8}$/,
    );
    expect(second).to.not.equal(first);
  });

  it("refuses to overwrite an existing record or share file", function () {
    const file = path.join(dir, "participant-1.share.json");
    fs.writeFileSync(file, '{"share":"1"}', { mode: 0o600 });
    expect(() => writeNewFile(file, "{}", 0o600)).to.throw(
      "already exists; refusing to overwrite another deployment's file",
    );
    expect(fs.readFileSync(file, "utf8")).to.equal('{"share":"1"}');
    const fresh = path.join(dir, "participant-2.share.json");
    writeNewFile(fresh, "{}", 0o600);
    expect(fs.statSync(fresh).mode & 0o777).to.equal(0o600);
  });
});

describe("compliance ceremony script", function () {
  this.timeout(600000);

  it("writes one owner-only share file per participant into a fresh directory, and a transcript that verifies", async function () {
    const sharesDir = path.join(SHARES_PARENT, "script-run");
    const r = await runComplianceCeremony({
      chainId: 421614n,
      networkName: "arbitrumSepolia",
      threshold: 2,
      committeeSize: 3,
      sharesDir,
      deploymentsDir: DEPLOY_DIR,
    });
    expect(path.dirname(r.transcriptFile)).to.equal(DEPLOY_DIR);
    expect(path.basename(r.transcriptFile)).to.match(
      /^arbitrumSepolia-compliance-ceremony-\d{4}-/,
    );
    expect(fs.statSync(sharesDir).mode & 0o777).to.equal(0o700);
    expect(fs.readdirSync(sharesDir).sort()).to.deep.equal([
      "participant-1.share.json",
      "participant-2.share.json",
      "participant-3.share.json",
    ]);
    const verified = await verifyTranscript(
      parseTranscript(fs.readFileSync(r.transcriptFile, "utf8")),
      { chainId: 421614n },
    );
    expect([...verified.complianceKey]).to.deep.equal([...r.complianceKey]);
    for (const file of r.shareFiles) {
      expect(fs.statSync(file).mode & 0o777).to.equal(0o600);
      assertShareMatches(
        parseShare(fs.readFileSync(file, "utf8")),
        verified,
        r.transcriptSha256,
      );
    }
    expect(fs.readFileSync(r.transcriptFile, "utf8")).to.not.match(/"share"/);
  });

  it("refuses a shares directory inside the deployments directory or one already in use", function () {
    expect(() =>
      prepareSharesDir(path.join(DEPLOY_DIR, "shares"), DEPLOY_DIR),
    ).to.throw("overlaps the deployments directory");
    expect(() =>
      prepareSharesDir(path.dirname(DEPLOY_DIR), DEPLOY_DIR),
    ).to.throw("overlaps the deployments directory");
    const used = path.join(SHARES_PARENT, "used");
    fs.mkdirSync(used);
    fs.writeFileSync(path.join(used, "participant-1.share.json"), "{}");
    expect(() => prepareSharesDir(used, DEPLOY_DIR)).to.throw("is not empty");
  });

  it("refuses to run every participant in one process for a launch chain", async function () {
    let message = "";
    try {
      await runComplianceCeremony({
        chainId: 1n,
        networkName: "mainnet",
        threshold: 3,
        committeeSize: 5,
        sharesDir: path.join(SHARES_PARENT, "mainnet"),
        deploymentsDir: DEPLOY_DIR,
      });
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    expect(message).to.contain("chain id 1 is not a test chain");
    expect(fs.existsSync(path.join(SHARES_PARENT, "mainnet"))).to.equal(false);
  });
});

describe("deploy script preconditions", function () {
  this.timeout(600000);

  it("refuses when GOV_SAFE and GUARDIAN_SAFE are the same address", async function () {
    const r = await runDeploy({ GOV_SAFE, GUARDIAN_SAFE: GOV_SAFE });
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain("the pauser must not also hold the veto");
  });

  it("refuses a security council that is the Gov Safe or the guardian, or is missing, before any transaction", async function () {
    for (const [council, message] of [
      [
        GOV_SAFE,
        `SECURITY_COUNCIL_SAFE and GOV_SAFE are the same address (${GOV_SAFE})`,
      ],
      [
        GUARDIAN_SAFE,
        `SECURITY_COUNCIL_SAFE and GUARDIAN_SAFE are the same address (${GUARDIAN_SAFE})`,
      ],
      ["", "SECURITY_COUNCIL_SAFE is not set"],
    ] as const) {
      await expectPreTransactionFailure(
        { SECURITY_COUNCIL_SAFE: council },
        message,
      );
    }
  });

  it("refuses a missing GOV_SAFE", async function () {
    const r = await runDeploy({ GOV_SAFE: "", GUARDIAN_SAFE });
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain("GOV_SAFE is not set");
  });

  it("rejects malformed and duplicate fee assets before any transaction", async function () {
    await expectPreTransactionFailure(
      { FEE_ASSETS: "not-an-address" },
      "FEE_ASSETS contains an invalid ERC20 address",
    );
    const duplicate = "0x1111111111111111111111111111111111111111";
    await expectPreTransactionFailure(
      { FEE_ASSETS: `${duplicate},${duplicate}` },
      "FEE_ASSETS contains a duplicate ERC20 address",
    );
  });

  it("rejects an invalid swap router before any transaction", async function () {
    await expectPreTransactionFailure(
      { SWAP_ROUTER: "not-an-address" },
      "SWAP_ROUTER is not a valid address",
    );
  });

  it("rejects an invalid staking token before any transaction", async function () {
    await expectPreTransactionFailure(
      { STAKING_TOKEN: "not-an-address" },
      "STAKING_TOKEN is not a valid address",
    );
  });

  it("rejects invalid compliance committee bounds before any transaction", async function () {
    await expectPreTransactionFailure(
      { COMPLIANCE_THRESHOLD: "0", COMPLIANCE_COMMITTEE_SIZE: "5" },
      "COMPLIANCE_THRESHOLD must be positive",
    );
    const pk = mulPointEscalar(Base8, 5n);
    await expectPreTransactionFailure(
      {
        COMPLIANCE_PUBLIC_KEY_X: pk[0].toString(),
        COMPLIANCE_PUBLIC_KEY_Y: pk[1].toString(),
        COMPLIANCE_THRESHOLD: "6",
        COMPLIANCE_COMMITTEE_SIZE: "5",
      },
      "COMPLIANCE_THRESHOLD must not exceed COMPLIANCE_COMMITTEE_SIZE",
    );
    await expectPreTransactionFailure(
      { COMPLIANCE_THRESHOLD: "2" },
      "COMPLIANCE_THRESHOLD=2 disagrees with the ceremony transcript (3)",
    );
  });

  it("refuses a compliance secret, and a ceremony next to another source, before any transaction", async function () {
    await expectPreTransactionFailure(
      { COMPLIANCE_SECRET_KEY: "1" },
      "COMPLIANCE_SECRET_KEY is not read",
    );
    await expectPreTransactionFailure(
      {
        COMPLIANCE_CEREMONY_FILE: (await sharedTestCeremony()).file,
        LOCAL_TEST_COMPLIANCE_SECRET_KEY: "2",
      },
      "not both",
    );
    await expectPreTransactionFailure(
      {
        LOCAL_TEST_COMPLIANCE_SECRET_KEY:
          "2736030358979909402780800718157159386076813972158567259200215660948447373041",
      },
      "LOCAL_TEST_COMPLIANCE_SECRET_KEY reduces to zero",
    );
  });

  it("refuses a transcript for another chain or with a substituted key before any transaction", async function () {
    await expectPreTransactionFailure(
      { COMPLIANCE_CEREMONY_FILE: (await writeTestCeremony(11155111n)).file },
      "transcript is bound to chain id 11155111, expected 31337",
    );
    const { run } = await sharedTestCeremony();
    const forged = path.join(SHARES_PARENT, "forged-transcript.json");
    fs.writeFileSync(
      forged,
      serializeTranscript({
        ...run.transcript,
        complianceKey: mulPointEscalar(Base8, 77n),
      }),
    );
    await expectPreTransactionFailure(
      { COMPLIANCE_CEREMONY_FILE: forged },
      "transcript compliance key is not the sum of the dealers' constant-term commitments",
    );
  });
});

describe("preflight aborts a mis-wired topology before the renounce", function () {
  this.timeout(600000);

  // The whole reason the preflight exists. Both cases assert the run threw AND that it never reached the
  // renounce, because an assertion that fires after the deployer has given up admin cannot repair
  // anything it objects to. Ablating either guard by hand was not reproducible from the tree; these are.

  it("catches the guardian holding CANCELLER, which is the superseded design", async function () {
    const r = await runDeploy(
      { GOV_SAFE, GUARDIAN_SAFE, STAKING_TOKEN: "" },
      {
        afterGovernanceWiring: async ({ grantCanceller, guardianSafe }) => {
          await grantCanceller(guardianSafe);
        },
      },
    );
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain(
      "DarkPool PAUSER does NOT hold Timelock CANCELLER",
    );
    expect(r.output).to.not.contain("Renouncing");
  });

  it("catches a third party holding CANCELLER, which the negative check alone would miss", async function () {
    const r = await runDeploy(
      { GOV_SAFE, GUARDIAN_SAFE, STAKING_TOKEN: "" },
      {
        // Deliberately NOT the deployer and NOT the guardian: the deployer-holdings sweep and the
        // negative check would each catch those earlier and more specifically. Only the exhaustive
        // holder-set entry can see an unrelated third party.
        afterGovernanceWiring: async ({ grantCanceller }) => {
          await grantCanceller(THIRD_PARTY);
        },
      },
    );
    expect(r.ok).to.equal(false);
    // The guardian still holds nothing, so only the exhaustive holder-set entry can catch this.
    expect(r.output).to.contain("CANCELLER holder set is exactly {govSafe}");
    expect(r.output).to.not.contain(
      "[FAIL] DarkPool PAUSER does NOT hold Timelock CANCELLER",
    );
    expect(r.output).to.not.contain("Renouncing");
  });

  it("catches a third party holding Timelock PROPOSER, which only the full holder-set scan sees", async function () {
    const r = await runDeploy(
      { GOV_SAFE, GUARDIAN_SAFE, STAKING_TOKEN: "" },
      {
        afterGovernanceWiring: async ({ grantTimelockRole, proposerRole }) => {
          await grantTimelockRole(proposerRole, THIRD_PARTY);
        },
      },
    );
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain(
      `[FAIL] Timelock.PROPOSER_ROLE is held by {govSafe, ${THIRD_PARTY}}, expected {govSafe}`,
    );
    expect(r.output).to.contain("[ok] Gov Safe is Timelock PROPOSER");
    expect(r.output).to.not.contain("Renouncing");
  });
});

describe("post-renounce re-check", function () {
  this.timeout(600000);

  it("refuses the deployment when the deployer key granted a role between the preflight and the renounce", async function () {
    const r = await runDeploy(
      { GOV_SAFE, GUARDIAN_SAFE, STAKING_TOKEN: "" },
      {
        beforeRenounce: async ({ grantTimelockRole, executorRole }) => {
          await grantTimelockRole(executorRole, THIRD_PARTY);
        },
      },
    );
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain("Governance topology verified");
    expect(r.output).to.contain("Deployer renounced Timelock DEFAULT_ADMIN");
    expect(r.output).to.contain(
      `[FAIL] Timelock.EXECUTOR_ROLE is held by {govSafe, ${THIRD_PARTY}}, expected {govSafe}`,
    );
    expect(r.output).to.contain("SECURITY: after the renounce");
    expect(r.output).to.not.contain("DEPLOYMENT COMPLETE");

    // The addresses survive for forensics, marked unverified, and the latest pointer never moves to them.
    const snapshotPath = /Pre-renounce snapshot: (\S+)/.exec(r.output)?.[1];
    expect(snapshotPath, "snapshot path").to.be.a("string");
    const snapshot = JSON.parse(
      fs.readFileSync(snapshotPath as string, "utf8"),
    ) as Record;
    expect(snapshot.meta.postRenounceVerified).to.equal(false);
    expect(latestRecord().governance.timelock).to.not.equal(
      snapshot.governance.timelock,
    );
  });

  it("refuses the deployment when a Timelock operation ran in that window, even with every grant revoked", async function () {
    const r = await runDeploy(
      {
        GOV_SAFE,
        GUARDIAN_SAFE,
        STAKING_TOKEN: "",
        TIMELOCK_MIN_DELAY_SECS: "0",
        ADMIN_TRANSFER_DELAY_SECS: "0",
        ALLOW_SHORT_GOVERNANCE_DELAY: "1",
      },
      {
        beforeRenounce: async ({
          grantTimelockRole,
          proposerRole,
          executorRole,
          deployer,
        }) => {
          await grantTimelockRole(proposerRole, deployer);
          await grantTimelockRole(executorRole, deployer);
          const [grant] = await ethers.provider.getLogs({
            fromBlock: await ethers.provider.getBlockNumber(),
            topics: [
              ethers.id("RoleGranted(bytes32,address,address)"),
              executorRole,
              ethers.zeroPadValue(deployer, 32),
            ],
          });
          const timelock = await ethers.getContractAt(
            "TimelockController",
            grant.address,
          );
          const call = [
            grant.address,
            0,
            timelock.interface.encodeFunctionData("updateDelay", [0]),
            ethers.ZeroHash,
            ethers.id("window"),
          ] as const;
          await (await timelock.schedule(...call, 0)).wait();
          await (await timelock.execute(...call)).wait();
          await (await timelock.revokeRole(proposerRole, deployer)).wait();
          await (await timelock.revokeRole(executorRole, deployer)).wait();
        },
      },
    );
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain("Deployer renounced Timelock DEFAULT_ADMIN");
    expect(r.output).to.contain("logged 2 scheduled or executed call(s)");
    expect(r.output).to.not.contain("[FAIL] Timelock.PROPOSER_ROLE");
    expect(r.output).to.not.contain("DEPLOYMENT COMPLETE");
  });
});

describe("deploy script redeploy guard", function () {
  let dir: string;
  let saved: string | undefined;

  beforeEach(function () {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "deploy-guard-"));
    saved = process.env.ALLOW_REDEPLOY;
    delete process.env.ALLOW_REDEPLOY;
  });

  afterEach(function () {
    fs.rmSync(dir, { recursive: true, force: true });
    if (saved === undefined) delete process.env.ALLOW_REDEPLOY;
    else process.env.ALLOW_REDEPLOY = saved;
  });

  it("refuses to repoint an existing latest record off local unless ALLOW_REDEPLOY=true", function () {
    const latest = path.join(dir, "arbitrumSepolia-latest.json");
    expect(() => assertNoPriorDeployment(latest, false)).to.not.throw();
    fs.writeFileSync(latest, "{}");
    expect(() => assertNoPriorDeployment(latest, false)).to.throw(
      "already records a deployment",
    );
    expect(() => assertNoPriorDeployment(latest, true)).to.not.throw();
    process.env.ALLOW_REDEPLOY = "true";
    expect(() => assertNoPriorDeployment(latest, false)).to.not.throw();
  });
});

describe("deploy script governance delays", function () {
  this.timeout(600000);

  it("deploys with zero delays when both are configured to 0, and warns about it", async function () {
    const r = await runDeploy({
      GOV_SAFE,
      GUARDIAN_SAFE,
      STAKING_TOKEN: "",
      TIMELOCK_MIN_DELAY_SECS: "0",
      ADMIN_TRANSFER_DELAY_SECS: "0",
      ALLOW_SHORT_GOVERNANCE_DELAY: "1",
    });
    expect(r.ok, r.output.slice(-2000)).to.equal(true);
    expect(r.output).to.contain("WARNING: governance delay below the");
    expect(r.output).to.contain("[ok] Timelock min delay is 0s");
    const record = latestRecord();
    expect(record.governance.timelockMinDelaySeconds).to.equal(0);
    expect(record.governance.adminTransferDelaySeconds).to.equal(0);

    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
    );
    expect(await timelock.getMinDelay()).to.equal(0n);
    for (const [name, key] of [
      ["DarkPool", "darkPool"],
      ["NoxRegistry", "noxRegistry"],
      ["NoxRewardPool", "noxRewardPool"],
    ] as const) {
      const contract = await ethers.getContractAt(name, record.contracts[key]);
      expect(await contract.defaultAdminDelay(), name).to.equal(0n);
    }
  });

  it("rejects malformed and out-of-range delays before any transaction", async function () {
    await expectPreTransactionFailure(
      { TIMELOCK_MIN_DELAY_SECS: "-1" },
      "TIMELOCK_MIN_DELAY_SECS=-1 must be an unsigned decimal number of seconds",
    );
    await expectPreTransactionFailure(
      { TIMELOCK_MIN_DELAY_SECS: "1.5" },
      "TIMELOCK_MIN_DELAY_SECS=1.5 must be an unsigned decimal number of seconds",
    );
    await expectPreTransactionFailure(
      { ADMIN_TRANSFER_DELAY_SECS: "0x10" },
      "ADMIN_TRANSFER_DELAY_SECS=0x10 must be an unsigned decimal number of seconds",
    );
    await expectPreTransactionFailure(
      { ADMIN_TRANSFER_DELAY_SECS: (2n ** 48n).toString() },
      "ADMIN_TRANSFER_DELAY_SECS=281474976710656 exceeds",
    );
  });

  it("refuses a delay below 7 days on a chain that is not a testnet, and on a testnet without the flag", function () {
    const saved = {
      timelock: process.env.TIMELOCK_MIN_DELAY_SECS,
      admin: process.env.ADMIN_TRANSFER_DELAY_SECS,
    };
    try {
      process.env.TIMELOCK_MIN_DELAY_SECS = "0";
      delete process.env.ADMIN_TRANSFER_DELAY_SECS;
      for (const mainnet of [1n, 42161n]) {
        expect(() => governanceDelays(mainnet)).to.throw(
          "TIMELOCK_MIN_DELAY_SECS=0 is below the 604800s stage-0 exit window",
        );
      }
      expect(() => governanceDelays(421614n)).to.throw(
        "set ALLOW_SHORT_GOVERNANCE_DELAY=1 to accept it on test chain 421614",
      );
      process.env.ALLOW_SHORT_GOVERNANCE_DELAY = "1";
      expect(governanceDelays(421614n)).to.deep.equal({
        timelockMinDelay: 0n,
        adminTransferDelay: SEVEN_DAYS,
      });
      expect(() => governanceDelays(1n)).to.throw(
        "ALLOW_SHORT_GOVERNANCE_DELAY=1 is refused on chain id 1",
      );
      process.env.ALLOW_SHORT_GOVERNANCE_DELAY = "yes";
      expect(() => governanceDelays(421614n)).to.throw(
        'ALLOW_SHORT_GOVERNANCE_DELAY=yes must be "1" or unset',
      );
      delete process.env.ALLOW_SHORT_GOVERNANCE_DELAY;

      delete process.env.TIMELOCK_MIN_DELAY_SECS;
      process.env.ADMIN_TRANSFER_DELAY_SECS = "3600";
      expect(() => governanceDelays(42161n)).to.throw(
        "ADMIN_TRANSFER_DELAY_SECS=3600 is below the 604800s stage-0 exit window",
      );
      process.env.ADMIN_TRANSFER_DELAY_SECS = "2592000";
      expect(governanceDelays(1n)).to.deep.equal({
        timelockMinDelay: SEVEN_DAYS,
        adminTransferDelay: 2592000n,
      });
    } finally {
      delete process.env.ALLOW_SHORT_GOVERNANCE_DELAY;
      if (saved.timelock === undefined)
        delete process.env.TIMELOCK_MIN_DELAY_SECS;
      else process.env.TIMELOCK_MIN_DELAY_SECS = saved.timelock;
      if (saved.admin === undefined)
        delete process.env.ADMIN_TRANSFER_DELAY_SECS;
      else process.env.ADMIN_TRANSFER_DELAY_SECS = saved.admin;
    }
  });
});
