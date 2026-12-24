import { expect } from "chai";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { ethers, upgrades } from "hardhat";
import { takeSnapshot } from "@nomicfoundation/hardhat-network-helpers";
import {
  AbiCoder,
  keccak256,
  toBeHex,
  toUtf8Bytes,
  ZeroAddress,
  ZeroHash,
} from "ethers";
import type { DarkPool } from "../../typechain-types";
import { DarkPool__factory } from "../../typechain-types";
import { CIRCUIT_COMPLIANCE_KEY, KEYSTORE_WINDOW } from "../helpers/statement";
import { KEY_5G, KEY_G, keyGate, keyProof } from "../helpers/complianceKey";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { poolGuards } from "../helpers/poolGuards";

const abi = AbiCoder.defaultAbiCoder();

function erc7201(id: string): string {
  const inner = BigInt(keccak256(toUtf8Bytes(id)));
  const mask = (1n << 256n) - 1n - 0xffn;
  const slot = BigInt(keccak256(abi.encode(["uint256"], [inner - 1n]))) & mask;
  return toBeHex(slot, 32);
}

const NS = {
  tree: "hisoka.darkpool.tree",
  nullifiers: "hisoka.darkpool.nullifiers",
  memos: "hisoka.darkpool.memos",
  verifiers: "hisoka.darkpool.verifiers",
  compliance: "hisoka.darkpool.compliance",
  settlement: "hisoka.darkpool.settlement",
  assetPolicy: "hisoka.darkpool.assetpolicy",
  outflow: "hisoka.darkpool.outflow",
  checkpoints: "hisoka.darkpool.checkpoints",
  context: "hisoka.darkpool.context",
  postings: "hisoka.darkpool.postings",
  pairs: "hisoka.darkpool.pairs",
} as const;

// Values hardcoded as the *_LOCATION constants in DarkPool.sol; the JS formula must reproduce them.
const EXPECTED: Record<keyof typeof NS, string> = {
  tree: "0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200",
  nullifiers:
    "0xcb1d3464d85c75a880c4f95a3cfd4a5cd80b39c53862d4987d9ec14bb8af6700",
  memos: "0x79ab9646d487c514cf680928de0290895c9ad6720afd1f87136f293781b7ea00",
  verifiers:
    "0x204927e2223572a19571462c2dfb374afbbdb39e695632d6477721409dfb0b00",
  compliance:
    "0x4c6336ddd730b3b6886dcf6c397e5676dac845842540c4592f4e52cea8e9ae00",
  settlement:
    "0x75aee5824eaef0474f0a9f0cefdca7b78967e2ca8426d4fe1fe0dd6f6af34700",
  assetPolicy:
    "0x112ce719f14af2acf17b790a553d64c2e8465aca62c01585b61caa52cd51e700",
  outflow: "0xf1873f010b3f36d1b9166501a06a32c3ea42fdfeb791e092060305378d8c3d00",
  checkpoints:
    "0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900",
  context: "0xd777158ad33e2ceaf6661c7edba2dcca45fac87c84c9317860176be52cd12600",
  postings:
    "0x268d6170488ef83b46817702b5c224ecb3ecc7801729146ccfe2adc7e28aa600",
  pairs: "0xd0b09362f1539aea40dfb023ec43c096dd91d45527d54b75682d2fd56a339d00",
};

const VERIFIER_COUNT = 6;
// The first id below CIRCUIT_COUNT with no statement length (CircuitIds.sol).
const RESERVED_ID = 13;

// Reserved for a transition table the pool might hold before its kernel freezes; no contract declares it. A table
// built later is its own contract and reaches the pool only as the hook root.
const TRANSITIONS_NAMESPACE = "hisoka.darkpool.transitions";

/** Every `@custom:storage-location erc7201:` id declared under contracts/, test and mock contracts aside. */
function declaredNamespaces(dir = "contracts"): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name !== "test" && e.name !== "mocks")
        out.push(...declaredNamespaces(p));
    } else if (e.name.endsWith(".sol")) {
      for (const m of readFileSync(p, "utf8").matchAll(
        /@custom:storage-location erc7201:([A-Za-z0-9_.]+)/g,
      ))
        out.push(m[1]);
    }
  }
  return out;
}

const REENTRANCY_LOCATION =
  "0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00";

function addSlot(base: string, offset: bigint): string {
  return toBeHex(BigInt(base) + offset, 32);
}

function mappingSlot(keyType: string, key: unknown, base: string): string {
  return keccak256(abi.encode([keyType, "uint256"], [key, BigInt(base)]));
}

async function slotValue(addr: string, slot: string): Promise<bigint> {
  return BigInt(await ethers.provider.getStorage(addr, slot));
}

describe("DarkPool UUPS: ERC-7201 slots + proxy init", function () {
  let proxyAddr: string;
  let implAddr: string;
  let darkpool: DarkPool;
  let verifiers: string[];
  let admin: string;
  let pauser: string;
  let upgrader: string;
  let outsider: Awaited<ReturnType<typeof ethers.getSigners>>[number];
  let initParams: DarkPool.InitParamsStruct;
  let deployTxHash: string;

  async function deploy() {
    const signers = await ethers.getSigners();
    const [adminS, pauserS, upgraderS, outsiderS, hardPauserS] = signers;

    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    await pos.waitForDeployment();

    const DarkPoolFactory = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
    });

    const stub = await (
      await ethers.getContractFactory("StubVerifier")
    ).deploy();
    await stub.waitForDeployment();
    const stubAddr = await stub.getAddress();
    const verifierAddrs = Array.from(
      { length: VERIFIER_COUNT },
      () => stubAddr,
    );
    const [keyVerifier, proof] = await keyGate(KEY_G);
    const params: DarkPool.InitParamsStruct = {
      depositVerifier: stubAddr,
      withdrawVerifier: stubAddr,
      transferVerifier: stubAddr,
      joinVerifier: stubAddr,
      splitVerifier: stubAddr,
      postingVerifier: stubAddr,
      keystore: await (
        await (
          await ethers.getContractFactory("Keystore")
        ).deploy(stubAddr, stubAddr, KEYSTORE_WINDOW)
      ).getAddress(),
      compliancePkX: KEY_G[0],
      compliancePkY: KEY_G[1],
      initialAdminDelay: 172800,
      initialAdmin: adminS.address,
      pauser: pauserS.address,
      upgrader: upgraderS.address,
      verifierRegistry: upgraderS.address,
      hardPauser: hardPauserS.address,
      complianceKeyVerifier: keyVerifier,
      complianceKeyProof: proof,
    };

    // External-library-linking is the OZ-sanctioned acknowledgment for a manually verified library; it relaxes no storage-layout check.
    const proxy = await upgrades.deployProxy(DarkPoolFactory, [params], {
      kind: "uups",
      initializer: "initialize",
      unsafeAllow: ["external-library-linking"],
    });
    await proxy.waitForDeployment();
    const addr = await proxy.getAddress();
    const deployTx = proxy.deploymentTransaction();
    if (deployTx === null)
      throw new Error("proxy deployment has no transaction");

    return {
      darkpool: DarkPool__factory.connect(addr, adminS),
      factory: DarkPoolFactory,
      addr,
      verifierAddrs,
      admin: adminS.address,
      pauser: pauserS.address,
      upgrader: upgraderS.address,
      outsider: outsiderS,
      params,
      deployTxHash: deployTx.hash,
    };
  }

  before(async function () {
    const d = await deploy();
    darkpool = d.darkpool;
    proxyAddr = d.addr;
    implAddr = await upgrades.erc1967.getImplementationAddress(proxyAddr);
    verifiers = d.verifierAddrs;
    admin = d.admin;
    pauser = d.pauser;
    upgrader = d.upgrader;
    outsider = d.outsider;
    initParams = d.params;
    deployTxHash = d.deployTxHash;
  });

  it("initialize refuses a keystore with no code, and the live proxy cannot be re-initialized to one", async function () {
    const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
    const factory = await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(await pos.getAddress()),
    });
    const codeless = { ...initParams, keystore: outsider.address };
    await expect(
      upgrades.deployProxy(factory, [codeless], {
        kind: "uups",
        initializer: "initialize",
        unsafeAllow: ["external-library-linking"],
      }),
    ).to.be.revertedWithCustomError(darkpool, "KeystoreHasNoCode");
    await expect(darkpool.initialize(codeless)).to.be.revertedWithCustomError(
      darkpool,
      "InvalidInitialization",
    );
  });

  it("computes the 12 namespace slot constants from the ERC-7201 formula", function () {
    for (const key of Object.keys(NS) as (keyof typeof NS)[]) {
      expect(erc7201(NS[key]), `${NS[key]} slot`).to.equal(EXPECTED[key]);
    }
  });

  it("lands each namespace at its computed slot (raw storage on the proxy)", async function () {
    expect(await slotValue(proxyAddr, EXPECTED.tree)).to.equal(32n);

    // compliance {pkX, pkY, version} at base+0/+1/+2
    expect(await slotValue(proxyAddr, EXPECTED.compliance)).to.equal(KEY_G[0]);
    expect(
      await slotValue(proxyAddr, addSlot(EXPECTED.compliance, 1n)),
    ).to.equal(KEY_G[1]);
    expect(
      await slotValue(proxyAddr, addSlot(EXPECTED.compliance, 2n)),
    ).to.equal(1n);

    // verifiers[DEPOSIT=0] in the verifiers mapping
    const depositSlot = mappingSlot("uint256", 0, EXPECTED.verifiers);
    expect(await slotValue(proxyAddr, depositSlot)).to.equal(
      BigInt(verifiers[0]),
    );

    expect(await slotValue(proxyAddr, REENTRANCY_LOCATION)).to.equal(1n);
  });

  it("keeps the asset policy address at the asset-policy namespace root, zero until governance sets it", async function () {
    const governance = darkpool.connect(await ethers.getSigner(upgrader));
    expect(await slotValue(proxyAddr, EXPECTED.assetPolicy)).to.equal(0n);
    await governance.setAssetPolicy(verifiers[0]);
    expect(await slotValue(proxyAddr, EXPECTED.assetPolicy)).to.equal(
      BigInt(verifiers[0]),
    );
    await governance.setAssetPolicy(ZeroAddress);
    expect(await slotValue(proxyAddr, EXPECTED.assetPolicy)).to.equal(0n);
  });

  it("keeps the outflow ledger at its namespace: the exit queue at the root, then the limits and windows mappings", async function () {
    const governance = poolGuards(
      darkpool.connect(await ethers.getSigner(upgrader)),
    );
    const queue = await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(proxyAddr, 3600n);
    expect(await slotValue(proxyAddr, EXPECTED.outflow)).to.equal(0n);
    await governance.setExitQueue(await queue.getAddress());
    expect(await slotValue(proxyAddr, EXPECTED.outflow)).to.equal(
      BigInt(await queue.getAddress()),
    );
    const asset = verifiers[0];
    const limitsSlot = mappingSlot(
      "address",
      asset,
      addSlot(EXPECTED.outflow, 1n),
    );
    await governance.setOutflowLimits(asset, 5n, 7n);
    expect(await slotValue(proxyAddr, limitsSlot)).to.equal((7n << 128n) | 5n);
    const windowSlot = mappingSlot(
      "address",
      asset,
      addSlot(EXPECTED.outflow, 2n),
    );
    for (let i = 0n; i < 3n; i++)
      expect(await slotValue(proxyAddr, addSlot(windowSlot, i))).to.equal(0n);
  });

  it("keeps the freeze after the windows: its packed times, key root, spent secrets and commitments, then the second-proof records", async function () {
    const governance = poolGuards(
      darkpool.connect(await ethers.getSigner(upgrader)),
    );
    const anyone = poolGuards(darkpool.connect(outsider));
    const snapshot = await takeSnapshot();
    const freezeBase = addSlot(EXPECTED.outflow, 3n);
    for (let i = 0n; i < 5n; i++)
      expect(await slotValue(proxyAddr, addSlot(freezeBase, i))).to.equal(0n);
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    const sunsetAt = now + 30n * 86_400n;
    await governance.setFreezeSunset(sunsetAt);
    expect(await slotValue(proxyAddr, freezeBase)).to.equal(sunsetAt << 128n);
    const [shareOne, shareTwo] = [
      ethers.id("share one"),
      ethers.id("share two"),
    ];
    const leaf = keccak256(
      keccak256(abi.encode(["bytes32", "bytes32"], [shareOne, shareTwo])),
    );
    await governance.setFreezeKeyRoot(leaf);
    expect(await slotValue(proxyAddr, addSlot(freezeBase, 1n))).to.equal(
      BigInt(leaf),
    );
    const trigger = ethers.id("C1");
    const commitment = keccak256(
      abi.encode(
        ["bytes32", "bytes32", "bytes32", "bytes32"],
        [shareOne, shareTwo, trigger, ZeroHash],
      ),
    );
    const committed = await (await anyone.commitFreeze(commitment)).wait();
    expect(
      await slotValue(
        proxyAddr,
        mappingSlot("bytes32", commitment, addSlot(freezeBase, 3n)),
      ),
    ).to.equal(BigInt(committed!.blockNumber));
    const revealed = await (
      await anyone.revealFreeze(shareOne, shareTwo, [], trigger, ZeroHash)
    ).wait();
    expect(
      await slotValue(
        proxyAddr,
        mappingSlot("bytes32", leaf, addSlot(freezeBase, 2n)),
      ),
    ).to.equal(1n);
    const raisedAt = BigInt(
      (await ethers.provider.getBlock(revealed!.blockNumber))!.timestamp,
    );
    const until = raisedAt + 8n * 86_400n;
    const nextAt = until + 7n * 86_400n;
    expect(await slotValue(proxyAddr, freezeBase)).to.equal(
      (sunsetAt << 128n) | (nextAt << 64n) | until,
    );
    const word = toBeHex(12345n, 32);
    const recordSlot = mappingSlot(
      "bytes32",
      word,
      addSlot(EXPECTED.outflow, 7n),
    );
    await ethers.provider.send("hardhat_setStorageAt", [
      proxyAddr,
      recordSlot,
      toBeHex(BigInt(verifiers[0]), 32),
    ]);
    expect(await anyone.secondProof(word)).to.equal(verifiers[0]);
    await snapshot.restore();
  });

  it("stores a registered settlement module as one packed word at its mapping slot in the settlement namespace", async function () {
    const controller = await (
      await ethers.getContractFactory("SettlementControllerHarness")
    ).deploy(proxyAddr);
    const controllerAddr = await controller.getAddress();
    const slot = mappingSlot("address", controllerAddr, EXPECTED.settlement);
    expect(await slotValue(proxyAddr, slot)).to.equal(0n);

    const maxPast = 300n;
    const maxFuture = 2n ** 32n - 1n;
    await darkpool
      .connect(await ethers.getSigner(upgrader))
      .registerSettlementModule(
        controllerAddr,
        verifiers[0],
        2,
        4,
        1,
        maxPast,
        maxFuture,
      );
    const packed =
      BigInt(verifiers[0]) |
      (2n << 160n) |
      (4n << 168n) |
      (1n << 176n) |
      (maxPast << 184n) |
      (maxFuture << 216n) |
      (1n << 248n);
    expect(await slotValue(proxyAddr, slot)).to.equal(packed);
    expect(await slotValue(proxyAddr, addSlot(slot, 1n))).to.equal(0n);
  });

  it("keeps the compliance key verifier in the verifiers namespace, at its circuit id, and nothing above the overlap end", async function () {
    const governance = darkpool.connect(await ethers.getSigner(upgrader));
    const overlapSlot = addSlot(EXPECTED.compliance, 5n);
    const verifierSlot = mappingSlot(
      "uint256",
      CIRCUIT_COMPLIANCE_KEY,
      EXPECTED.verifiers,
    );
    const verifier = BigInt(await poolGuards(darkpool).complianceKeyVerifier());
    expect(verifier).to.equal(BigInt(String(initParams.complianceKeyVerifier)));
    expect(await slotValue(proxyAddr, verifierSlot)).to.equal(verifier);
    expect(await darkpool.verifier(CIRCUIT_COMPLIANCE_KEY)).to.equal(
      initParams.complianceKeyVerifier,
    );
    expect(await slotValue(proxyAddr, overlapSlot)).to.equal(0n);
    const snapshot = await takeSnapshot();
    await governance.rotateComplianceKey(...KEY_5G, keyProof(KEY_5G));
    const [, , , expiresAt] = await darkpool.previousComplianceKey();
    expect(await slotValue(proxyAddr, overlapSlot)).to.equal(expiresAt);
    await darkpool
      .connect(await ethers.getSigner(pauser))
      .revokePreviousComplianceKey();
    expect(await slotValue(proxyAddr, verifierSlot)).to.equal(verifier);
    await snapshot.restore();
  });

  it("records a pair module's verifier in the pairs namespace: by address, then by code hash", async function () {
    const snapshot = await takeSnapshot();
    const controller = await (
      await ethers.getContractFactory("PairControllerHarness")
    ).deploy(proxyAddr);
    const verifier = await (
      await (await ethers.getContractFactory("StatementHashVerifier")).deploy()
    ).getAddress();
    const byAddress = mappingSlot("address", verifier, EXPECTED.pairs);
    const byCode = mappingSlot(
      "bytes32",
      keccak256(await ethers.provider.getCode(verifier)),
      addSlot(EXPECTED.pairs, 1n),
    );
    for (const slot of [byAddress, byCode])
      expect(await slotValue(proxyAddr, slot)).to.equal(0n);
    await darkpool
      .connect(await ethers.getSigner(upgrader))
      .registerSettlementModule(
        await controller.getAddress(),
        verifier,
        2,
        6,
        255,
        0,
        0,
      );
    for (const slot of [byAddress, byCode])
      expect(await slotValue(proxyAddr, slot)).to.equal(1n);
    await snapshot.restore();
  });

  it("initialize announces compliance key version 1 as ComplianceKeyRotated(0, 1, x, y)", async function () {
    const receipt = await ethers.provider.getTransactionReceipt(deployTxHash);
    const rotations = receipt!.logs
      .filter((l) => l.address === proxyAddr)
      .map((l) => darkpool.interface.parseLog(l))
      .filter((p) => p?.name === "ComplianceKeyRotated");
    expect(rotations.length).to.equal(1);
    expect(rotations[0]!.args.oldVersion).to.equal(0n);
    expect(rotations[0]!.args.newVersion).to.equal(1n);
    expect(rotations[0]!.args.newX).to.equal(KEY_G[0]);
    expect(rotations[0]!.args.newY).to.equal(KEY_G[1]);
  });

  it("initialize records each verifier with a zero previous address; ids past the last circuit read as zero", async function () {
    const receipt = await ethers.provider.getTransactionReceipt(deployTxHash);
    const updates = receipt!.logs
      .filter((l) => l.address === proxyAddr)
      .map((l) => darkpool.interface.parseLog(l))
      .filter((p) => p?.name === "VerifierUpdated");
    expect(updates.map((u) => u!.args.circuitId)).to.deep.equal([
      ...Array.from({ length: VERIFIER_COUNT }, (_, i) => BigInt(i)),
      BigInt(CIRCUIT_COMPLIANCE_KEY),
    ]);
    for (const u of updates) {
      expect(u!.args.previousVerifier).to.equal(ethers.ZeroAddress);
      expect(u!.args.verifier).to.equal(
        u!.args.circuitId === BigInt(CIRCUIT_COMPLIANCE_KEY)
          ? initParams.complianceKeyVerifier
          : verifiers[Number(u!.args.circuitId)],
      );
    }
    expect(await darkpool.verifier(VERIFIER_COUNT)).to.equal(
      ethers.ZeroAddress,
    );
    await expect(
      darkpool
        .connect(await ethers.getSigner(upgrader))
        .setVerifier(RESERVED_ID, verifiers[0]),
    ).to.be.revertedWithCustomError(darkpool, "UnknownCircuitId");
  });

  it("reads a stale verifier left at a reserved circuit id as zero", async function () {
    // Id 13 is reserved with no statement length; a word written there reaches no spend or view.
    const retired = mappingSlot("uint256", RESERVED_ID, EXPECTED.verifiers);
    await ethers.provider.send("hardhat_setStorageAt", [
      proxyAddr,
      retired,
      ethers.zeroPadValue(verifiers[0], 32),
    ]);
    expect(await slotValue(proxyAddr, retired)).to.equal(BigInt(verifiers[0]));
    expect(await darkpool.verifier(RESERVED_ID)).to.equal(ethers.ZeroAddress);
    await ethers.provider.send("hardhat_setStorageAt", [
      proxyAddr,
      retired,
      ZeroHash,
    ]);
  });

  it("setVerifier reports the verifier it replaces", async function () {
    const replacement = await (
      await ethers.getContractFactory("StubVerifier")
    ).deploy();
    const replacementAddr = await replacement.getAddress();
    await expect(
      darkpool
        .connect(await ethers.getSigner(upgrader))
        .setVerifier(3, replacementAddr),
    )
      .to.emit(darkpool, "VerifierUpdated")
      .withArgs(3n, verifiers[3], replacementAddr);
    await darkpool
      .connect(await ethers.getSigner(upgrader))
      .setVerifier(3, verifiers[3]);
  });

  it("initialize set compliance key at version 1 and all five verifiers (init-path)", async function () {
    const [x, y, version] = await darkpool.complianceKey();
    expect(x).to.equal(KEY_G[0]);
    expect(y).to.equal(KEY_G[1]);
    expect(version).to.equal(1n);

    for (let i = 0; i < VERIFIER_COUNT; i++) {
      expect(await darkpool.verifier(i), `verifier(${i})`).to.equal(
        verifiers[i],
      );
      expect(await darkpool.verifier(i)).to.not.equal(ZeroHash);
    }
    // slot0 genesis seeded: real notes start at index 1 and the root is chain-specific (non-zero).
    expect(await darkpool.getNextLeafIndex()).to.equal(1n);
    expect(await darkpool.getCurrentRoot()).to.not.equal(ZeroHash);
  });

  it("granted governance roles to the passed-in addresses, not the deployer", async function () {
    const DEFAULT_ADMIN_ROLE = ZeroHash;
    const PAUSER_ROLE = await darkpool.PAUSER_ROLE();
    const UPGRADER_ROLE = await darkpool.UPGRADER_ROLE();
    expect(await darkpool.hasRole(DEFAULT_ADMIN_ROLE, admin)).to.equal(true);
    expect(await darkpool.hasRole(PAUSER_ROLE, pauser)).to.equal(true);
    expect(await darkpool.hasRole(UPGRADER_ROLE, upgrader)).to.equal(true);
    expect(await darkpool.hasRole(UPGRADER_ROLE, outsider.address)).to.equal(
      false,
    );
  });

  it("rejects a second initialize on the proxy", async function () {
    await expect(darkpool.initialize(initParams)).to.be.revertedWithCustomError(
      darkpool,
      "InvalidInitialization",
    );
  });

  it("rejects initialize on the raw implementation (disabled initializers)", async function () {
    const impl = darkpool.attach(implAddr) as unknown as DarkPool;
    await expect(impl.initialize(initParams)).to.be.revertedWithCustomError(
      darkpool,
      "InvalidInitialization",
    );
  });

  it("reserves the transitions namespace: no contract declares it, no exclusion namespace exists, and its words stay zero", async function () {
    const declared = [...new Set(declaredNamespaces())].sort();
    expect(declared).to.deep.equal(
      [
        ...Object.values(NS).filter((ns) => ns !== NS.memos),
        "hisoka.darkpool.exit",
        "hisoka.kage.registry",
        "hisoka.nox.registry",
        "hisoka.nox.rewardpool",
        "openzeppelin.storage.ReentrancyGuard",
      ].sort(),
    );
    const reserved = erc7201(TRANSITIONS_NAMESPACE);
    for (const ns of declared) expect(erc7201(ns), ns).to.not.equal(reserved);
    for (let i = 0n; i < 8n; i++)
      expect(await slotValue(proxyAddr, addSlot(reserved, i))).to.equal(0n);
  });

  it("rejects upgradeToAndCall from a non-UPGRADER account", async function () {
    await expect(
      darkpool.connect(outsider).upgradeToAndCall(implAddr, "0x"),
    ).to.be.revertedWithCustomError(
      darkpool,
      "AccessControlUnauthorizedAccount",
    );
  });
});
