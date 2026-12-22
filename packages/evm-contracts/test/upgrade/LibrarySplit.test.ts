import { expect } from "chai";
import { artifacts, ethers, upgrades } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { AbiCoder, keccak256, toBeHex, toUtf8Bytes } from "ethers";
import type { TransactionReceipt } from "ethers";
import type { DarkPool, MockERC20 } from "../../typechain-types";
import { KEY_5G, keyGate, keyProof } from "../helpers/complianceKey";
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
import { revertData } from "../helpers/revertData";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  DARK_POOL_LIBRARIES,
  darkPoolLinkProblems,
  deployDarkPoolLibraries,
  libraryCodeProblems,
  type DarkPoolLibraries,
  type DarkPoolLibraryName,
} from "../../scripts/darkpool-libraries";
import { poolGuards } from "../helpers/poolGuards";

const abi = AbiCoder.defaultAbiCoder();
const NO_BOUND = 2n ** 32n - 1n;
const IMPL_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

function erc7201(id: string): bigint {
  const inner = BigInt(keccak256(toUtf8Bytes(id)));
  return (
    BigInt(keccak256(abi.encode(["uint256"], [inner - 1n]))) &
    ((1n << 256n) - 1n - 0xffn)
  );
}
const SETTLEMENT = erc7201("hisoka.darkpool.settlement");
const COMPLIANCE = erc7201("hisoka.darkpool.compliance");
const EXIT = erc7201("hisoka.darkpool.exit");
const HOUR = 3600n;

const mappingSlot = (keyType: string, key: unknown, base: bigint): string =>
  keccak256(abi.encode([keyType, "uint256"], [key, base]));

async function word(addr: string, slot: string | bigint): Promise<bigint> {
  return BigInt(
    await ethers.provider.getStorage(
      addr,
      typeof slot === "bigint" ? toBeHex(slot, 32) : slot,
    ),
  );
}

async function mined(
  tx: Promise<{ wait(): Promise<TransactionReceipt | null> }>,
): Promise<TransactionReceipt> {
  const receipt = await (await tx).wait();
  if (receipt === null) throw new Error("transaction was not mined");
  return receipt;
}

/** A keystore on accept-all verifiers, for pools whose tests never spend. */
async function stubKeystore(verifier: string): Promise<string> {
  return (
    await (
      await ethers.getContractFactory("Keystore")
    ).deploy(verifier, verifier, KEYSTORE_WINDOW)
  ).getAddress();
}

/** A pool linked to `override` in place of the deployed library addresses it names. */
async function deployPool(override: Partial<DarkPoolLibraries> = {}) {
  const [admin, pauser, upgrader, user, hardPauser] = await ethers.getSigners();
  const poseidon = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  const deployed = await deployDarkPoolLibraries(await poseidon.getAddress());
  const libraries = { ...deployed, ...override };
  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  const stubAddr = await stub.getAddress();
  const factory = await ethers.getContractFactory("DarkPool", { libraries });
  const proxy = await upgrades.deployProxy(
    factory,
    [
      [
        ...Array<string>(6).fill(stubAddr),
        await stubKeystore(stubAddr),
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        admin.address,
        pauser.address,
        upgrader.address,
        upgrader.address,
        hardPauser.address,
        ...(await keyGate(COMPLIANCE_PK)),
      ],
    ],
    {
      kind: "uups",
      initializer: "initialize",
      unsafeAllow: ["external-library-linking"],
    },
  );
  await proxy.waitForDeployment();
  const darkPool = proxy as unknown as DarkPool;
  const poolAddr = await darkPool.getAddress();
  const token = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Split", "SPL", 18)) as unknown as MockERC20;
  await token.mint(user.address, 10n ** 24n);
  await token.connect(user).approve(poolAddr, ethers.MaxUint256);
  return {
    darkPool,
    poolAddr,
    libraries,
    stubAddr,
    token,
    admin,
    pauser,
    upgrader,
    user,
    hardPauser,
  };
}

const deployLinkedPool = () => deployPool();

function logsOnlyFromPool(
  receipt: TransactionReceipt,
  poolAddr: string,
  libraries: DarkPoolLibraries,
): void {
  expect(receipt.logs.length).to.be.greaterThan(0);
  const libAddrs = Object.values(libraries).map((a) => a.toLowerCase());
  for (const log of receipt.logs) {
    expect(log.address.toLowerCase()).to.equal(poolAddr.toLowerCase());
    expect(libAddrs).to.not.include(log.address.toLowerCase());
  }
}

describe("DarkPool library split", function () {
  it("the implementation links exactly the libraries deployed beside it", async function () {
    const f = await loadFixture(deployLinkedPool);
    const impl = ethers.getAddress(
      "0x" +
        (await ethers.provider.getStorage(f.poolAddr, IMPL_SLOT)).slice(-40),
    );
    const linkRefs = (await artifacts.readArtifact("DarkPool"))
      .deployedLinkReferences;
    expect(
      darkPoolLinkProblems(
        await ethers.provider.getCode(impl),
        linkRefs,
        f.libraries,
      ),
    ).to.deep.equal([]);
    expect(Object.keys(linkRefs).sort()).to.deep.equal(
      Object.values(DARK_POOL_LIBRARIES).sort(),
    );
  });

  it("the link check names a slot holding another address, a dropped library and an unknown one", async function () {
    const f = await loadFixture(deployLinkedPool);
    const impl = ethers.getAddress(
      "0x" +
        (await ethers.provider.getStorage(f.poolAddr, IMPL_SLOT)).slice(-40),
    );
    const code = await ethers.provider.getCode(impl);
    const linkRefs = (await artifacts.readArtifact("DarkPool"))
      .deployedLinkReferences;
    const stranger = ethers.Wallet.createRandom().address;

    const wrong = darkPoolLinkProblems(code, linkRefs, {
      ...f.libraries,
      DarkPoolAdmin: stranger,
    });
    expect(wrong.length).to.be.greaterThan(0);
    for (const line of wrong) expect(line).to.match(/^DarkPoolAdmin link slot/);

    const dropped = Object.fromEntries(
      Object.entries(linkRefs).filter(
        ([src]) => src !== DARK_POOL_LIBRARIES.DarkPoolAdmin,
      ),
    );
    expect(darkPoolLinkProblems(code, dropped, f.libraries)).to.deep.equal([
      "does not link DarkPoolAdmin",
    ]);

    const unknown = {
      ...linkRefs,
      "contracts/libraries/Other.sol": { Other: [{ start: 0, length: 20 }] },
    };
    expect(darkPoolLinkProblems(code, unknown, f.libraries)).to.deep.equal([
      "links contracts/libraries/Other.sol:Other, which DARK_POOL_LIBRARIES does not name",
    ]);
  });

  it("each library runs its compiled code linked as deployed, and both Poseidon2 links are checked", async function () {
    const f = await loadFixture(deployLinkedPool);
    const check = async (
      name: DarkPoolLibraryName,
      libraries: DarkPoolLibraries,
    ): Promise<string[]> => {
      const artifact = await artifacts.readArtifact(
        `${DARK_POOL_LIBRARIES[name]}:${name}`,
      );
      return libraryCodeProblems(
        name,
        await ethers.provider.getCode(f.libraries[name]),
        artifact.deployedBytecode,
        artifact.deployedLinkReferences,
        libraries,
      );
    };
    for (const name of Object.keys(DARK_POOL_LIBRARIES)) {
      expect(
        await check(name as DarkPoolLibraryName, f.libraries),
        name,
      ).to.deep.equal([]);
    }

    const otherHash = ethers.Wallet.createRandom().address;
    const adminWrongLink = await check("DarkPoolAdmin", {
      ...f.libraries,
      Poseidon2: otherHash,
    });
    expect(adminWrongLink).to.have.length(1);
    expect(adminWrongLink[0]).to.match(
      /^DarkPoolAdmin at 0x[0-9a-fA-F]{40} runs code 0x/,
    );

    const elsewhere = await check("DarkPoolAdmin", {
      ...f.libraries,
      DarkPoolAdmin: f.libraries.Poseidon2,
    });
    expect(elsewhere).to.have.length(1);
    expect(elsewhere[0]).to.match(/^DarkPoolAdmin at /);
  });

  it("the library code check covers DarkPoolModules, whose link to Poseidon2 hashes every module output", async function () {
    const f = await loadFixture(deployLinkedPool);
    const artifact = await artifacts.readArtifact(
      `${DARK_POOL_LIBRARIES.DarkPoolModules}:DarkPoolModules`,
    );
    const problems = libraryCodeProblems(
      "DarkPoolModules",
      await ethers.provider.getCode(f.libraries.DarkPoolModules),
      artifact.deployedBytecode,
      artifact.deployedLinkReferences,
      { ...f.libraries, Poseidon2: ethers.Wallet.createRandom().address },
    );
    expect(problems).to.have.length(1);
    expect(problems[0]).to.match(/^DarkPoolModules at 0x[0-9a-fA-F]{40} runs/);
  });

  it("a pool linked to a codeless DarkPoolAdmin cannot even initialize", async function () {
    // The library call reverts empty and the proxy constructor reports that as FailedCall().
    expect(
      await revertData(
        deployPool({ DarkPoolAdmin: ethers.Wallet.createRandom().address }),
      ),
    ).to.equal(ethers.id("FailedCall()").slice(0, 10));
  });

  it("module administration packs every field into the pool's settlement slot and logs from the pool", async function () {
    const f = await loadFixture(deployLinkedPool);
    const controller = await (
      await ethers.getContractFactory("SettlementControllerHarness")
    ).deploy(f.poolAddr);
    const controllerAddr = await controller.getAddress();
    const slot = mappingSlot("address", controllerAddr, SETTLEMENT);
    const packed = (
      verifier: string,
      maxPast: bigint,
      maxFuture: bigint,
      active: boolean,
    ): bigint =>
      BigInt(verifier) |
      (3n << 160n) |
      (5n << 168n) |
      (7n << 176n) |
      (maxPast << 184n) |
      (maxFuture << 216n) |
      ((active ? 1n : 0n) << 248n);

    const register = await mined(
      f.darkPool
        .connect(f.upgrader)
        .registerSettlementModule(
          controllerAddr,
          f.stubAddr,
          3,
          5,
          7,
          0x11223344n,
          NO_BOUND,
        ),
    );
    logsOnlyFromPool(register, f.poolAddr, f.libraries);
    expect(await word(f.poolAddr, slot)).to.equal(
      packed(f.stubAddr, 0x11223344n, NO_BOUND, true),
    );

    logsOnlyFromPool(
      await mined(f.darkPool.connect(f.pauser).disableModule(controllerAddr)),
      f.poolAddr,
      f.libraries,
    );
    expect(await word(f.poolAddr, slot)).to.equal(
      packed(f.stubAddr, 0x11223344n, NO_BOUND, false),
    );

    logsOnlyFromPool(
      await mined(f.darkPool.connect(f.upgrader).enableModule(controllerAddr)),
      f.poolAddr,
      f.libraries,
    );
    const other = await (
      await (await ethers.getContractFactory("StubVerifier")).deploy()
    ).getAddress();
    logsOnlyFromPool(
      await mined(
        f.darkPool.connect(f.upgrader).setModuleVerifier(controllerAddr, other),
      ),
      f.poolAddr,
      f.libraries,
    );
    expect(await word(f.poolAddr, slot)).to.equal(
      packed(other, 0x11223344n, NO_BOUND, true),
    );
    for (const lib of Object.values(f.libraries)) {
      expect(await word(lib, slot), lib).to.equal(0n);
    }
  });

  it("compliance rotation writes the pool's namespace and logs from the pool", async function () {
    const f = await loadFixture(deployLinkedPool);
    expect(await word(f.poolAddr, COMPLIANCE + 2n)).to.equal(1n);

    const [nx, ny] = KEY_5G;
    logsOnlyFromPool(
      await mined(
        f.darkPool
          .connect(f.upgrader)
          .rotateComplianceKey(nx, ny, keyProof(KEY_5G)),
      ),
      f.poolAddr,
      f.libraries,
    );
    expect(await word(f.poolAddr, COMPLIANCE)).to.equal(nx);
    expect(await word(f.poolAddr, COMPLIANCE + 1n)).to.equal(ny);
    expect(await word(f.poolAddr, COMPLIANCE + 2n)).to.equal(2n);
  });

  for (const name of ["DarkPoolAdmin", "DarkPoolModules"] as const)
    it(`${name} refuses to be called directly`, async function () {
      const f = await loadFixture(deployLinkedPool);
      const fqn = `${DARK_POOL_LIBRARIES[name]}:${name}`;
      const info = await artifacts.getBuildInfo(fqn);
      if (info === undefined) throw new Error(`no build info for ${fqn}`);
      const ids = (
        info.output.contracts[DARK_POOL_LIBRARIES[name]][name].evm as {
          methodIdentifiers: Record<string, string>;
        }
      ).methodIdentifiers;
      const administer = Object.keys(ids).filter((s) =>
        s.startsWith("administer("),
      );
      expect(administer, Object.keys(ids).join()).to.have.length(1);
      const code = await ethers.provider.getCode(f.libraries[name]);
      expect(code).to.include(ids[administer[0]]);
      const pool = f.darkPool.interface;
      const coder = AbiCoder.defaultAbiCoder();
      const stranger = ethers.Wallet.createRandom().address;
      const args =
        name === "DarkPoolAdmin"
          ? coder.encode(
              [
                "bytes",
                ...Array<string>(6).fill("uint256"),
                "uint64",
                "uint64",
              ],
              [
                pool.encodeFunctionData("setAssetPolicy", [ethers.ZeroAddress]),
                1,
                2,
                3,
                4,
                5,
                6,
                0,
                0,
              ],
            )
          : coder.encode(
              ["uint256", "uint256", "bytes"],
              [1, 2, pool.encodeFunctionData("disableModule", [stranger])],
            );
      const data = "0x" + ids[administer[0]] + args.slice(2);
      const copy = ethers.Wallet.createRandom().address;
      await ethers.provider.send("hardhat_setCode", [copy, code]);
      const reached = f.user.sendTransaction({
        to: copy,
        data,
        gasLimit: 1_000_000,
      });
      if (name === "DarkPoolAdmin")
        await expect(reached)
          .to.emit(f.darkPool.attach(copy), "AssetPolicyUpdated")
          .withArgs(ethers.ZeroAddress, ethers.ZeroAddress);
      else
        await expect(reached)
          .to.be.revertedWithCustomError(f.darkPool, "UnknownModule")
          .withArgs(stranger);
      await expect(
        f.user.sendTransaction({
          to: f.libraries[name],
          data,
          gasLimit: 1_000_000,
        }),
      ).to.be.revertedWithoutReason();
    });

  it("initialize wires each circuit, then seeds key version 1, the genesis leaf and its root, in order, from the pool", async function () {
    const [admin, pauser, upgrader, , hardPauser] = await ethers.getSigners();
    const poseidon = await (
      await ethers.getContractFactory("Poseidon2")
    ).deploy();
    const libraries = await deployDarkPoolLibraries(
      await poseidon.getAddress(),
    );
    const stubFactory = await ethers.getContractFactory("StubVerifier");
    const verifiers: string[] = [];
    for (let i = 0; i < 6; i++) {
      verifiers.push(await (await stubFactory.deploy()).getAddress());
    }
    const keystore = await stubKeystore(verifiers[0]);
    const proxy = await upgrades.deployProxy(
      await ethers.getContractFactory("DarkPool", { libraries }),
      [
        [
          ...verifiers,
          keystore,
          COMPLIANCE_PK[0],
          COMPLIANCE_PK[1],
          0,
          admin.address,
          pauser.address,
          upgrader.address,
          upgrader.address,
          hardPauser.address,
          ...(await keyGate(COMPLIANCE_PK)),
        ],
      ],
      {
        kind: "uups",
        initializer: "initialize",
        unsafeAllow: ["external-library-linking"],
      },
    );
    const pool = proxy as unknown as DarkPool;
    const poolAddr = await pool.getAddress();
    const receipt = await proxy.deploymentTransaction()!.wait();
    if (receipt === null) throw new Error("transaction was not mined");
    logsOnlyFromPool(receipt, poolAddr, libraries);

    const events = receipt.logs
      .map((l) => pool.interface.parseLog(l))
      .filter((e) => e !== null);
    const firstWiring = events.findIndex((e) => e.name === "VerifierUpdated");
    expect(events.slice(firstWiring).map((e) => e.name)).to.deep.equal([
      ...Array<string>(6).fill("VerifierUpdated"),
      "ComplianceKeyVerifierSet",
      "ComplianceKeyRotated",
      "CheckpointSaved",
      "GenesisSeeded",
      "Initialized",
    ]);
    for (let i = 0; i < 6; i++) {
      const e = events[firstWiring + i];
      expect([e.args[0], e.args[1], e.args[2]]).to.deep.equal([
        BigInt(i),
        ethers.ZeroAddress,
        verifiers[i],
      ]);
      expect(await pool.verifier(i)).to.equal(verifiers[i]);
    }
    const rotated = events[firstWiring + 7];
    expect([...rotated.args]).to.deep.equal([
      0n,
      1n,
      COMPLIANCE_PK[0],
      COMPLIANCE_PK[1],
    ]);
    const saved = events[firstWiring + 8];
    const seeded = events[firstWiring + 9];
    expect(saved.args[0]).to.equal(await pool.getCurrentRoot());
    expect(saved.args[1]).to.equal(1n);
    expect(seeded.args[0]).to.equal(
      (await ethers.provider.getNetwork()).chainId,
    );
    // A one-leaf lean tree's root is the leaf itself.
    expect(seeded.args[1]).to.equal(saved.args[0]);
    expect(await pool.getNextLeafIndex()).to.equal(1n);
  });

  it("hard-pause bookkeeping, its lift and the kernel freeze write the pool's exit namespace and log from the pool", async function () {
    const f = await loadFixture(deployLinkedPool);
    const exitWord = async (offset: bigint): Promise<bigint> =>
      word(f.poolAddr, EXIT + offset);
    const sunset = (await poolGuards(f.darkPool).exitState()).kernelSunsetAt;
    const slot0 = (until: bigint, next: bigint, epoch: bigint): bigint =>
      until | (next << 64n) | (epoch << 128n) | (sunset << 192n);

    const paused = await mined(f.darkPool.connect(f.hardPauser).hardPause());
    logsOnlyFromPool(paused, f.poolAddr, f.libraries);
    const t1 = BigInt(
      (await ethers.provider.getBlock(paused.blockNumber))!.timestamp,
    );
    expect(await exitWord(0n)).to.equal(
      slot0(t1 + 72n * HOUR, t1 + 144n * HOUR, 1n),
    );
    // softPauseLapses (byte 1) set: the pool was not paused when the hard pause began.
    expect(await exitWord(1n)).to.equal(1n << 8n);

    const lifted = await mined(
      f.darkPool.connect(f.hardPauser).liftHardPause(),
    );
    logsOnlyFromPool(lifted, f.poolAddr, f.libraries);
    const t2 = BigInt(
      (await ethers.provider.getBlock(lifted.blockNumber))!.timestamp,
    );
    expect(await exitWord(0n)).to.equal(slot0(t2, t2 + 72n * HOUR, 1n));

    await time.increaseTo(sunset);
    logsOnlyFromPool(
      await mined(f.darkPool.connect(f.admin).freezeKernel()),
      f.poolAddr,
      f.libraries,
    );
    expect(await exitWord(1n)).to.equal((1n << 8n) | 1n);
    for (const lib of Object.values(f.libraries)) {
      for (const offset of [0n, 1n]) {
        expect(await word(lib, EXIT + offset), lib).to.equal(0n);
      }
    }
  });

  it("the hatch meter records each asset's flow in the pool's exit namespace and refuses past the cap from the pool", async function () {
    const { darkPool, token, keystore, admin, pauser, user } =
      await loadFixture(deployStubbedPool);
    const poolAddr = await darkPool.getAddress();
    const tokenAddr = await token.getAddress();
    const chainId = (await ethers.provider.getNetwork()).chainId;
    await mined(
      darkPool
        .connect(admin)
        .deposit(
          "0x",
          await depositStatement(darkPool, tokenAddr, 1000n),
          OPEN_CONTEXT,
        ),
    );
    await mined(darkPool.connect(pauser).pause());

    const withdrawal = async (value: bigint) =>
      spendStatement(
        CIRCUIT.WITHDRAW,
        await currentSpendWords(darkPool, keystore),
        {
          recipient: user.address,
          value,
          asset: assetId(tokenAddr, chainId),
          intent: ethers.ZeroHash,
        },
      );
    const out = await mined(
      darkPool
        .connect(admin)
        .withdraw("0x", await withdrawal(40n), OPEN_CONTEXT, ethers.ZeroHash),
    );
    const window =
      BigInt((await ethers.provider.getBlock(out.blockNumber))!.timestamp) /
      HOUR;
    const flow = BigInt(mappingSlot("address", tokenAddr, EXIT + 2n));
    expect(await word(poolAddr, flow)).to.equal(1000n);
    expect(await word(poolAddr, flow + 1n)).to.equal(40n);
    // epoch 1 (the soft pause above) in the low 64 bits, the window above it.
    expect(await word(poolAddr, flow + 2n)).to.equal(1n | (window << 64n));
    expect(await poolGuards(darkPool).hatchRemaining(tokenAddr)).to.equal(60n);

    await expect(
      darkPool
        .connect(admin)
        .withdraw("0x", await withdrawal(61n), OPEN_CONTEXT, ethers.ZeroHash),
    )
      .to.be.revertedWithCustomError(darkPool, "HatchOutflowCapped")
      .withArgs(tokenAddr, 60n, (window + 1n) * HOUR);
  });
});
