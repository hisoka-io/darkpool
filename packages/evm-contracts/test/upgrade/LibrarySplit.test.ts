import { expect } from "chai";
import { artifacts, ethers, upgrades } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { AbiCoder, keccak256, toBeHex, toUtf8Bytes } from "ethers";
import type { TransactionReceipt } from "ethers";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import type { DarkPool, MockERC20 } from "../../typechain-types";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import { revertData } from "../helpers/revertData";
import {
  DARK_POOL_LIBRARIES,
  darkPoolLinkProblems,
  deployDarkPoolLibraries,
  libraryCodeProblems,
  type DarkPoolLibraries,
  type DarkPoolLibraryName,
} from "../../scripts/darkpool-libraries";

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
const MEMOS = erc7201("hisoka.darkpool.memos");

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
        ...Array<string>(10).fill(stubAddr),
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        admin.address,
        pauser.address,
        upgrader.address,
        upgrader.address,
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
        ([src]) => src !== DARK_POOL_LIBRARIES.PublicMemoLib,
      ),
    );
    expect(darkPoolLinkProblems(code, dropped, f.libraries)).to.deep.equal([
      "does not link PublicMemoLib",
    ]);

    const unknown = {
      ...linkRefs,
      "contracts/libraries/Other.sol": { Other: [{ start: 0, length: 20 }] },
    };
    expect(darkPoolLinkProblems(code, unknown, f.libraries)).to.deep.equal([
      "links contracts/libraries/Other.sol:Other, which DARK_POOL_LIBRARIES does not name",
    ]);
  });

  it("each library runs its compiled code linked as deployed, and PublicMemoLib's Poseidon2 link is checked", async function () {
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
    const wrongLink = await check("PublicMemoLib", {
      ...f.libraries,
      Poseidon2: otherHash,
    });
    expect(wrongLink).to.have.length(1);
    expect(wrongLink[0]).to.match(
      /^PublicMemoLib at 0x[0-9a-fA-F]{40} runs code 0x/,
    );

    const elsewhere = await check("DarkPoolAdmin", {
      ...f.libraries,
      DarkPoolAdmin: f.libraries.PublicMemoLib,
    });
    expect(elsewhere).to.have.length(1);
    expect(elsewhere[0]).to.match(/^DarkPoolAdmin at /);
  });

  it("a pool linked to a codeless DarkPoolAdmin cannot even initialize", async function () {
    // The library call reverts empty and the proxy constructor reports that as FailedCall().
    expect(
      await revertData(
        deployPool({ DarkPoolAdmin: ethers.Wallet.createRandom().address }),
      ),
    ).to.equal(ethers.id("FailedCall()").slice(0, 10));
  });

  it("a pool linked to a codeless PublicMemoLib refuses publicTransfer and keeps the poster's tokens", async function () {
    const f = await deployPool({
      PublicMemoLib: ethers.Wallet.createRandom().address,
    });
    const before = await f.token.balanceOf(f.user.address);
    await expect(
      f.darkPool
        .connect(f.user)
        .publicTransfer(
          COMPLIANCE_PK[0],
          COMPLIANCE_PK[1],
          await f.token.getAddress(),
          1000n,
          0n,
          7n,
        ),
    ).to.be.revertedWithoutReason();
    expect(await f.token.balanceOf(f.user.address)).to.equal(before);
    expect(await f.token.balanceOf(f.poolAddr)).to.equal(0n);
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
      await mined(f.darkPool.connect(f.admin).enableModule(controllerAddr)),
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

  it("compliance rotation and public memos write the pool's namespaces and log from the pool", async function () {
    const f = await loadFixture(deployLinkedPool);
    expect(await word(f.poolAddr, COMPLIANCE + 2n)).to.equal(1n);

    const [nx, ny] = mulPointEscalar(Base8, 5n);
    logsOnlyFromPool(
      await mined(f.darkPool.connect(f.upgrader).rotateComplianceKey(nx, ny)),
      f.poolAddr,
      f.libraries,
    );
    expect(await word(f.poolAddr, COMPLIANCE)).to.equal(nx);
    expect(await word(f.poolAddr, COMPLIANCE + 1n)).to.equal(ny);
    expect(await word(f.poolAddr, COMPLIANCE + 2n)).to.equal(2n);

    const post = await mined(
      f.darkPool
        .connect(f.user)
        .publicTransfer(
          COMPLIANCE_PK[0],
          COMPLIANCE_PK[1],
          await f.token.getAddress(),
          1000n,
          0n,
          7n,
        ),
    );
    const memoId = f.darkPool.interface.parseLog(
      post.logs.find(
        (l) =>
          l.topics[0] ===
          f.darkPool.interface.getEvent("NewPublicMemo").topicHash,
      )!,
    )!.args.memoId as string;
    expect(
      await word(f.poolAddr, mappingSlot("bytes32", memoId, MEMOS)),
    ).to.equal(1n);
    expect(await f.token.balanceOf(f.poolAddr)).to.equal(1000n);
    for (const log of post.logs) {
      const lib = Object.values(f.libraries).map((a) => a.toLowerCase());
      expect(lib).to.not.include(log.address.toLowerCase());
    }
  });

  it("a split library refuses to be called directly", async function () {
    const f = await loadFixture(deployLinkedPool);
    const fqn = `${DARK_POOL_LIBRARIES.DarkPoolAdmin}:DarkPoolAdmin`;
    const info = await artifacts.getBuildInfo(fqn);
    if (info === undefined) throw new Error(`no build info for ${fqn}`);
    const ids = (
      info.output.contracts[DARK_POOL_LIBRARIES.DarkPoolAdmin].DarkPoolAdmin
        .evm as { methodIdentifiers: Record<string, string> }
    ).methodIdentifiers;
    const selector =
      ids["enableModule(DarkPool.SettlementStorage storage,address)"];
    expect(selector, JSON.stringify(ids)).to.match(/^[0-9a-f]{8}$/);
    await expect(
      f.user.sendTransaction({
        to: f.libraries.DarkPoolAdmin,
        data:
          "0x" +
          selector +
          abi
            .encode(["uint256", "address"], [SETTLEMENT, f.user.address])
            .slice(2),
      }),
    ).to.be.revertedWithoutReason();
  });
});
