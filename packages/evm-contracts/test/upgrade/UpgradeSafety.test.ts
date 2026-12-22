import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { AbiCoder, keccak256, toBeHex, toUtf8Bytes } from "ethers";
import type {
  DarkPool,
  DarkPool__factory,
  DarkPoolV2Mock__factory,
} from "../../typechain-types";
import { KEYSTORE_WINDOW } from "../helpers/statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { KEY_7G, b32, proofOf } from "../kage/pairFixtures";

const abi = AbiCoder.defaultAbiCoder();

function erc7201(id: string): string {
  const inner = BigInt(keccak256(toUtf8Bytes(id)));
  const mask = (1n << 256n) - 1n - 0xffn;
  const slot = BigInt(keccak256(abi.encode(["uint256"], [inner - 1n]))) & mask;
  return toBeHex(slot, 32);
}

const UUPS_OPTS = {
  kind: "uups" as const,
  unsafeAllow: ["external-library-linking" as const],
};

async function deployDistinctRoles() {
  const [admin, pauser, upgrader, outsider, hardPauser] =
    await ethers.getSigners();

  const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
  await pos.waitForDeployment();
  const libraries = await deployDarkPoolLibraries(await pos.getAddress());

  const DarkPoolFactory = (await ethers.getContractFactory("DarkPool", {
    libraries,
  })) as unknown as DarkPool__factory;

  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  await stub.waitForDeployment();
  const stubAddr = await stub.getAddress();
  const verifierAddrs = Array.from({ length: 5 }, () => stubAddr);
  const params: DarkPool.InitParamsStruct = {
    depositVerifier: verifierAddrs[0],
    withdrawVerifier: verifierAddrs[1],
    transferVerifier: verifierAddrs[2],
    joinVerifier: verifierAddrs[3],
    splitVerifier: verifierAddrs[4],
    postingVerifier: verifierAddrs[4],
    keystore: await (
      await (
        await ethers.getContractFactory("Keystore")
      ).deploy(stubAddr, stubAddr, KEYSTORE_WINDOW)
    ).getAddress(),
    compliancePkX: KEY_7G[0],
    compliancePkY: KEY_7G[1],
    initialAdminDelay: 0,
    initialAdmin: admin.address,
    pauser: pauser.address,
    upgrader: upgrader.address,
    verifierRegistry: upgrader.address,
    hardPauser: hardPauser.address,
    complianceKeyVerifier: await (
      await (await ethers.getContractFactory("StatementHashVerifier")).deploy()
    ).getAddress(),
    complianceKeyProof: proofOf([b32(KEY_7G[0]), b32(KEY_7G[1])]),
  };

  const proxy = (await upgrades.deployProxy(DarkPoolFactory, [params], {
    ...UUPS_OPTS,
    initializer: "initialize",
  })) as unknown as DarkPool;
  await proxy.waitForDeployment();
  const proxyAddr = await proxy.getAddress();

  const V2Factory = (await ethers.getContractFactory("DarkPoolV2Mock", {
    libraries,
  })) as unknown as DarkPoolV2Mock__factory;

  return {
    proxy,
    proxyAddr,
    DarkPoolFactory,
    V2Factory,
    params,
    admin,
    pauser,
    upgrader,
    outsider,
  };
}

describe("UUPS upgrade-safety (CI-7)", function () {
  it("reverts UUPSUnauthorizedCallContext on upgradeToAndCall against the raw impl", async function () {
    const { proxyAddr, DarkPoolFactory, upgrader } =
      await deployDistinctRoles();
    const implAddr = await upgrades.erc1967.getImplementationAddress(proxyAddr);
    const impl = DarkPoolFactory.attach(implAddr) as unknown as DarkPool;

    // onlyProxy runs before access control: a delegate-less call on the logic contract must revert.
    await expect(
      impl.connect(upgrader).upgradeToAndCall(implAddr, "0x"),
    ).to.be.revertedWithCustomError(impl, "UUPSUnauthorizedCallContext");
  });

  it("reverts AccessControlUnauthorizedAccount for an EOA upgrade and only UPGRADER succeeds", async function () {
    const { proxy, proxyAddr, V2Factory, upgrader, outsider } =
      await deployDistinctRoles();

    const v2impl = await V2Factory.deploy();
    await v2impl.waitForDeployment();
    const v2implAddr = await v2impl.getAddress();

    await expect(
      proxy.connect(outsider).upgradeToAndCall(v2implAddr, "0x"),
    ).to.be.revertedWithCustomError(proxy, "AccessControlUnauthorizedAccount");

    await proxy.connect(upgrader).upgradeToAndCall(v2implAddr, "0x");

    const upgraded = V2Factory.attach(proxyAddr) as unknown as DarkPool & {
      version(): Promise<bigint>;
    };
    expect(await upgraded.version()).to.equal(2n);
  });

  it("locks the impl via _disableInitializers: direct initialize reverts and _initialized == uint64.max", async function () {
    const { proxyAddr, DarkPoolFactory, params } = await deployDistinctRoles();
    const implAddr = await upgrades.erc1967.getImplementationAddress(proxyAddr);
    const impl = DarkPoolFactory.attach(implAddr) as unknown as DarkPool;

    await expect(impl.initialize(params)).to.be.revertedWithCustomError(
      impl,
      "InvalidInitialization",
    );

    const initSlot = erc7201("openzeppelin.storage.Initializable");
    const raw = BigInt(await ethers.provider.getStorage(implAddr, initSlot));
    const initialized = raw & ((1n << 64n) - 1n);
    expect(initialized).to.equal((1n << 64n) - 1n);
  });

  it("rejects a second initialize on the proxy", async function () {
    const { proxy, params } = await deployDistinctRoles();
    await expect(proxy.initialize(params)).to.be.revertedWithCustomError(
      proxy,
      "InvalidInitialization",
    );
  });

  it("reverts ERC1967InvalidImplementation when upgrading to a non-UUPS target", async function () {
    const { proxy, upgrader } = await deployDistinctRoles();

    const notUUPS = await (
      await ethers.getContractFactory("NotUUPSMock")
    ).deploy();
    await notUUPS.waitForDeployment();

    // proxiableUUID cross-check in _upgradeToAndCallUUPS rejects a target that is not itself upgradeable.
    await expect(
      proxy
        .connect(upgrader)
        .upgradeToAndCall(await notUUPS.getAddress(), "0x"),
    ).to.be.revertedWithCustomError(proxy, "ERC1967InvalidImplementation");
  });

  it("gates roles: guardian PAUSER can pause but cannot unpause or upgrade; admin can unpause", async function () {
    const { proxy, proxyAddr, admin, pauser } = await deployDistinctRoles();
    const implAddr = await upgrades.erc1967.getImplementationAddress(proxyAddr);

    await proxy.connect(pauser).pause();
    expect(await proxy.paused()).to.equal(true);

    await expect(proxy.connect(pauser).unpause()).to.be.revertedWithCustomError(
      proxy,
      "AccessControlUnauthorizedAccount",
    );

    await expect(
      proxy.connect(pauser).upgradeToAndCall(implAddr, "0x"),
    ).to.be.revertedWithCustomError(proxy, "AccessControlUnauthorizedAccount");

    await proxy.connect(admin).unpause();
    expect(await proxy.paused()).to.equal(false);
  });
});
