import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  DarkPool,
  Keystore,
  MockERC20,
  SettlementControllerHarness,
  StubVerifier,
} from "../../typechain-types";
import { COMPLIANCE_PK } from "./fixtures";
import { KEYSTORE_WINDOW, OPEN_CONTEXT, depositStatement } from "./statement";
import { KAGE_LEAF_A, KAGE_LEAF_B } from "../integration/kageGolden";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

export const NO_BOUND = 2n ** 32n - 1n;
export const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const OUTPUT_WORDS = 7;

export const b32 = (v: bigint): string =>
  ethers.zeroPadValue(ethers.toBeHex(v), 32);

export interface StubbedPool {
  darkPool: DarkPool;
  stub: StubVerifier;
  keystore: Keystore;
  token: MockERC20;
  admin: HardhatEthersSigner;
  pauser: HardhatEthersSigner;
  upgrader: HardhatEthersSigner;
  user: HardhatEthersSigner;
  hardPauser: HardhatEthersSigner;
}

/**
 * DarkPool with every circuit on an accept-all StubVerifier, a fresh Keystore (its two verifiers stubbed too) and the
 * three roles on distinct signers. `spendKeystore`, when given, is the keystore the pool reads instead of that one, and
 * `complianceKey` the key it initializes with.
 */
export async function deployStubbedPool(
  options: {
    spendKeystore?: string;
    complianceKey?: readonly [bigint, bigint];
  } = {},
): Promise<StubbedPool> {
  const [admin, pauser, upgrader, user, hardPauser] = await ethers.getSigners();
  const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
  const stub = (await (
    await ethers.getContractFactory("StubVerifier")
  ).deploy()) as unknown as StubVerifier;
  const stubAddr = await stub.getAddress();
  const keystore = (await (
    await ethers.getContractFactory("Keystore")
  ).deploy(stubAddr, stubAddr, KEYSTORE_WINDOW)) as unknown as Keystore;
  const Factory = await ethers.getContractFactory("DarkPool", {
    libraries: await deployDarkPoolLibraries(await pos.getAddress()),
  });
  const darkPool = (await upgrades.deployProxy(
    Factory,
    [
      [
        ...Array<string>(5).fill(stubAddr),
        options.spendKeystore ?? (await keystore.getAddress()),
        (options.complianceKey ?? COMPLIANCE_PK)[0],
        (options.complianceKey ?? COMPLIANCE_PK)[1],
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
  )) as unknown as DarkPool;
  const token = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Seed", "SEED", 18)) as unknown as MockERC20;
  await token.mint(admin.address, 10n ** 24n);
  await token.approve(await darkPool.getAddress(), ethers.MaxUint256);
  return {
    darkPool,
    stub,
    keystore,
    token,
    admin,
    pauser,
    upgrader,
    user,
    hardPauser,
  };
}

export async function deployController(
  darkPool: DarkPool,
): Promise<SettlementControllerHarness> {
  return (await (
    await ethers.getContractFactory("SettlementControllerHarness")
  ).deploy(
    await darkPool.getAddress(),
  )) as unknown as SettlementControllerHarness;
}

/** Inserts `leaf` through a stub-verified deposit, which is how a fixture reaches a pinned tree. */
export async function stubDeposit(
  darkPool: DarkPool,
  token: MockERC20,
  leafHex: string,
): Promise<void> {
  const pi = await depositStatement(
    darkPool,
    await token.getAddress(),
    1n,
    leafHex,
  );
  await darkPool.deposit("0x", pi, OPEN_CONTEXT);
  await darkPool.checkpoint();
}

export interface GoldenSettlement extends StubbedPool {
  controller: SettlementControllerHarness;
}

/**
 * The golden swap_settle proof was proven against [genesis(31337), leaf_A@1, leaf_B@2]; seeding those two leaves
 * makes its root known. The forwarding test controller is registered with the real KageVerifier and the Kage
 * layout (k=2, m=4, e=0) under a generic 5-minute floor; the production KageSettlement registers maxPast = 0,
 * which test/kage exercises.
 */
export async function deployGoldenSettlementFixture(): Promise<GoldenSettlement> {
  const pool = await deployStubbedPool();
  const kageVerifier = await (
    await ethers.getContractFactory(
      "contracts/verifiers/KageVerifier.sol:HonkVerifier",
    )
  ).deploy();
  const controller = await deployController(pool.darkPool);
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      await kageVerifier.getAddress(),
      2,
      4,
      0,
      300,
      NO_BOUND,
    );
  await stubDeposit(pool.darkPool, pool.token, KAGE_LEAF_A);
  await stubDeposit(pool.darkPool, pool.token, KAGE_LEAF_B);
  return { ...pool, controller };
}
