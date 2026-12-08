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
import { KEYSTORE_WINDOW } from "./statement";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";

export const NO_BOUND = 2n ** 32n - 1n;
export const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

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
        ...Array<string>(6).fill(stubAddr),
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
