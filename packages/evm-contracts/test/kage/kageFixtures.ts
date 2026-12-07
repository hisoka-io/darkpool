import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { KageRegistry, MockERC20 } from "../../typechain-types";

// The staking token is USDC-shaped (6 decimals): amounts are base units, never 18-decimal literals.
export const STAKE_DECIMALS = 6;
export const MIN_STAKE_FLOOR = ethers.parseUnits("1000", STAKE_DECIMALS);
export const MIN_STAKE = ethers.parseUnits("10000", STAKE_DECIMALS);
export const EXIT_DELAY = 7n * 24n * 3600n;

// Fixed test-only hot keys, so a failing run reproduces byte for byte.
export const HOT_KEY = new ethers.Wallet(ethers.id("kage-test-solver-hot-key"));
export const ROTATED_KEY = new ethers.Wallet(
  ethers.id("kage-test-solver-rotated-key"),
);

export interface KageRegistryDeployment {
  registry: KageRegistry;
  stakeToken: MockERC20;
  admin: HardhatEthersSigner;
  slasher: HardhatEthersSigner;
  config: HardhatEthersSigner;
  upgrader: HardhatEthersSigner;
  solverOwner: HardhatEthersSigner;
  stranger: HardhatEthersSigner;
}

export async function deployKageRegistry(
  stakingToken?: string,
): Promise<KageRegistryDeployment> {
  const signers = await ethers.getSigners();
  const [admin, , upgrader, , slasher, config, solverOwner, stranger] = signers;
  const stakeToken = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("USD Coin", "USDC", STAKE_DECIMALS)) as unknown as MockERC20;
  const registry = (await upgrades.deployProxy(
    await ethers.getContractFactory("KageRegistry"),
    [
      [
        0,
        admin.address,
        stakingToken ?? (await stakeToken.getAddress()),
        MIN_STAKE,
        MIN_STAKE_FLOOR,
        EXIT_DELAY,
        slasher.address,
        config.address,
        upgrader.address,
      ],
    ],
    { kind: "uups", initializer: "initialize" },
  )) as unknown as KageRegistry;
  return {
    registry,
    stakeToken,
    admin,
    slasher,
    config,
    upgrader,
    solverOwner,
    stranger,
  };
}

/** Mints `amount` to `owner`, approves exactly that, and registers a solver settling through `signer`. */
export async function registerSolver(
  registry: KageRegistry,
  token: MockERC20,
  owner: HardhatEthersSigner,
  signer: string,
  amount: bigint = MIN_STAKE,
): Promise<bigint> {
  await token.mint(owner.address, amount);
  await token.connect(owner).approve(await registry.getAddress(), amount);
  const id = await registry.connect(owner).register.staticCall(signer, amount);
  await registry.connect(owner).register(signer, amount);
  return id;
}
