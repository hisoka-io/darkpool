import { ethers } from "hardhat";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  HowlShareVault,
  HowlShareVault__factory,
  MockERC20,
  MockERC20__factory,
  MockYieldVenue,
  MockYieldVenue__factory,
} from "../../../typechain-types";

export const UNIT = 10n ** 18n;
export const DEFAULT_FEE_BPS = 1_000;
export const DEFAULT_BUFFER_BPS = 1_000;

export interface VaultOptions {
  readonly token: MockERC20;
  readonly owner: HardhatEthersSigner;
  readonly feeRecipient: string;
  readonly seed: bigint;
  readonly feeBps?: number;
  readonly bufferBps?: number;
  readonly venue?: MockYieldVenue;
}

/** The vault pulls its seed in the constructor, so the deployer approves the address it is about to create. */
export async function deployShareVault(
  opts: VaultOptions,
): Promise<{ vault: HowlShareVault; venue: MockYieldVenue }> {
  const venue =
    opts.venue ??
    (await (
      (await ethers.getContractFactory(
        "MockYieldVenue",
      )) as unknown as MockYieldVenue__factory
    )
      .connect(opts.owner)
      .deploy(await opts.token.getAddress()));
  await opts.token.mint(opts.owner.address, opts.seed);
  const nonce = await opts.owner.getNonce();
  const predicted = ethers.getCreateAddress({
    from: opts.owner.address,
    nonce: nonce + 1,
  });
  await opts.token.connect(opts.owner).approve(predicted, opts.seed);
  const vault = await (
    (await ethers.getContractFactory(
      "HowlShareVault",
    )) as unknown as HowlShareVault__factory
  )
    .connect(opts.owner)
    .deploy(
      await opts.token.getAddress(),
      await venue.getAddress(),
      "Howl Share Mock",
      "hMCK",
      opts.owner.address,
      opts.feeRecipient,
      opts.feeBps ?? DEFAULT_FEE_BPS,
      opts.bufferBps ?? DEFAULT_BUFFER_BPS,
      opts.seed,
    );
  if ((await vault.getAddress()) !== predicted) {
    throw new Error(
      `vault deployed at ${await vault.getAddress()}, seed approval went to ${predicted}`,
    );
  }
  return { vault, venue };
}

export async function deployToken(): Promise<MockERC20> {
  return (
    (await ethers.getContractFactory(
      "MockERC20",
    )) as unknown as MockERC20__factory
  ).deploy("Mock", "MCK", 18);
}
