import { ethers } from "hardhat";
import type { BaseContract } from "ethers";
import {
  impersonateAccount,
  setBalance,
  stopImpersonatingAccount,
} from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  IPoolGuards__factory,
  type AssetEntryPolicy,
  type DarkPool,
  type IPoolGuards,
} from "../../typechain-types";

const UNLIMITED = (1n << 128n) - 1n;
const GAS_FUNDS = 10n ** 18n;
// AssetEntryPolicy.EntryMode
export const ENTRY_MODE = { allowlist: 0, denylist: 1 } as const;

/** The guard calls DarkPool serves through its fallback, on the same address and signer as `pool`. */
export function poolGuards(pool: BaseContract): IPoolGuards {
  return IPoolGuards__factory.connect(String(pool.target), pool.runner);
}

/**
 * Sets `asset`'s outflow limits past any balance a suite holds, as `governor` (the pool's UPGRADER_ROLE holder,
 * impersonated, so a Timelock works too): for suites whose subject is not the outflow ledger, which
 * test/behaviors/OutflowLimit.test.ts covers.
 */
export async function unlimitedOutflow(
  pool: BaseContract,
  asset: string,
  governor: string,
): Promise<void> {
  const local = (await ethers.getSigners()).some(
    (s) => s.address.toLowerCase() === governor.toLowerCase(),
  );
  if (!local) {
    await impersonateAccount(governor);
    if ((await ethers.provider.getBalance(governor)) < GAS_FUNDS)
      await setBalance(governor, GAS_FUNDS);
  }
  const signer = await ethers.getSigner(governor);
  await (
    await poolGuards(pool)
      .connect(signer)
      .setOutflowLimits(asset, UNLIMITED, UNLIMITED)
  ).wait();
  if (!local) await stopImpersonatingAccount(governor);
}

/**
 * Installs an AssetEntryPolicy on `pool` in `mode` with `assets` listed and uncapped. `governor` holds the pool's
 * UPGRADER_ROLE and becomes the policy's admin and guardian.
 */
export async function installEntryPolicy(
  pool: DarkPool,
  governor: HardhatEthersSigner,
  assets: readonly string[],
  mode: number = ENTRY_MODE.allowlist,
): Promise<AssetEntryPolicy> {
  const policy = (await (
    await ethers.getContractFactory("AssetEntryPolicy", governor)
  ).deploy(
    0,
    governor.address,
    governor.address,
    mode,
  )) as unknown as AssetEntryPolicy;
  for (const asset of assets) await (await policy.allowAsset(asset)).wait();
  await (
    await pool.connect(governor).setAssetPolicy(await policy.getAddress())
  ).wait();
  return policy;
}
