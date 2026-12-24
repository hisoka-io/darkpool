import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type {
  HowlPaymentAdapter,
  NoxEntryPoint,
  NoxRewardPool,
} from "../../typechain-types";

export interface NoxPaymentStack {
  readonly rewardPool: NoxRewardPool;
  readonly entryPoint: NoxEntryPoint;
  readonly adapter: HowlPaymentAdapter;
}

/** The reward pool, EntryPoint and Howl payment adapter over `pool`, taking fees in `feeAsset`; `admin` holds every
 *  reward pool role. */
export async function deployNoxPaymentStack(args: {
  pool: string;
  feeAsset: string;
  registry: string;
  admin: HardhatEthersSigner;
}): Promise<NoxPaymentStack> {
  const admin = args.admin.address;
  const rewardPool = (await upgrades.deployProxy(
    await ethers.getContractFactory("NoxRewardPool", args.admin),
    [[0, admin, args.registry, admin, admin, admin]],
    { kind: "uups" },
  )) as unknown as NoxRewardPool;
  await rewardPool.waitForDeployment();
  await (await rewardPool.setAssetStatus(args.feeAsset, true)).wait();
  await (await rewardPool.classifyAsset(args.feeAsset)).wait();
  const sandbox = await (
    await ethers.getContractFactory("NoxExecutionSandbox", args.admin)
  ).deploy();
  await sandbox.waitForDeployment();
  const entryPoint = (await (
    await ethers.getContractFactory("NoxEntryPoint", args.admin)
  ).deploy(
    await rewardPool.getAddress(),
    await sandbox.getAddress(),
  )) as unknown as NoxEntryPoint;
  await entryPoint.waitForDeployment();
  await (
    await rewardPool.grantRole(
      await rewardPool.ENTRYPOINT_ROLE(),
      await entryPoint.getAddress(),
    )
  ).wait();
  const adapter = (await (
    await ethers.getContractFactory("HowlPaymentAdapter", args.admin)
  ).deploy(
    args.pool,
    await entryPoint.getAddress(),
  )) as unknown as HowlPaymentAdapter;
  await adapter.waitForDeployment();
  return { rewardPool, entryPoint, adapter };
}

/** One call frame of a mined transaction: the opcode that opened it, the gas it was given and the gas it used. */
export interface GasFrame {
  readonly op: string;
  readonly gasIn: bigint;
  readonly gasUsed: bigint;
  readonly calls: readonly GasFrame[];
}

interface OpenFrame {
  op: string;
  gasIn: bigint;
  gasLeft: bigint;
  calls: GasFrame[];
}

/**
 * The call tree of a mined transaction from the node's default opcode trace, which the in-process chain and anvil both
 * serve. A frame's gas is what it was given at its first step less what its last step left; a call that runs no code
 * (a precompile, an account without code) opens no frame.
 */
export async function gasFrames(hash: string): Promise<GasFrame> {
  const trace = (await ethers.provider.send("debug_traceTransaction", [
    hash,
    { disableStorage: true, disableMemory: true, disableStack: true },
  ])) as {
    structLogs?: { op: string; gas: number; gasCost: number; depth: number }[];
  };
  const steps = trace.structLogs;
  if (!Array.isArray(steps) || steps.length === 0)
    throw new Error(`transaction ${hash} has no opcode trace`);
  const base = steps[0].depth;
  const open: OpenFrame[] = [];
  const close = (): GasFrame => {
    const f = open.pop();
    if (f === undefined) throw new Error("the opcode trace closes no frame");
    const done = {
      op: f.op,
      gasIn: f.gasIn,
      gasUsed: f.gasIn - f.gasLeft,
      calls: f.calls,
    };
    open[open.length - 1]?.calls.push(done);
    return done;
  };
  let root: GasFrame | undefined;
  for (const [i, step] of steps.entries()) {
    const depth = step.depth - base + 1;
    while (open.length > depth) root = close();
    if (open.length < depth)
      open.push({
        op: i === 0 ? "TX" : steps[i - 1].op,
        gasIn: BigInt(step.gas),
        gasLeft: 0n,
        calls: [],
      });
    open[open.length - 1].gasLeft = BigInt(step.gas) - BigInt(step.gasCost);
  }
  while (open.length > 0) root = close();
  if (root === undefined) throw new Error("the opcode trace holds no frame");
  return root;
}

/** The one CALL frame under `root` that was given exactly `gasIn`. */
export function frameGiven(root: GasFrame, gasIn: bigint): GasFrame {
  const found: GasFrame[] = [];
  const pending = [root];
  for (let f = pending.pop(); f !== undefined; f = pending.pop()) {
    if (f.op === "CALL" && f.gasIn === gasIn) found.push(f);
    pending.push(...f.calls);
  }
  if (found.length !== 1)
    throw new Error(
      `expected one call given ${gasIn} gas, found ${found.length}`,
    );
  return found[0];
}

/** The frames `frame` opened with a plain CALL, in order. */
export function callsOf(frame: GasFrame): GasFrame[] {
  return frame.calls.filter((c) => c.op === "CALL");
}
