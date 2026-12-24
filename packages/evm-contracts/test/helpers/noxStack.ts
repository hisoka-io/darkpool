import { ethers, upgrades } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { HowlPaymentSource } from "@hisoka/adaptors";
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

const QUOTE_TYPES = {
  ExecutionQuote: [
    { name: "quoteVersion", type: "uint8" },
    { name: "chainId", type: "uint256" },
    { name: "entryPoint", type: "address" },
    { name: "exitAddress", type: "address" },
    { name: "clientIntentId", type: "bytes32" },
    { name: "paymentAdapter", type: "address" },
    { name: "paymentId", type: "bytes32" },
    { name: "feeAsset", type: "address" },
    { name: "exitFee", type: "uint256" },
    { name: "networkFee", type: "uint256" },
    { name: "paymentGasLimit", type: "uint256" },
    { name: "actionTarget", type: "address" },
    { name: "actionCalldataHash", type: "bytes32" },
    { name: "actionGasLimit", type: "uint256" },
    { name: "trackedAssetsHash", type: "bytes32" },
    { name: "maximumTransactionGas", type: "uint256" },
    { name: "maximumFeePerGas", type: "uint256" },
    { name: "returnDataLimit", type: "uint256" },
    { name: "validAfterUnix", type: "uint64" },
    { name: "validUntilUnix", type: "uint64" },
    { name: "quoteNonce", type: "uint256" },
  ],
};

/** The quote an exit signs for one paid execution, open for ten minutes from the latest block. */
export async function openQuote(args: {
  readonly entryPoint: NoxEntryPoint;
  readonly chainId: bigint;
  readonly exit: string;
  readonly intentId: string;
  readonly nonce: bigint;
  readonly payment: Pick<
    HowlPaymentSource,
    "adapter" | "feeAsset" | "gasLimit" | "paymentId"
  >;
  readonly action: {
    readonly target: string;
    readonly data: Uint8Array;
    readonly gasLimit: bigint;
  };
  readonly exitFee: bigint;
  readonly networkFee: bigint;
}) {
  const { action, payment } = args;
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new Error("no latest block");
  return {
    quoteVersion: 1,
    chainId: args.chainId,
    entryPoint: await args.entryPoint.getAddress(),
    exitAddress: args.exit,
    clientIntentId: args.intentId,
    paymentAdapter: payment.adapter,
    paymentId: ethers.hexlify(payment.paymentId),
    feeAsset: payment.feeAsset,
    exitFee: args.exitFee,
    networkFee: args.networkFee,
    paymentGasLimit: payment.gasLimit,
    actionTarget: action.target,
    actionCalldataHash: ethers.keccak256(action.data),
    actionGasLimit: action.gasLimit,
    trackedAssetsHash: ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(["address[]"], [[]]),
    ),
    maximumTransactionGas: payment.gasLimit + action.gasLimit + 600_000n,
    maximumFeePerGas: ethers.parseUnits("100", "gwei"),
    returnDataLimit: 256n,
    validAfterUnix: BigInt(block.timestamp) - 1n,
    validUntilUnix: BigInt(block.timestamp) + 600n,
    quoteNonce: args.nonce,
  };
}

/** An exit's signature over `quote`, as `NoxEntryPoint` checks it. */
export const signQuote = (
  exit: HardhatEthersSigner,
  quote: Awaited<ReturnType<typeof openQuote>>,
): Promise<string> =>
  exit.signTypedData(
    {
      name: "NoxEntryPoint",
      version: "1",
      chainId: quote.chainId,
      verifyingContract: quote.entryPoint,
    },
    QUOTE_TYPES,
    quote,
  );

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
