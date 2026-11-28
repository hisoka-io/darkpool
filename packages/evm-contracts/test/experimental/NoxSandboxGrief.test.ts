import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { minedReceipt } from "./receipts";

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

const STARVATION_TRACKED_ASSETS = 16;
const STARVATION_GAS_FROM = 900_000n;
const STARVATION_GAS_TO = 2_000_000n;
const STARVATION_GAS_STEP = 10_000n;

async function deployNoxFixture() {
  const [admin, exit, griefer] = await ethers.getSigners();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const token = await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Fee", "FEE", 18);
  const tokenAddress = await token.getAddress();
  const registry = await (
    await ethers.getContractFactory("MockNoxRegistry")
  ).deploy();
  const pool = await upgrades.deployProxy(
    await ethers.getContractFactory("NoxRewardPool"),
    [
      [
        0,
        admin.address,
        await registry.getAddress(),
        admin.address,
        admin.address,
        admin.address,
      ],
    ],
    { kind: "uups" },
  );
  await pool.setAssetStatus(tokenAddress, true);
  await pool.classifyAsset(tokenAddress);
  const sandbox = await (
    await ethers.getContractFactory("NoxExecutionSandbox")
  ).deploy();
  const entryPoint = await (
    await ethers.getContractFactory("NoxEntryPoint")
  ).deploy(await pool.getAddress(), await sandbox.getAddress());
  await pool.grantRole(
    await pool.ENTRYPOINT_ROLE(),
    await entryPoint.getAddress(),
  );
  const adapter = await (
    await ethers.getContractFactory("MockNoxPaymentAdapter")
  ).deploy(await entryPoint.getAddress(), tokenAddress);
  await token.mint(await adapter.getAddress(), ethers.parseEther("1000"));
  const target = await (
    await ethers.getContractFactory("NoxActionTarget")
  ).deploy();
  return {
    admin,
    exit,
    griefer,
    chainId,
    token,
    pool,
    entryPoint,
    adapter,
    target,
  };
}

type NoxFixture = Awaited<ReturnType<typeof deployNoxFixture>>;

interface QuoteShape {
  tag: string;
  actionData: string;
  trackedAssets: string[];
  paymentGasLimit: bigint;
  actionGasLimit: bigint;
  maximumTransactionGas: bigint;
}

async function signedQuote(f: NoxFixture, shape: QuoteShape) {
  const now = BigInt(await time.latest());
  const quote = {
    quoteVersion: 1,
    chainId: f.chainId,
    entryPoint: await f.entryPoint.getAddress(),
    exitAddress: f.exit.address,
    clientIntentId: ethers.id(`${shape.tag}-intent`),
    paymentAdapter: await f.adapter.getAddress(),
    paymentId: ethers.id(`${shape.tag}-payment`),
    feeAsset: await f.token.getAddress(),
    exitFee: ethers.parseEther("3"),
    networkFee: ethers.parseEther("1"),
    paymentGasLimit: shape.paymentGasLimit,
    actionTarget: await f.target.getAddress(),
    actionCalldataHash: ethers.keccak256(shape.actionData),
    actionGasLimit: shape.actionGasLimit,
    trackedAssetsHash: ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address[]"],
        [shape.trackedAssets],
      ),
    ),
    maximumTransactionGas: shape.maximumTransactionGas,
    maximumFeePerGas: ethers.parseUnits("100", "gwei"),
    returnDataLimit: 256n,
    validAfterUnix: now - 1n,
    validUntilUnix: now + 600n,
    quoteNonce: 1n,
  };
  const signature = await f.exit.signTypedData(
    {
      name: "NoxEntryPoint",
      version: "1",
      chainId: f.chainId,
      verifyingContract: await f.entryPoint.getAddress(),
    },
    QUOTE_TYPES,
    quote,
  );
  return { quote, signature };
}

async function deployGriefFixture() {
  const f = await deployNoxFixture();
  const flip = await (
    await ethers.getContractFactory("SandboxFlipAsset")
  ).deploy();
  const actionData = f.target.interface.encodeFunctionData("setValue", [77]);
  const trackedAssets = [await flip.getAddress()];
  const { quote, signature } = await signedQuote(f, {
    tag: "grief",
    actionData,
    trackedAssets,
    paymentGasLimit: 500_000n,
    actionGasLimit: 300_000n,
    maximumTransactionGas: 1_500_000n,
  });
  const execute = () =>
    f.entryPoint
      .connect(f.exit)
      .execute(quote, signature, actionData, trackedAssets, "0x", {
        gasLimit: quote.maximumTransactionGas,
      });
  return { ...f, flip, quote, signature, actionData, trackedAssets, execute };
}

async function deployStarvationFixture() {
  const f = await deployNoxFixture();
  const factory = await ethers.getContractFactory("SandboxFlipAsset");
  const trackedAssets: string[] = [];
  for (let i = 0; i < STARVATION_TRACKED_ASSETS; i++) {
    trackedAssets.push(await (await factory.deploy()).getAddress());
  }
  return { ...f, trackedAssets };
}

describe("Experimental: paid execution grief through the sandbox invariant", function () {
  it("a tracked asset that flips after simulation costs the exit gas and pays no fee", async function () {
    const f = await loadFixture(deployGriefFixture);
    const tokenAddress = await f.token.getAddress();
    const outcome = await f.entryPoint
      .connect(f.exit)
      .execute.staticCall(
        f.quote,
        f.signature,
        f.actionData,
        f.trackedAssets,
        "0x",
        { gasLimit: f.quote.maximumTransactionGas },
      );
    expect(outcome.success).to.equal(true);

    const arm = await (await f.flip.connect(f.griefer).arm()).wait();
    const exitLoss = await minedReceipt(f.execute);
    expect(exitLoss.status).to.equal(0);
    expect(await f.pool.claimableExit(f.exit.address, tokenAddress)).to.equal(
      0n,
    );
    // Nothing was consumed, so the client may repeat the same grief.
    await expect(f.execute()).to.be.revertedWithCustomError(
      f.entryPoint,
      "SandboxExecutionFailed",
    );

    console.log(
      `\n| exit gas lost per grief (mock payment adapter) | ${exitLoss.gasUsed.toString().padStart(9)} |` +
        `\n| griefer gas per grief (arm)                    | ${arm!.gasUsed.toString().padStart(9)} |`,
    );
    expect(arm!.gasUsed).to.be.lessThan(exitLoss.gasUsed);
  });

  // Every tracked asset answers its balance read, so only gas decides whether the action runs. The exit picks the
  // transaction gas limit; no limit may leave it holding the fee for an action that never ran.
  it("no transaction gas limit pays the exit for an action that never ran", async function () {
    const f = await loadFixture(deployStarvationFixture);
    const tokenAddress = await f.token.getAddress();
    let paid = 0n;
    let ran = 0;
    const starved: bigint[] = [];
    for (
      let gasLimit = STARVATION_GAS_FROM;
      gasLimit <= STARVATION_GAS_TO;
      gasLimit += STARVATION_GAS_STEP
    ) {
      const marker = 1_000_000n + gasLimit;
      const actionData = f.target.interface.encodeFunctionData("setValue", [
        marker,
      ]);
      const { quote, signature } = await signedQuote(f, {
        tag: `starve-${gasLimit}`,
        actionData,
        trackedAssets: f.trackedAssets,
        paymentGasLimit: 60_000n,
        actionGasLimit: 300_000n,
        maximumTransactionGas: STARVATION_GAS_TO,
      });
      const receipt = await minedReceipt(() =>
        f.entryPoint
          .connect(f.exit)
          .execute(quote, signature, actionData, f.trackedAssets, "0x", {
            gasLimit,
          }),
      );
      const credited = await f.pool.claimableExit(f.exit.address, tokenAddress);
      const actionRan = (await f.target.value()) === marker;
      if (receipt.status === 1 && actionRan) ran++;
      if (credited !== paid && !actionRan) starved.push(gasLimit);
      paid = credited;
    }
    console.log(
      `\n| starvation scan, ${STARVATION_TRACKED_ASSETS} tracked assets | runs ${ran} | paid without running ${starved.length} |`,
    );
    expect(ran).to.be.greaterThan(0);
    expect(starved).to.deep.equal([]);
  });
});
