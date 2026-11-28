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

async function deployGriefFixture() {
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
  const flip = await (
    await ethers.getContractFactory("SandboxFlipAsset")
  ).deploy();

  const actionData = target.interface.encodeFunctionData("setValue", [77]);
  const trackedAssets = [await flip.getAddress()];
  const now = BigInt(await time.latest());
  const quote = {
    quoteVersion: 1,
    chainId,
    entryPoint: await entryPoint.getAddress(),
    exitAddress: exit.address,
    clientIntentId: ethers.id("grief-intent"),
    paymentAdapter: await adapter.getAddress(),
    paymentId: ethers.id("grief-payment"),
    feeAsset: tokenAddress,
    exitFee: ethers.parseEther("3"),
    networkFee: ethers.parseEther("1"),
    paymentGasLimit: 500_000n,
    actionTarget: await target.getAddress(),
    actionCalldataHash: ethers.keccak256(actionData),
    actionGasLimit: 300_000n,
    trackedAssetsHash: ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(["address[]"], [trackedAssets]),
    ),
    maximumTransactionGas: 1_500_000n,
    maximumFeePerGas: ethers.parseUnits("100", "gwei"),
    returnDataLimit: 256n,
    validAfterUnix: now - 1n,
    validUntilUnix: now + 600n,
    quoteNonce: 1n,
  };
  const signature = await exit.signTypedData(
    {
      name: "NoxEntryPoint",
      version: "1",
      chainId,
      verifyingContract: await entryPoint.getAddress(),
    },
    QUOTE_TYPES,
    quote,
  );
  const execute = () =>
    entryPoint
      .connect(exit)
      .execute(quote, signature, actionData, trackedAssets, "0x", {
        gasLimit: quote.maximumTransactionGas,
      });
  return {
    exit,
    griefer,
    token,
    pool,
    entryPoint,
    flip,
    quote,
    signature,
    actionData,
    trackedAssets,
    execute,
  };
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
});
