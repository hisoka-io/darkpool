import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import {
  loadFixture,
  setBalance,
  time,
} from "@nomicfoundation/hardhat-network-helpers";
import type {
  HowlPaymentAdapter,
  NoxActionTarget,
  NoxEntryPoint,
} from "../../typechain-types";
import { deployStubbedPool, StubbedPool } from "../helpers/settlementFixtures";
import {
  BoundContext,
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  boundParamsHash,
  currentSpendWords,
  depositStatement,
  feeActionParams,
  feeIntentHash,
  spendStatement,
} from "../helpers/statement";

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

const EXIT_FEE = 3n;
const NETWORK_FEE = 1n;
const FEE = EXIT_FEE + NETWORK_FEE;
const PAYMENT_TUPLE =
  "tuple(address pairedTarget, bytes pairedCall, uint256 pairedBoundHash, uint256 pairedKey, bytes proof, " +
  "bytes32[] publicInputs, tuple(address submitter, uint64 expiry, uint256[2] record) ctx)";

interface Fixture extends StubbedPool {
  adapter: HowlPaymentAdapter;
  entryPoint: NoxEntryPoint;
  target: NoxActionTarget;
  exit: Awaited<ReturnType<typeof ethers.getSigners>>[number];
  asset: bigint;
}

async function deployFixture(): Promise<Fixture> {
  const f = await deployStubbedPool();
  const signers = await ethers.getSigners();
  const exit = signers[6];
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, 10_000n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();

  const registry = await (
    await ethers.getContractFactory("MockNoxRegistry")
  ).deploy();
  const rewardPool = await upgrades.deployProxy(
    await ethers.getContractFactory("NoxRewardPool"),
    [
      [
        0,
        f.admin.address,
        await registry.getAddress(),
        f.admin.address,
        f.admin.address,
        f.admin.address,
      ],
    ],
    { kind: "uups" },
  );
  await rewardPool.setAssetStatus(token, true);
  await rewardPool.classifyAsset(token);
  const sandbox = await (
    await ethers.getContractFactory("NoxExecutionSandbox")
  ).deploy();
  const entryPoint = (await (
    await ethers.getContractFactory("NoxEntryPoint")
  ).deploy(
    await rewardPool.getAddress(),
    await sandbox.getAddress(),
  )) as unknown as NoxEntryPoint;
  await rewardPool.grantRole(
    await rewardPool.ENTRYPOINT_ROLE(),
    await entryPoint.getAddress(),
  );
  const adapter = (await (
    await ethers.getContractFactory("HowlPaymentAdapter")
  ).deploy(
    await f.darkPool.getAddress(),
    await entryPoint.getAddress(),
  )) as unknown as HowlPaymentAdapter;
  const target = (await (
    await ethers.getContractFactory("NoxActionTarget")
  ).deploy()) as unknown as NoxActionTarget;
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return {
    ...f,
    adapter,
    entryPoint,
    target,
    exit,
    asset: assetId(token, chainId),
  };
}

async function quoteFor(f: Fixture, nonce: bigint) {
  const actionData = f.target.interface.encodeFunctionData("setValue", [42]);
  const now = BigInt(await time.latest());
  return {
    actionData,
    quote: {
      quoteVersion: 1,
      chainId: (await ethers.provider.getNetwork()).chainId,
      entryPoint: await f.entryPoint.getAddress(),
      exitAddress: f.exit.address,
      clientIntentId: ethers.id(`client intent ${nonce}`),
      paymentAdapter: await f.adapter.getAddress(),
      paymentId: ethers.id(`payment ${nonce}`),
      feeAsset: await f.token.getAddress(),
      exitFee: EXIT_FEE,
      networkFee: NETWORK_FEE,
      paymentGasLimit: 3_000_000n,
      actionTarget: await f.target.getAddress(),
      actionCalldataHash: ethers.keccak256(actionData),
      actionGasLimit: 300_000n,
      trackedAssetsHash: ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(["address[]"], [[]]),
      ),
      maximumTransactionGas: 4_000_000n,
      maximumFeePerGas: ethers.parseUnits("100", "gwei"),
      returnDataLimit: 256n,
      validAfterUnix: now - 1n,
      validUntilUnix: now + 600n,
      quoteNonce: nonce,
    },
  };
}

type Quote = Awaited<ReturnType<typeof quoteFor>>["quote"];

async function signQuote(f: Fixture, quote: Quote): Promise<string> {
  return f.exit.signTypedData(
    {
      name: "NoxEntryPoint",
      version: "1",
      chainId: quote.chainId,
      verifyingContract: await f.entryPoint.getAddress(),
    },
    QUOTE_TYPES,
    quote,
  );
}

/** A transfer the user asks a relayer to submit; its first input nullifier sits at word 6. */
async function userTransfer(f: Fixture) {
  const pi = spendStatement(
    CIRCUIT.TRANSFER,
    await currentSpendWords(f.darkPool, f.keystore),
  );
  return {
    pi,
    call: f.darkPool.interface.encodeFunctionData("privateTransfer", [
      "0x",
      pi,
      OPEN_CONTEXT,
    ]),
  };
}

async function feeFor(
  f: Fixture,
  pairedBound: bigint,
  pairedKey: bigint,
  executionId: string,
  ctx: BoundContext = OPEN_CONTEXT,
): Promise<string[]> {
  const adapter = await f.adapter.getAddress();
  const intent = feeIntentHash(pairedBound, pairedKey, executionId);
  const w = await currentSpendWords(f.darkPool, f.keystore, ctx);
  w.actionParams = feeActionParams(adapter, intent);
  return spendStatement(CIRCUIT.WITHDRAW, w, {
    recipient: adapter,
    value: FEE,
    asset: f.asset,
    intent,
  });
}

function paymentData(
  pairedTarget: string,
  pairedCall: string,
  pairedBound: bigint,
  pairedKey: bigint,
  fee: string[],
  ctx: BoundContext = OPEN_CONTEXT,
): string {
  return ethers.AbiCoder.defaultAbiCoder().encode(
    [PAYMENT_TUPLE],
    [
      {
        pairedTarget,
        pairedCall,
        pairedBoundHash: pairedBound,
        pairedKey,
        proof: "0x",
        publicInputs: fee,
        ctx,
      },
    ],
  );
}

async function execute(
  f: Fixture,
  quote: Quote,
  actionData: string,
  data: string,
) {
  return f.entryPoint
    .connect(f.exit)
    .execute(quote, await signQuote(f, quote), actionData, [], data, {
      gasLimit: quote.maximumTransactionGas,
    });
}

describe("HowlPaymentAdapter", function () {
  it("runs the paired action, then pays the exact fee to EntryPoint", async function () {
    const f = await loadFixture(deployFixture);
    const { quote, actionData } = await quoteFor(f, 1n);
    const executionId = await f.entryPoint.executionId(quote);
    const user = await userTransfer(f);
    const bound = BigInt(user.pi[0]);
    const key = BigInt(user.pi[6]);
    const fee = await feeFor(f, bound, key, executionId);
    expect(
      await f.adapter.feeBoundHash(
        await f.adapter.feeIntent(bound, key, executionId),
        OPEN_CONTEXT,
      ),
    ).to.equal(BigInt(fee[0]));

    await expect(
      execute(
        f,
        quote,
        actionData,
        paymentData(await f.darkPool.getAddress(), user.call, bound, key, fee),
      ),
    ).to.emit(f.entryPoint, "PaidExecutionSettled");
    expect(await f.darkPool.isNullifierSpent(user.pi[6])).to.equal(true);
    expect(await f.darkPool.isNullifierSpent(fee[8])).to.equal(true);
    expect(await f.target.value()).to.equal(42n);
    expect(await f.token.balanceOf(await f.adapter.getAddress())).to.equal(0n);
    expect(await f.adapter.pulling()).to.equal(false);
  });

  it("pays nothing when the relayer drops the paired action", async function () {
    const f = await loadFixture(deployFixture);
    const { quote, actionData } = await quoteFor(f, 2n);
    const executionId = await f.entryPoint.executionId(quote);
    const user = await userTransfer(f);
    const bound = BigInt(user.pi[0]);
    const key = BigInt(user.pi[6]);
    const fee = await feeFor(f, bound, key, executionId);
    const noop = f.target.interface.encodeFunctionData("setValue", [1]);
    await expect(
      execute(
        f,
        quote,
        actionData,
        paymentData(await f.target.getAddress(), noop, bound, key, fee),
      ),
    ).to.be.revertedWithCustomError(f.entryPoint, "PaymentFailed");
    expect(await f.darkPool.isNullifierSpent(fee[8])).to.equal(false);
  });

  it("pays nothing when the relayer pairs the fee with its own dust action", async function () {
    const f = await loadFixture(deployFixture);
    const { quote, actionData } = await quoteFor(f, 3n);
    const executionId = await f.entryPoint.executionId(quote);
    const user = await userTransfer(f);
    const fee = await feeFor(
      f,
      BigInt(user.pi[0]),
      BigInt(user.pi[6]),
      executionId,
    );
    const dust = await userTransfer(f);
    const pool = await f.darkPool.getAddress();
    // Named honestly, the dust action's own pairing fails the adapter's bound check.
    await expect(
      execute(
        f,
        quote,
        actionData,
        paymentData(
          pool,
          dust.call,
          BigInt(dust.pi[0]),
          BigInt(dust.pi[6]),
          fee,
        ),
      ),
    ).to.be.revertedWithCustomError(f.entryPoint, "PaymentFailed");
    // Named as the user's action, the pool still pays only for the action it just ran.
    await expect(
      execute(
        f,
        quote,
        actionData,
        paymentData(
          pool,
          dust.call,
          BigInt(user.pi[0]),
          BigInt(user.pi[6]),
          fee,
        ),
      ),
    ).to.be.revertedWithCustomError(f.entryPoint, "PaymentFailed");
    expect(await f.darkPool.isNullifierSpent(fee[8])).to.equal(false);
  });

  it("refuses a fee proof made for another execution", async function () {
    const f = await loadFixture(deployFixture);
    const { quote, actionData } = await quoteFor(f, 4n);
    const user = await userTransfer(f);
    const bound = BigInt(user.pi[0]);
    const key = BigInt(user.pi[6]);
    const fee = await feeFor(f, bound, key, ethers.id("another execution"));
    await expect(
      execute(
        f,
        quote,
        actionData,
        paymentData(await f.darkPool.getAddress(), user.call, bound, key, fee),
      ),
    ).to.be.revertedWithCustomError(f.entryPoint, "PaymentFailed");
  });

  it("checks each binding of the fee statement before running anything", async function () {
    const f = await loadFixture(deployFixture);
    const ep = await ethers.getImpersonatedSigner(
      await f.entryPoint.getAddress(),
    );
    await setBalance(ep.address, 10n ** 18n);
    const pool = await f.darkPool.getAddress();
    const token = await f.token.getAddress();
    const executionId = ethers.id("direct");
    const user = await userTransfer(f);
    const bound = BigInt(user.pi[0]);
    const key = BigInt(user.pi[6]);
    const fee = await feeFor(f, bound, key, executionId);
    const pay = (data: string, amount = FEE, asset = token) =>
      f.adapter
        .connect(ep)
        .pay(executionId, ethers.ZeroHash, asset, amount, data);

    await expect(
      f.adapter.pay(
        executionId,
        ethers.ZeroHash,
        token,
        FEE,
        paymentData(pool, user.call, bound, key, fee),
      ),
    ).to.be.revertedWithCustomError(f.adapter, "NotEntryPoint");
    await expect(
      pay(paymentData(pool, user.call, bound, key, fee.slice(0, 17))),
    ).to.be.revertedWithCustomError(f.adapter, "InvalidInputsLength");
    const otherRecipient = [...fee];
    otherRecipient[6] = ethers.zeroPadValue(f.admin.address, 32);
    await expect(
      pay(paymentData(pool, user.call, bound, key, otherRecipient)),
    ).to.be.revertedWithCustomError(f.adapter, "RecipientMismatch");
    await expect(
      pay(paymentData(pool, user.call, bound, key, fee), FEE + 1n),
    ).to.be.revertedWithCustomError(f.adapter, "FeeAmountMismatch");
    await expect(
      pay(paymentData(pool, user.call, bound, key, fee), FEE, pool),
    ).to.be.revertedWithCustomError(f.adapter, "FeeAssetMismatch");
    await expect(
      pay(paymentData(pool, user.call, bound, key + 1n, fee)),
    ).to.be.revertedWithCustomError(f.adapter, "FeeBoundMismatch");
    const lockedCtx: BoundContext = {
      ...OPEN_CONTEXT,
      submitter: f.admin.address,
    };
    await expect(
      pay(paymentData(pool, user.call, bound, key, fee, lockedCtx)),
    ).to.be.revertedWithCustomError(f.adapter, "FeeBoundMismatch");
    for (const bad of [
      await f.adapter.getAddress(),
      await f.entryPoint.getAddress(),
      token,
    ]) {
      await expect(pay(paymentData(bad, user.call, bound, key, fee)))
        .to.be.revertedWithCustomError(f.adapter, "InvalidPairedTarget")
        .withArgs(bad);
    }
    const chainId = (await ethers.provider.getNetwork()).chainId;
    expect(
      boundParamsHash({
        chainId,
        pool,
        circuitId: CIRCUIT.WITHDRAW,
        ctx: OPEN_CONTEXT,
        actionParams: feeActionParams(
          await f.adapter.getAddress(),
          feeIntentHash(bound, key, executionId),
        ),
      }),
    ).to.equal(BigInt(fee[0]));
  });

  it("affirms no pull outside its own running payment", async function () {
    const f = await loadFixture(deployFixture);
    const user = await userTransfer(f);
    const fee = await feeFor(
      f,
      BigInt(user.pi[0]),
      BigInt(user.pi[6]),
      ethers.id("direct"),
    );
    const batcher = await (
      await ethers.getContractFactory("ActionBatcher")
    ).deploy();
    const pool = await f.darkPool.getAddress();
    await expect(
      batcher.run(
        [pool, pool],
        [
          user.call,
          f.darkPool.interface.encodeFunctionData("withdrawFee", [
            "0x",
            fee,
            OPEN_CONTEXT,
            ethers.id("direct"),
          ]),
        ],
      ),
    )
      .to.be.revertedWithCustomError(
        f.darkPool,
        "RecipientCannotAcceptWithdraw",
      )
      .withArgs(await f.adapter.getAddress());
    await expect(
      f.adapter.acceptWithdraw(fee[8], 0n),
    ).to.be.revertedWithCustomError(f.adapter, "NotDarkPool");
  });
});
