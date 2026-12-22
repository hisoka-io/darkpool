import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { leafOf, postingActionParams } from "@hisoka/wallets/note";
import { partialNote } from "../helpers/partialNotes";
import type { AcceptingRecipient, ActionBatcher } from "../../typechain-types";
import { deployStubbedPool, StubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  CIRCUIT_POSTING,
  CircuitId,
  OPEN_CONTEXT,
  assetId,
  b32,
  boundParamsHash,
  freshWord,
  currentSpendWords,
  depositStatement,
  feeActionParams,
  feeIntentHash,
  spendStatement,
} from "../helpers/statement";

type Spend = Exclude<CircuitId, 0>;
const DEPOSIT_VALUE = 10_000n;
const FEE = 7n;
const PAYMENT_ID = ethers.id("nox execution");

/** The statement word that keys a fee's pairing with each kind of action (CircuitIds.sol PAIRING_KEY_WORDS). */
const PAIRING_WORD: Record<CircuitId, number> = {
  [CIRCUIT.DEPOSIT]: 3,
  [CIRCUIT.WITHDRAW]: 8,
  [CIRCUIT.TRANSFER]: 6,
  [CIRCUIT.JOIN]: 6,
  [CIRCUIT.SPLIT]: 6,
};

interface Fixture extends StubbedPool {
  batcher: ActionBatcher;
  recipient: AcceptingRecipient;
  asset: bigint;
}

async function deployFixture(): Promise<Fixture> {
  const f = await deployStubbedPool();
  const token = await f.token.getAddress();
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, DEPOSIT_VALUE),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();
  const batcher = (await (
    await ethers.getContractFactory("ActionBatcher")
  ).deploy()) as unknown as ActionBatcher;
  const recipient = (await (
    await ethers.getContractFactory("AcceptingRecipient")
  ).deploy()) as unknown as AcceptingRecipient;
  await f.token.mint(await batcher.getAddress(), DEPOSIT_VALUE);
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { ...f, batcher, recipient, asset: assetId(token, chainId) };
}

interface Call {
  target: string;
  data: string;
}

const pool = (f: Fixture) => f.darkPool.interface;

async function actionCall(
  f: Fixture,
  circuitId: Spend,
): Promise<{ call: Call; pi: string[] }> {
  const w = await currentSpendWords(f.darkPool, f.keystore);
  const pi = spendStatement(
    circuitId,
    w,
    circuitId === CIRCUIT.WITHDRAW
      ? {
          recipient: ethers.Wallet.createRandom().address,
          value: 3n,
          asset: f.asset,
          intent: ethers.ZeroHash,
        }
      : undefined,
  );
  const target = await f.darkPool.getAddress();
  const data =
    circuitId === CIRCUIT.WITHDRAW
      ? pool(f).encodeFunctionData("withdraw", [
          "0x",
          pi,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ])
      : circuitId === CIRCUIT.TRANSFER
        ? pool(f).encodeFunctionData("privateTransfer", [
            "0x",
            pi,
            OPEN_CONTEXT,
          ])
        : circuitId === CIRCUIT.JOIN
          ? pool(f).encodeFunctionData("join", ["0x", pi, OPEN_CONTEXT])
          : pool(f).encodeFunctionData("split", ["0x", pi, OPEN_CONTEXT]);
  return { call: { target, data }, pi };
}

/** A fee withdraw of FEE to `recipient`, proven for the action with statement `paired` of kind `kind`. */
async function feeStatement(
  f: Fixture,
  recipient: string,
  paired: readonly string[],
  kind: CircuitId,
  paymentId: string = PAYMENT_ID,
): Promise<string[]> {
  const intent = feeIntentHash(
    BigInt(paired[0]),
    BigInt(paired[PAIRING_WORD[kind]]),
    paymentId,
  );
  const w = await currentSpendWords(f.darkPool, f.keystore);
  w.actionParams = feeActionParams(recipient, intent);
  return spendStatement(CIRCUIT.WITHDRAW, w, {
    recipient,
    value: FEE,
    asset: f.asset,
    intent,
  });
}

async function feeCall(
  f: Fixture,
  pi: string[],
  paymentId: string = PAYMENT_ID,
): Promise<Call> {
  return {
    target: await f.darkPool.getAddress(),
    data: pool(f).encodeFunctionData("withdrawFee", [
      "0x",
      pi,
      OPEN_CONTEXT,
      paymentId,
    ]),
  };
}

function runInOneTransaction(f: Fixture, calls: Call[]) {
  return f.batcher.run(
    calls.map((c) => c.target),
    calls.map((c) => c.data),
  );
}

describe("Relayer fee pairing", function () {
  for (const kind of [
    CIRCUIT.TRANSFER,
    CIRCUIT.SPLIT,
    CIRCUIT.JOIN,
    CIRCUIT.WITHDRAW,
  ] as Spend[]) {
    it(`pays a fee right after its paired action, keyed by the first nullifier (circuit ${kind})`, async function () {
      const f = await loadFixture(deployFixture);
      const recipient = await f.recipient.getAddress();
      const action = await actionCall(f, kind);
      const fee = await feeStatement(f, recipient, action.pi, kind);
      await expect(
        runInOneTransaction(f, [action.call, await feeCall(f, fee)]),
      ).to.changeTokenBalance(f.token, recipient, FEE);
      expect(await f.recipient.lastNullifier()).to.equal(fee[8]);
      expect(await f.recipient.lastIntent()).to.equal(
        BigInt(
          feeIntentHash(
            BigInt(action.pi[0]),
            BigInt(action.pi[PAIRING_WORD[kind]]),
            PAYMENT_ID,
          ),
        ),
      );
    });
  }

  it("pays a fee right after a deposit, keyed by the deposit's leaf", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const poolAddr = await f.darkPool.getAddress();
    const depositPi = await depositStatement(
      f.darkPool,
      await f.token.getAddress(),
      5n,
    );
    const fee = await feeStatement(f, recipient, depositPi, CIRCUIT.DEPOSIT);
    await expect(
      runInOneTransaction(f, [
        {
          target: await f.token.getAddress(),
          data: f.token.interface.encodeFunctionData("approve", [poolAddr, 5n]),
        },
        {
          target: poolAddr,
          data: pool(f).encodeFunctionData("deposit", [
            "0x",
            depositPi,
            OPEN_CONTEXT,
          ]),
        },
        await feeCall(f, fee),
      ]),
    ).to.changeTokenBalance(f.token, recipient, FEE);
  });

  /** A payee's core, terms with a least value of 1, and the completion of `value` into it with its bound hash. */
  async function postedPayment(f: Fixture) {
    const poolAddr = await f.darkPool.getAddress();
    const payee = await partialNote(freshWord());
    const terms = {
      core: payee.core,
      assetId: f.asset,
      minValue: 1n,
      refundTo: f.admin.address,
      expiry: BigInt(await time.latest()) + 3600n,
    };
    const [cx, cy] = await f.darkPool.complianceKey();
    const bound = boundParamsHash({
      chainId: (await ethers.provider.getNetwork()).chainId,
      pool: poolAddr,
      circuitId: CIRCUIT_POSTING,
      ctx: OPEN_CONTEXT,
      actionParams: postingActionParams(
        terms.core,
        terms.assetId,
        terms.minValue,
        terms.refundTo,
        terms.expiry,
      ),
    });
    const publicInputs = [
      bound,
      cx,
      cy,
      payee.core,
      payee.ephX,
      ...payee.ciphertext,
    ].map(b32);
    const completion = (value: bigint): Call => ({
      target: poolAddr,
      data: pool(f).encodeFunctionData("completePosting", [
        terms,
        value,
        { proof: "0x", publicInputs, ctx: OPEN_CONTEXT },
      ]),
    });
    return { terms, bound, completion };
  }

  /** A fee withdraw paired with `key` and the bound hash `bound`. */
  async function feeFor(
    f: Fixture,
    recipient: string,
    bound: bigint,
    key: bigint,
  ): Promise<string[]> {
    const intent = feeIntentHash(bound, key, PAYMENT_ID);
    const w = await currentSpendWords(f.darkPool, f.keystore);
    w.actionParams = feeActionParams(recipient, intent);
    return spendStatement(CIRCUIT.WITHDRAW, w, {
      recipient,
      value: FEE,
      asset: f.asset,
      intent,
    });
  }

  it("pays a fee right after a public payment's completion, keyed by the leaf it inserts", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const p = await postedPayment(f);
    await f.darkPool.payPosting(p.terms, 50n);
    const leaf = await leafOf(p.terms.core, f.asset, 50n);
    const fee = await feeFor(f, recipient, p.bound, leaf);
    await expect(
      runInOneTransaction(f, [p.completion(50n), await feeCall(f, fee)]),
    ).to.changeTokenBalance(f.token, recipient, FEE);
  });

  it("refuses the fee of a public payment to a relayer that completes a payment of its own into the same core", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const p = await postedPayment(f);
    await f.darkPool.payPosting(p.terms, 5_000n);
    await f.darkPool.payPosting(p.terms, 1n);
    const paid = await leafOf(p.terms.core, f.asset, 5_000n);
    for (const key of [paid, p.terms.core]) {
      const fee = await feeFor(f, recipient, p.bound, key);
      await expect(
        runInOneTransaction(f, [p.completion(1n), await feeCall(f, fee)]),
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
      expect(await f.darkPool.isNullifierSpent(fee[8])).to.equal(false);
    }
  });

  it("refuses a fee withdraw submitted alone, with no action before it", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const action = await actionCall(f, CIRCUIT.TRANSFER);
    const fee = await feeStatement(f, recipient, action.pi, CIRCUIT.TRANSFER);
    await expect(
      f.darkPool.withdrawFee("0x", fee, OPEN_CONTEXT, PAYMENT_ID),
    ).to.be.revertedWithCustomError(f.darkPool, "FeeNotPaired");
    await expect(
      runInOneTransaction(f, [await feeCall(f, fee)]),
    ).to.be.revertedWithCustomError(f.darkPool, "FeeNotPaired");
  });

  it("refuses a fee whose paired action ran in an earlier transaction", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const action = await actionCall(f, CIRCUIT.SPLIT);
    const fee = await feeStatement(f, recipient, action.pi, CIRCUIT.SPLIT);
    await runInOneTransaction(f, [action.call]);
    await expect(
      runInOneTransaction(f, [await feeCall(f, fee)]),
    ).to.be.revertedWithCustomError(f.darkPool, "FeeNotPaired");
  });

  it("refuses a fee a relayer pairs with its own dust join or split", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const userAction = await actionCall(f, CIRCUIT.TRANSFER);
    const fee = await feeStatement(
      f,
      recipient,
      userAction.pi,
      CIRCUIT.TRANSFER,
    );
    for (const dustKind of [CIRCUIT.JOIN, CIRCUIT.SPLIT] as Spend[]) {
      const dust = await actionCall(f, dustKind);
      await expect(
        runInOneTransaction(f, [dust.call, await feeCall(f, fee)]),
      ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
    }
    expect(await f.darkPool.isNullifierSpent(userAction.pi[6])).to.equal(false);
  });

  it("refuses a fee proof at the plain withdraw entrypoint, and a plain withdraw proof as a fee", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const action = await actionCall(f, CIRCUIT.JOIN);
    const fee = await feeStatement(f, recipient, action.pi, CIRCUIT.JOIN);
    const intent = feeIntentHash(
      BigInt(action.pi[0]),
      BigInt(action.pi[6]),
      PAYMENT_ID,
    );
    await expect(
      runInOneTransaction(f, [
        action.call,
        {
          target: await f.darkPool.getAddress(),
          data: pool(f).encodeFunctionData("withdraw", [
            "0x",
            fee,
            OPEN_CONTEXT,
            intent,
          ]),
        },
      ]),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");

    const w = await currentSpendWords(f.darkPool, f.keystore);
    const plain = spendStatement(CIRCUIT.WITHDRAW, w, {
      recipient,
      value: FEE,
      asset: f.asset,
      intent,
    });
    await expect(
      runInOneTransaction(f, [action.call, await feeCall(f, plain)]),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
  });

  it("pays at most one fee per action, and only for the action right before it", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const action = await actionCall(f, CIRCUIT.TRANSFER);
    const first = await feeStatement(f, recipient, action.pi, CIRCUIT.TRANSFER);
    const second = await feeStatement(
      f,
      recipient,
      action.pi,
      CIRCUIT.TRANSFER,
    );
    await expect(
      runInOneTransaction(f, [
        action.call,
        await feeCall(f, first),
        await feeCall(f, second),
      ]),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");

    const a = await actionCall(f, CIRCUIT.SPLIT);
    const b = await actionCall(f, CIRCUIT.JOIN);
    const feeForA = await feeStatement(f, recipient, a.pi, CIRCUIT.SPLIT);
    await expect(
      runInOneTransaction(f, [a.call, b.call, await feeCall(f, feeForA)]),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
  });

  it("keeps the rule that a recipient without code takes no intent", async function () {
    const f = await loadFixture(deployFixture);
    const codeless = ethers.Wallet.createRandom().address;
    const action = await actionCall(f, CIRCUIT.SPLIT);
    const fee = await feeStatement(f, codeless, action.pi, CIRCUIT.SPLIT);
    await expect(
      runInOneTransaction(f, [action.call, await feeCall(f, fee)]),
    ).to.be.revertedWithCustomError(f.darkPool, "UnusedIntentHash");
  });

  it("pays a fee with a paired exit under the soft pause, and none under the hard pause", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    await f.darkPool.connect(f.pauser).pause();
    const exit = await actionCall(f, CIRCUIT.WITHDRAW);
    const fee = await feeStatement(f, recipient, exit.pi, CIRCUIT.WITHDRAW);
    await expect(
      runInOneTransaction(f, [exit.call, await feeCall(f, fee)]),
    ).to.changeTokenBalance(f.token, recipient, FEE);

    await f.darkPool.connect(f.hardPauser).hardPause();
    const exit2 = await actionCall(f, CIRCUIT.WITHDRAW);
    const fee2 = await feeStatement(f, recipient, exit2.pi, CIRCUIT.WITHDRAW);
    await expect(
      runInOneTransaction(f, [exit2.call, await feeCall(f, fee2)]),
    ).to.be.revertedWithCustomError(f.darkPool, "HardPauseActive");
  });

  it("names the payment id in the fee intent, so a fee proof pays for one execution only", async function () {
    const f = await loadFixture(deployFixture);
    const recipient = await f.recipient.getAddress();
    const action = await actionCall(f, CIRCUIT.TRANSFER);
    const fee = await feeStatement(f, recipient, action.pi, CIRCUIT.TRANSFER);
    await expect(
      runInOneTransaction(f, [
        action.call,
        await feeCall(f, fee, ethers.id("another execution")),
      ]),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
    expect(b32(BigInt(fee[6]))).to.equal(b32(BigInt(recipient)));
  });
});
