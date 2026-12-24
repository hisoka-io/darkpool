import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import {
  decodeHowlPayment,
  howlCheckpointAction,
  howlPaymentSource,
} from "@hisoka/adaptors";
import { SeedRoot } from "@hisoka/wallets/keys";
import { assetId } from "@hisoka/wallets/note";
import {
  type AccountSigner,
  type ClientProvider,
  HowlWallet,
  type PaidExits,
  type PaidOrder,
  type PaidResult,
  type WalletProgress,
} from "@hisoka/wallet-runtime/client";
import { MemoryStore, type RuntimeStore } from "@hisoka/wallet-runtime";
import type { NoxEntryPoint, NoxRewardPool } from "../../typechain-types";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import {
  deployNoxPaymentStack,
  openQuote,
  signQuote,
} from "../helpers/noxStack";
import { PoolWallet } from "../helpers/poolWallet";
import { RealProofPool } from "../helpers/realProofPool";

// The wallet's calls with a fee, on the real EntryPoint, payment adapter and pool with real proofs: an exit quotes,
// simulates and lands a payment, and the wallet says what became of it.

const VISITOR = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const PAYEE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const STRANGER = "test test test test test test test test test test test junk";
const EXIT_FEE = 3n;
const NETWORK_FEE = 1n;
const FEE = EXIT_FEE + NETWORK_FEE;
type Turn = (settle: () => Promise<PaidResult>) => Promise<PaidResult>;

describe("A wallet's payment an exit lands for a fee", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let entryPoint: NoxEntryPoint;
  let rewardPool: NoxRewardPool;
  let adapter: string;
  let token: string;
  let visitor: HardhatEthersSigner;
  let exit: HardhatEthersSigner;
  let anyone: HardhatEthersSigner;
  let startBlock: number;
  const turns: Turn[] = [];
  const orders: PaidOrder[] = [];
  const payments: Uint8Array[] = [];
  let nonce = 0n;

  const node = ethers.provider as unknown as ClientProvider;

  /** What an exit does with an order: a signed quote, the payment for it, a simulation, one transaction. */
  const exits: PaidExits = {
    execute: async (order) => {
      orders.push(order);
      const { action, payment, salt } = order;
      if (FEE > order.maxFee)
        return { status: "not-paid", stage: "fee-cap", detail: `fee ${FEE}` };
      const quote = await openQuote({
        entryPoint,
        chainId: rp.chainId,
        exit: exit.address,
        intentId: ethers.keccak256(salt),
        nonce: ++nonce,
        payment,
        action,
        exitFee: EXIT_FEE,
        networkFee: NETWORK_FEE,
      });
      const signature = await signQuote(exit, quote);
      let paymentData: Uint8Array;
      try {
        paymentData = await payment.buildPaymentData({
          executionId: ethers.getBytes(await entryPoint.executionId(quote)),
          amount: FEE,
          feeAsset: token,
        });
      } catch (cause) {
        return {
          status: "not-paid",
          stage: "payment",
          detail: cause instanceof Error ? cause.message : String(cause),
        };
      }
      payments.push(paymentData);
      const execute = entryPoint.connect(exit).getFunction("execute");
      const args = [
        quote,
        signature,
        action.data,
        [] as string[],
        paymentData,
      ] as const;
      const settle = async (): Promise<PaidResult> => {
        const gasLimit = quote.maximumTransactionGas;
        try {
          await execute.staticCall(...args, { gasLimit });
        } catch (cause) {
          return {
            status: "not-paid",
            stage: "preflight",
            detail: cause instanceof Error ? cause.message : String(cause),
          };
        }
        const receipt = await (await execute(...args, { gasLimit })).wait();
        if (receipt === null) throw new Error("the exit's transaction is gone");
        return {
          status: "settled",
          txHash: receipt.hash,
          blockNumber: receipt.blockNumber,
        };
      };
      return (turns.shift() ?? ((s) => s()))(settle);
    },
  };

  const open = async (
    phrase: string,
    store: RuntimeStore = new MemoryStore(),
    told: WalletProgress[] = [],
  ): Promise<HowlWallet> =>
    HowlWallet.open({
      provider: node,
      signer: visitor as unknown as AccountSigner,
      config: {
        chainId: rp.chainId,
        pool: rp.addresses.pool,
        keystore: rp.addresses.keystore,
        startBlock,
      },
      tokens: [{ symbol: "REAL", address: token, decimals: 18 }],
      seed: await SeedRoot.fromMnemonic(phrase),
      prover: LOCAL_PROVER,
      paid: { exits, adapter, feeToken: token },
      store,
      logSpan: 10_000,
      receiptPollMs: 20,
      receiptTimeoutMs: 1_000,
      log: () => undefined,
      progress: (at) => told.push(at),
    });
  /** A wallet with notes of 1,000 and 100 under a root that is not its own account's doing. */
  const funded = async (store?: RuntimeStore, told?: WalletProgress[]) => {
    const wallet = await open(VISITOR, store, told);
    await wallet.shield("REAL", 1_000n);
    await wallet.shield("REAL", 100n);
    await (await rp.pool.connect(anyone).checkpoint()).wait();
    return wallet;
  };

  beforeEach(async function () {
    await ethers.provider.send("hardhat_reset", []);
    turns.length = 0;
    orders.length = 0;
    payments.length = 0;
    const [admin, pauser, upgrader, , hardPauser, user, sender, other] =
      await ethers.getSigners();
    [visitor, exit, anyone] = [user, sender, other];
    startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: 0xfee5eedn,
    });
    token = await rp.token.getAddress();
    const registry = await (
      await ethers.getContractFactory("MockNoxRegistry")
    ).deploy();
    const stack = await deployNoxPaymentStack({
      pool: rp.addresses.pool,
      feeAsset: token,
      registry: await registry.getAddress(),
      admin,
    });
    ({ entryPoint, rewardPool } = stack);
    adapter = await stack.adapter.getAddress();
    await rp.token.connect(admin).transfer(visitor.address, 10_000n);
  });

  it("pays the payee and the exit in one transaction of the exit, and says the fee before it is sent", async function () {
    const told: WalletProgress[] = [];
    const wallet = await funded(undefined, told);
    const payee = await open(PAYEE);
    const nonceBefore = await ethers.provider.getTransactionCount(
      visitor.address,
    );
    const { fee, max } = await wallet.estimateFee("pay");
    expect(fee).to.equal(FEE);
    const sent = await wallet.payWithFee(
      "REAL",
      300n,
      await payee.newAddress(),
      max,
    );
    expect(sent.fee).to.equal(FEE);
    const receipt = await ethers.provider.getTransactionReceipt(sent.txHash);
    expect(receipt?.from).to.equal(exit.address);
    expect(receipt?.to).to.equal(await entryPoint.getAddress());
    expect(await ethers.provider.getTransactionCount(visitor.address)).to.equal(
      nonceBefore,
    );
    expect((await payee.balance()).tokens[0].total).to.equal(300n);
    expect((await wallet.balance()).tokens[0].total).to.equal(800n - FEE);
    expect(await rewardPool.claimableExit(exit.address, token)).to.equal(
      EXIT_FEE,
    );
    const steps = told.map((t) => t.step);
    expect(steps.slice(steps.lastIndexOf("fee"))).to.deep.equal([
      "fee",
      "proving",
      "sending",
      "confirming",
    ]);
    expect(told).to.deep.include({ step: "fee", token, amount: FEE });
    expect(told).to.deep.include({
      step: "sending",
      action: "transfer",
      by: "exit",
    });
  });

  it("pays once when the answer was lost: found after a reload, or asked for again with the same payment", async function () {
    const store = new MemoryStore();
    const lost: PaidResult = {
      status: "unknown",
      detail: "the exit went away",
      pending: null,
    };
    const wallet = await funded(store);
    const recipient = ethers.Wallet.createRandom().address;
    turns.push(() => Promise.resolve(lost));
    let code = "";
    await wallet
      .cashOutWithFee("REAL", 40n, recipient, 10n)
      .catch((cause: { code: string }) => (code = cause.code));
    expect(code).to.equal("UNCONFIRMED");

    const again = await open(VISITOR, store);
    expect((await again.pending())?.status).to.equal("waiting");
    const { txHash } = await again.sendPending();
    expect(await rp.token.balanceOf(recipient)).to.equal(40n);
    expect(orders).to.have.length(2);
    expect(orders[1].salt).to.deep.equal(orders[0].salt);
    expect(orders[1].payment.paymentId).to.deep.equal(
      orders[0].payment.paymentId,
    );
    expect((await again.balance()).tokens[0].total).to.equal(
      1_100n - 40n - FEE,
    );

    await (await rp.pool.connect(anyone).checkpoint()).wait();
    turns.push(async (settle) => {
      await settle();
      return lost;
    });
    const second = await again.cashOutWithFee("REAL", 50n, recipient, 10n);
    expect(second).to.include({ status: "paid", fee: FEE });
    expect(second.txHash).not.to.equal(txHash);
    expect(await rp.token.balanceOf(recipient)).to.equal(90n);
    expect(await rewardPool.claimableExit(exit.address, token)).to.equal(
      2n * EXIT_FEE,
    );
  });

  it("pays the payee once when somebody lands the refused call for a fee of their own", async function () {
    const wallet = await open(VISITOR);
    await wallet.shield("REAL", 50n);
    await wallet.shield("REAL", 100n);
    const stranger = await PoolWallet.open(STRANGER, {
      pool: rp.pool,
      keystore: rp.keystore,
      chainId: rp.chainId,
      startBlock,
    });
    const [holder] = await ethers.getSigners();
    const asset = assetId(BigInt(token), rp.chainId);
    const note = await stranger.deposit(holder, asset, 500n);
    await (await rp.pool.connect(anyone).checkpoint()).wait();
    const payee = await open(PAYEE);
    const to = await payee.newAddress();
    /** Lands the call of the first payment, paid from the stranger's note. */
    const landHeld = async (): Promise<PaidResult> =>
      exits.execute({
        action: howlCheckpointAction(
          rp.addresses.pool,
          await rp.pool.getNextLeafIndex(),
        ),
        payment: howlPaymentSource({
          chainId: rp.chainId,
          pool: rp.addresses.pool,
          adapter,
          feeAsset: token,
          feeNoteNullifier: ethers.toBeHex(
            await stranger.nullifierOf(note),
            32,
          ),
          feeNoteValue: 500n,
          paired: decodeHowlPayment(ethers.hexlify(payments[0])).paired,
          proveFeeWithdraw: (ask) =>
            stranger.proveFee(note, ask.amount, ask.adapter, ask.paired),
        }),
        maxFee: 500n,
        salt: ethers.randomBytes(32),
      });

    turns.push(() =>
      Promise.resolve({
        status: "not-paid",
        stage: "submit",
        detail: "SimulationFailed",
      }),
    );
    const refused = await wallet.payWithFee("REAL", 30n, to, 10n).then(
      () => "",
      (cause: Error) => cause.message,
    );
    expect(refused).to.match(/repeat it from the same note/);
    const recipient = ethers.Wallet.createRandom().address;
    await wallet.cashOut("REAL", 60n, recipient);
    await (await rp.pool.connect(anyone).checkpoint()).wait();

    const beforeRepeat = await ethers.provider.send("evm_snapshot", []);
    await wallet.pay("REAL", 30n, to);
    expect((await landHeld()).status).to.equal("not-paid");
    expect((await payee.balance()).tokens[0].total).to.equal(30n);
    expect((await wallet.balance()).tokens[0].total).to.equal(60n);

    // Without the repeat the same call lands: it was held back by the repeat alone.
    await ethers.provider.send("evm_revert", [beforeRepeat]);
    expect((await landHeld()).status).to.equal("settled");
  });

  it("tells a wallet with one note what it needs, before anything is proven or sent", async function () {
    const wallet = await open(VISITOR);
    await wallet.shield("REAL", 1_000n);
    await (await rp.pool.connect(anyone).checkpoint()).wait();
    const err = await wallet
      .cashOutWithFee("REAL", 40n, exit.address, 10n)
      .then(
        () => new Error("it was not refused"),
        (cause: Error) => cause,
      );
    expect(err.message).to.match(
      /^NO_FEE_NOTE: one note holds both the amount and the fee/,
    );
    expect(orders).to.have.length(0);
  });
});
