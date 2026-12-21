import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  type AccountSigner,
  type ClientError,
  type ClientProvider,
  HowlWallet,
  type WalletProgress,
} from "@hisoka/wallet-runtime/client";
import type { ExitQueue, MockERC20 } from "../../typechain-types";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { poolGuards } from "../helpers/poolGuards";
import { RealProofPool } from "../helpers/realProofPool";

// The calls a page makes, by amount, on a real pool with real proofs, its entry policy, its outflow limits and its
// payout queue.

const SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const C_SECRET = 0x0c0ffee5eedn;
const DEPOSIT_CAP = 1_000n;
const INSTANT = 200n;
const DAILY = 600n;
const QUEUE_DELAY = 86_400n;

async function refusal(action: Promise<unknown>): Promise<ClientError> {
  try {
    await action;
  } catch (err) {
    return err as ClientError;
  }
  throw new Error("the call was not refused");
}

describe("Wallet calls by amount on a real pool", function () {
  this.timeout(600_000);

  let token: MockERC20;
  let queue: ExitQueue;
  let wallet: HowlWallet;
  let account: AccountSigner;
  const told: WalletProgress[] = [];

  const total = async (): Promise<bigint> =>
    (await wallet.balance()).tokens[0].total;

  before(async function () {
    const [user, pauser, upgrader, , hardPauser] = await ethers.getSigners();
    const startBlock = await ethers.provider.getBlockNumber();
    const rp = await RealProofPool.deploy({
      admin: user,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    token = rp.token;
    const address = await token.getAddress();
    queue = (await (
      await ethers.getContractFactory("ExitQueue")
    ).deploy(rp.addresses.pool, QUEUE_DELAY)) as unknown as ExitQueue;
    const policy = await (
      await ethers.getContractFactory("AssetEntryPolicy")
    ).deploy(0, user.address, user.address, 0);
    await policy.allowAsset(address);
    await policy.setCaps(address, DEPOSIT_CAP, 25_000n);
    const governed = poolGuards(rp.pool.connect(upgrader));
    await governed.setExitQueue(await queue.getAddress());
    await governed.setOutflowLimits(address, INSTANT, DAILY);
    await rp.pool.connect(upgrader).setAssetPolicy(await policy.getAddress());
    account = user as unknown as AccountSigner;
    wallet = await HowlWallet.open({
      provider: ethers.provider as unknown as ClientProvider,
      signer: account,
      config: {
        chainId: rp.chainId,
        pool: rp.addresses.pool,
        keystore: rp.addresses.keystore,
        startBlock,
      },
      tokens: [{ symbol: "REAL", address, decimals: 18 }],
      seed: await SeedRoot.fromMnemonic(SEED),
      prover: LOCAL_PROVER,
      logSpan: 64,
      receiptPollMs: 50,
      receiptTimeoutMs: 120_000,
      log: () => undefined,
      progress: (at) => told.push(at),
    });
  });

  it("shields 100 and 50, then cashes out 120 at once: the two notes merge first", async function () {
    await wallet.shield("REAL", 100n);
    await wallet.shield("REAL", 50n);
    const to = ethers.Wallet.createRandom().address;
    const out = await wallet.cashOut("REAL", 120n, to);
    expect(out.status).to.equal("paid");
    expect(await token.balanceOf(to)).to.equal(120n);
    expect(await total()).to.equal(30n);
    expect(told).to.deep.include({ step: "preparing", why: "merging" });
  });

  it("a cash out above the fast limit names its release time, and anyone releases it then", async function () {
    await wallet.shield("REAL", 900n);
    const day = 86_400n;
    await time.increaseTo((BigInt(await time.latest()) / day + 1n) * day + 60n);
    const to = ethers.Wallet.createRandom().address;
    const out = await wallet.cashOut("REAL", 500n, to);
    if (out.status !== "queued") throw new Error("it was paid at once");
    const booked = await queue.payout(out.payout.id);
    expect(booked.recipient).to.equal(to);
    expect(booked.value).to.equal(500n);
    expect(BigInt(out.until.getTime()) / 1_000n).to.equal(booked.releaseAt);
    expect(out.payout.queue).to.equal(await queue.getAddress());
    expect(await token.balanceOf(to)).to.equal(0n);
    await time.increaseTo(booked.releaseAt);
    const [, , , anyone] = await ethers.getSigners();
    await queue.connect(anyone).release(out.payout.id);
    expect(await token.balanceOf(to)).to.equal(500n);
    expect(await total()).to.equal(430n);
  });

  it("refuses an amount above a limit and an account on chain 1, with nothing proved or sent", async function () {
    const to = ethers.Wallet.createRandom().address;
    const block = await ethers.provider.getBlockNumber();
    told.length = 0;
    expect(await refusal(wallet.shield("REAL", DEPOSIT_CAP + 1n))).to.include({
      code: "ABOVE_LIMIT",
    });
    const poor = await refusal(wallet.cashOut("REAL", DAILY + 1n, to));
    expect(poor.code).to.equal("ABOVE_LIMIT");
    expect(poor.context.limit).to.equal("daily");
    const node = ethers.provider as unknown as ClientProvider;
    const onMainnet = new Proxy(node, {
      get: (target, prop) => {
        if (prop === "send")
          return async (method: string, params: unknown[]) =>
            method === "eth_chainId" ? "0x1" : target.send(method, params);
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    await wallet.connect({
      provider: onMainnet,
      getAddress: () => account.getAddress(),
      sendTransaction: (tx) => account.sendTransaction(tx),
    });
    for (const call of [
      () => wallet.shield("REAL", 1n),
      () => wallet.cashOut("REAL", 1n, to),
    ])
      expect((await refusal(call())).code).to.equal("WRONG_NETWORK");
    expect(told.filter((t) => t.step !== "reading")).to.deep.equal([]);
    expect(await ethers.provider.getBlockNumber()).to.equal(block);
  });
});
