import { expect } from "chai";
import { ethers, network } from "hardhat";
import { mine } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  type AccountSigner,
  type ClientProvider,
  HowlWallet,
} from "@hisoka/wallet-runtime/client";
import type { RuntimeStore } from "@hisoka/wallet-runtime";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { RealProofPool } from "../helpers/realProofPool";

// What a visitor pays, and is told, on a real pool with real proofs when an answer is lost on the way.

const SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const C_SECRET = 0x0c0ffee5eedn;
type Submitter = NonNullable<
  Parameters<typeof HowlWallet.open>[0]["submitter"]
>;
type Outcome = Awaited<ReturnType<Submitter["submit"]>>;
const LOST: Outcome = {
  status: "unknown",
  detail: "the relayer's answer was lost",
  resumeToken: null,
};

const said = (o: Promise<unknown>): Promise<string> =>
  o.then(
    (v) =>
      JSON.stringify(v, (_, x: unknown) =>
        typeof x === "bigint" ? `${x}` : x,
      ),
    (e: Error) => e.message,
  );

function memory(): RuntimeStore {
  const rows = new Map<string, string>();
  const store: RuntimeStore = {
    get: async (key) => rows.get(key) ?? null,
    set: (key, value) => store.setMany([[key, value]]),
    setMany: async (entries) => {
      for (const [key, value] of entries)
        if (value === null) rows.delete(key);
        else rows.set(key, value);
    },
  };
  return store;
}

describe("A visitor pays once on a real pool", function () {
  this.timeout(600_000);

  let rp: RealProofPool;
  let user: HardhatEthersSigner;
  let relayer: HardhatEthersSigner;
  let startBlock: number;
  let address: string;

  const node = ethers.provider as unknown as ClientProvider;
  const open = (options: {
    readonly submitter?: Submitter;
    readonly provider?: ClientProvider;
    readonly store?: RuntimeStore;
  }): Promise<HowlWallet> =>
    SeedRoot.fromMnemonic(SEED).then((seed) =>
      HowlWallet.open({
        provider: node,
        signer: user as unknown as AccountSigner,
        config: {
          chainId: rp.chainId,
          pool: rp.addresses.pool,
          keystore: rp.addresses.keystore,
          startBlock,
        },
        tokens: [{ symbol: "REAL", address, decimals: 18 }],
        seed,
        prover: LOCAL_PROVER,
        logSpan: 10_000,
        receiptPollMs: 50,
        receiptTimeoutMs: 2_000,
        log: () => undefined,
        ...options,
      }),
    );
  const land = async (call: { to: string; data: string }): Promise<Outcome> => {
    const tx = await relayer.sendTransaction({ to: call.to, data: call.data });
    const receipt = await tx.wait();
    return {
      status: "included",
      txHash: tx.hash,
      blockNumber: Number(receipt?.blockNumber),
    };
  };
  const honest: Submitter = { sender: "relayer", submit: land };

  beforeEach(async function () {
    await network.provider.send("hardhat_reset");
    const [admin, pauser, upgrader, , hardPauser, visitor, sender] =
      await ethers.getSigners();
    user = visitor;
    relayer = sender;
    startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    address = await rp.token.getAddress();
    await rp.token.connect(admin).transfer(user.address, 10_000n);
  });

  it("a waiting shield sent again takes the tokens once", async function () {
    const wallet = await open({});
    await wallet.connect({
      provider: node,
      getAddress: () => user.getAddress(),
      sendTransaction: (tx) =>
        tx.to === address
          ? user.sendTransaction(tx)
          : Promise.reject(Object.assign(new Error("no"), { code: 4001 })),
    } as AccountSigner);
    expect(await said(wallet.shield("REAL", 1_000n))).to.match(/^DECLINED/);
    await wallet.connect(user as unknown as AccountSigner);
    const before = await rp.token.balanceOf(user.address);
    await network.provider.send("evm_setAutomine", [false]);
    const first = await said(wallet.shield("REAL", 100n));
    const again = await said(wallet.sendPending());
    await mine(1);
    await network.provider.send("evm_setAutomine", [true]);
    const taken = before - (await rp.token.balanceOf(user.address));
    console.log(`shield: ${first}\nsendPending: ${again}`);
    console.log(`asked to shield 100, the account paid ${taken}`);
    expect(taken).to.equal(100n);
  });

  it("a cash out that landed is not paid again because the read after it failed", async function () {
    let away = false;
    const flaky = new Proxy(node, {
      get: (target, prop) => {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") return value;
        return (...args: unknown[]) =>
          away
            ? Promise.reject(new Error("connection lost"))
            : (value.apply(target, args) as unknown);
      },
    });
    // The node goes away the moment the cash out has landed.
    let armed = false;
    const wallet = await open({
      provider: flaky,
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          const outcome = await land(call);
          away = armed;
          return outcome;
        },
      },
    });
    await wallet.shield("REAL", 100n);
    await rp.pool.connect(relayer).checkpoint();
    const to = ethers.Wallet.createRandom().address;
    armed = true;
    const first = await said(wallet.cashOut("REAL", 40n, to));
    armed = false;
    away = false;
    const told = await wallet.pending();
    const second =
      told === null && !/landed/.test(first)
        ? await said(wallet.cashOut("REAL", 40n, to))
        : "";
    console.log(`first: ${first}\npending():`, told, `\nsecond: ${second}`);
    const paid = await rp.token.balanceOf(to);
    console.log(`asked to cash out 40, paid out ${paid}`);
    expect(paid).to.equal(40n);
  });

  it("a cash out is not told as paid because another one from the same note was", async function () {
    const phone = await open({ submitter: honest, store: memory() });
    await phone.shield("REAL", 100n);
    await rp.pool.connect(relayer).checkpoint();
    const [alice, bob] = [1, 2].map(() => ethers.Wallet.createRandom().address);
    const laptop = await open({
      store: memory(),
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          await phone.cashOut("REAL", 40n, alice);
          await said(land(call));
          return LOST;
        },
      },
    });
    const answer = await said(laptop.cashOut("REAL", 40n, bob));
    const held = await rp.token.balanceOf(bob);
    console.log(`the laptop is told ${answer}; bob holds ${held}`);
    expect(answer.includes('"paid"')).to.equal(held === 40n);
  });

  it("a reorg of one block does not lock the wallet", async function () {
    const store = memory();
    let before = "";
    const submitter: Submitter = {
      sender: "relayer",
      submit: async (call) => {
        // The block the wallet read last goes, and one of the same height carries the action.
        await network.provider.send("evm_revert", [before]);
        await land(call);
        return LOST;
      },
    };
    const wallet = await open({ store, submitter });
    await wallet.shield("REAL", 100n);
    await rp.pool.connect(relayer).checkpoint();
    before = (await network.provider.send("evm_snapshot")) as string;
    await mine(1);
    const to = ethers.Wallet.createRandom().address;
    const first = await said(wallet.cashOut("REAL", 40n, to));
    console.log(`${first}\npaid out ${await rp.token.balanceOf(to)}`);
    await mine(500, { interval: 12 });
    const later = await open({ store, submitter: honest });
    const answers = [
      await said(later.pending()),
      await said(later.cashOut("REAL", 10n, to)),
      await said(later.shield("REAL", 10n)),
    ];
    console.log(`100 minutes and a reload later:\n  ${answers.join("\n  ")}`);
    // Told as landed at once, or by the first pending().
    expect(`${first} ${answers[0]}`).to.match(/"paid"|landed"/);
    for (const answer of answers)
      expect(answer).to.not.match(/^NODE_INCOMPLETE|^ACTION_OPEN/);
  });
});
