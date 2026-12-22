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
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { RealProofPool } from "../helpers/realProofPool";

// What a visitor pays, and is told, on a real pool with real proofs when a retry crosses what it repeats.

const SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const C_SECRET = 0x0c0ffee5eedn;
type Submitter = NonNullable<
  Parameters<typeof HowlWallet.open>[0]["submitter"]
>;
type Outcome = Awaited<ReturnType<Submitter["submit"]>>;
const BUSY: Outcome = {
  status: "not-sent",
  stage: "relayer",
  detail: "busy: later",
};

const said = (o: Promise<unknown>): Promise<string> =>
  o.then(
    (v) =>
      JSON.stringify(v, (_, x: unknown) =>
        typeof x === "bigint" ? `${x}` : x,
      ),
    (e: Error) => e.message,
  );

describe("A visitor asks again on a real pool", function () {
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

  it("a refused cash out that lands while it is asked again is paid once", async function () {
    let late: { to: string; data: string } | null = null;
    let turn = 0;
    const wallet = await open({
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          if (++turn === 1) {
            late = call;
            return BUSY;
          }
          if (late !== null) {
            const first: { to: string; data: string } = late;
            late = null;
            await land(first);
          }
          // An honest relayer runs the call first and names the pool's error.
          try {
            await relayer.call({ to: call.to, data: call.data });
          } catch (cause) {
            const name = rp.pool.interface.parseError(
              (cause as { data: string }).data,
            )?.name;
            console.log(`the relayer refuses: ${name}`);
            return {
              status: "not-sent",
              stage: "relayer",
              detail: String(name),
              ...(name === undefined ? {} : { errorName: name }),
            };
          }
          return land(call);
        },
      },
    });
    await wallet.shield("REAL", 100n);
    await wallet.shield("REAL", 50n);
    await rp.pool.connect(relayer).checkpoint();
    const to = ethers.Wallet.createRandom().address;
    console.log(await said(wallet.cashOut("REAL", 40n, to)));
    console.log("pending():", await wallet.pending());
    console.log(await said(wallet.cashOut("REAL", 40n, to)));
    const paid = await rp.token.balanceOf(to);
    console.log(`asked to cash out 40, paid out ${paid}`);
    expect(paid).to.equal(40n);
  });

  it("a cash out to someone else goes through after a refused one was asked again", async function () {
    let turn = 0;
    const wallet = await open({
      submitter: {
        sender: "relayer",
        submit: async (call) => (++turn === 1 ? BUSY : land(call)),
      },
    });
    await wallet.shield("REAL", 100n);
    await rp.pool.connect(relayer).checkpoint();
    const [alice, bob] = [1, 2].map(() => ethers.Wallet.createRandom().address);
    console.log(await said(wallet.cashOut("REAL", 40n, alice)));
    console.log(await said(wallet.cashOut("REAL", 40n, alice)));
    const answer = await said(wallet.cashOut("REAL", 10n, bob));
    console.log(`to bob: ${answer}`);
    console.log(`bob holds ${await rp.token.balanceOf(bob)}`);
    expect(answer).to.match(/"paid"/);
  });

  it("a shield beside a slow pending() takes the tokens once", async function () {
    let hold = false;
    let release = (): void => undefined;
    let reach = (): void => undefined;
    const reached = new Promise<void>((r) => (reach = r));
    const slow = new Proxy(node, {
      get: (target, prop) => {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") return value;
        return async (...args: unknown[]) => {
          if (
            hold &&
            prop === "send" &&
            args[0] === "eth_getBlockByNumber" &&
            String((args[1] as unknown[])[0]).startsWith("0x")
          ) {
            hold = false;
            const opened = new Promise<void>((r) => (release = r));
            reach();
            await opened;
          }
          return (await value.apply(target, args)) as unknown;
        };
      },
    });
    const wallet = await open({ provider: slow });
    const account = (deposit: AccountSigner["sendTransaction"]) =>
      wallet.connect({
        provider: node,
        getAddress: () => user.getAddress(),
        sendTransaction: (tx) =>
          tx.to === address ? user.sendTransaction(tx) : deposit(tx),
      } as AccountSigner);
    // The first one never reaches a block, and expires.
    await account(() => Promise.resolve({ hash: `0x${"ab".repeat(32)}` }));
    console.log(await said(wallet.shield("REAL", 100n)));
    await mine(400, { interval: 12 });
    const before = await rp.token.balanceOf(user.address);
    hold = true;
    const poll = said(wallet.pending());
    await reached;
    await account(async (tx) => {
      release();
      await poll;
      return user.sendTransaction(tx);
    });
    const first = await said(wallet.shield("REAL", 100n));
    const told = await wallet.pending();
    console.log(`shield: ${first}\npending():`, told);
    if (!/txHash/.test(first) && told === null)
      console.log(`again: ${await said(wallet.shield("REAL", 100n))}`);
    const taken = before - (await rp.token.balanceOf(user.address));
    console.log(`asked to shield 100, the account paid ${taken}`);
    expect(taken).to.equal(100n);
  });
});
