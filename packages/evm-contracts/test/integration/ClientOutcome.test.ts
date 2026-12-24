import { expect } from "chai";
import { ethers, network } from "hardhat";
import type {
  Signer,
  TransactionReceipt,
  TransactionRequest,
  TransactionResponse,
} from "ethers";
import { takeSnapshot, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  type ClientProvider,
  HowlClient,
  type LandedAction,
  runUserPath,
} from "@hisoka/wallet-runtime/client";
import {
  DARK_POOL_INTERFACE,
  DirectSubmitter,
  revertData,
  type SubmitterPort,
} from "@hisoka/wallet-runtime";
import type { PaymentAddress } from "@hisoka/wallets/keys";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import {
  type ClientPool,
  clientRefusal,
  deployClientPool,
  RIVAL_SEED,
  sendingThrough,
  USER_SEED,
} from "../helpers/clientPool";
import { poolGuards } from "../helpers/poolGuards";

// What the client says an action came to: a relayed action names no sender, so anyone may land a copy of it first, and a
// lost answer says nothing about the chain. The client reads the chain before it reports, so nobody pays twice.
const AMOUNT = 1_000n;
const GAS = 5_000_000n;
const FEES = {
  maxPriorityFeePerGas: 1_000_000_000n,
  maxFeePerGas: 900_000_000_000n,
};

describe("What the client reports of an action", function () {
  this.timeout(3_600_000);

  let p: ClientPool;
  let payeeClient: HowlClient;
  let payee: PaymentAddress;
  let base: Awaited<ReturnType<typeof takeSnapshot>>;
  const recipient = ethers.Wallet.createRandom().address;

  const { provider } = ethers;
  const names = (tx: TransactionRequest) =>
    p.rp.pool.interface.parseTransaction({ data: String(tx.data) })?.name;
  const nonce = () => provider.getTransactionCount(p.user.address);
  const allowance = () => p.rp.token.allowance(p.user.address, p.config.pool);

  /** Sends what `send` sends into one block, in the order of their tips. */
  const inOneBlock = async <T>(send: () => Promise<T>): Promise<T> => {
    await network.provider.send("evm_setAutomine", [false]);
    try {
      const sent = await send();
      await network.provider.send("evm_mine", []);
      return sent;
    } finally {
      await network.provider.send("evm_setAutomine", [true]);
    }
  };
  const copyOf = (tx: TransactionRequest, tip = 50_000_000_000n) =>
    p.rival.sendTransaction({
      to: tx.to,
      data: tx.data,
      gasLimit: GAS,
      ...FEES,
      maxPriorityFeePerGas: tip,
    });
  /** The user's signer, with the first `action` it sends going through `send`. */
  const interceptingFirst = (
    action: string,
    send: (tx: TransactionRequest) => Promise<unknown>,
  ) => {
    let done = false;
    return sendingThrough(p.user, (tx) => {
      if (done || names(tx) !== action) return p.user.sendTransaction(tx);
      done = true;
      return send(tx) as Promise<TransactionResponse>;
    });
  };
  /** A relayer on the user's account; the first `action` it is handed goes through `send`, and its node answers through
   *  `rpc`. */
  const relaying = (
    action: string,
    send: (tx: TransactionRequest) => Promise<unknown>,
    rpc: (method: string, params: readonly unknown[]) => Promise<unknown> = (
      method,
      params,
    ) => provider.send(method, [...params]),
  ): SubmitterPort => {
    const signer = interceptingFirst(action, send);
    return new DirectSubmitter({
      rpc,
      from: p.user.address,
      sendTransaction: async ({ to, data, gas }) =>
        (await signer.sendTransaction({ to, data, gasLimit: gas })).hash,
      sender: "relayer",
      pollIntervalMs: 20,
      receiptTimeoutMs: 2_000,
    });
  };
  const sending = (tx: TransactionRequest) => p.user.sendTransaction(tx);
  /** `signer` on a node of its own. */
  const onNode = (signer: Signer, node: ClientProvider): Signer =>
    new Proxy(signer, {
      get(target, prop) {
        if (prop === "provider") return node;
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const watching = (
    changes: Record<string, (...args: unknown[]) => Promise<unknown>>,
  ) =>
    new Proxy(provider, {
      get(target, prop) {
        if (typeof prop === "string" && prop in changes) return changes[prop];
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    }) as unknown as ClientProvider;

  const noteOf = async (client: HowlClient, landed: LandedAction, i = 0) => {
    const note = HowlClient.unspent(await client.sync()).find(
      (n) => n.leaf === landed.minted[i].leaf,
    );
    if (note === undefined) throw new Error("the note is not restored");
    return note;
  };
  /** The leaf of a fresh deposit of `client`, or of another session on the same seed: a session pays only from notes
   *  made while it was open, and splits, joins and withdraws any. */
  const funded = async (client?: HowlClient) => {
    const by = client ?? (await p.open(p.user, USER_SEED));
    return (await noteOf(by, await by.deposit(p.token, AMOUNT))).leafIndex;
  };
  const noAllowance = async () =>
    (await p.rp.token.approve(p.config.pool, 0n)).wait();
  const received = async () =>
    HowlClient.unspent(await payeeClient.sync()).map((n) => n.note.value);

  before(async function () {
    p = await deployClientPool();
    payeeClient = await p.open(p.rival, RIVAL_SEED);
    payee = (await payeeClient.nextAddress(await payeeClient.sync())).address;
    base = await takeSnapshot();
  });
  afterEach(async () => base.restore());

  describe("when its own transaction is not the one that landed", function () {
    it("returns a relayed payment whose copy was mined first in the same block, which pays once", async function () {
      let copy = "";
      const client = await p.open(p.user, USER_SEED, {
        submitter: relaying("privateTransfer", (tx) =>
          inOneBlock(async () => {
            copy = (await copyOf(tx)).hash;
            return p.user.sendTransaction({ ...tx, ...FEES });
          }),
        ),
      });
      const at = await funded(client);
      const paid = await client.transfer(at, payee, 300n, [1n, 2n]);
      expect(paid.txHash).to.equal(copy);
      const receipt = await provider.getTransactionReceipt(copy);
      expect(paid.blockNumber).to.equal(receipt?.blockNumber);
      expect(paid.gasUsed).to.equal(null);
      expect(await received()).to.deep.equal([300n]);
      const change = await noteOf(client, paid);
      expect(change.note.value).to.equal(700n);
      await client.transfer(change.leafIndex, payee, 1n, [1n, 2n]);
    });

    it("returns each relayed spend whose copy was mined before the simulation", async function () {
      let copies = 0;
      const client = await p.open(p.user, USER_SEED, {
        submitter: relaying("none", sending, async (method, params) => {
          const [tx] = params as [TransactionRequest | undefined];
          const name =
            method === "eth_call" && tx?.data ? names(tx) : undefined;
          if (
            name !== undefined &&
            ["privateTransfer", "split", "join", "withdraw"].includes(name)
          ) {
            copies++;
            await (await copyOf(tx!)).wait();
          }
          return provider.send(method, [...params]);
        }),
      });
      const at = await funded(client);
      const paid = await client.transfer(at, payee, 300n, [1n, 2n]);
      const halves = await client.split(
        (await noteOf(client, paid)).leafIndex,
        400n,
      );
      const joined = await client.join(
        (await noteOf(client, halves)).leafIndex,
        (await noteOf(client, halves, 1)).leafIndex,
      );
      const out = await client.withdraw(
        (await noteOf(client, joined)).leafIndex,
        50n,
        recipient,
      );
      expect(copies).to.equal(4);
      for (const { txHash } of [paid, halves, joined, out])
        expect((await provider.getTransaction(txHash))?.from).to.equal(
          p.rival.address,
        );
      expect(out.payout).to.equal(null);
      expect(await p.rp.token.balanceOf(recipient)).to.equal(50n);
    });

    it("calls a spend whose copy a node behind does not show yet unknown", async function () {
      let behind: string | null = null;
      const client = await p.open(p.user, USER_SEED, {
        receiptTimeoutMs: 500,
        provider: watching({
          send: async (method, params) =>
            method === "eth_blockNumber" && behind !== null
              ? behind
              : provider.send(method as string, params as unknown[]),
        }),
        submitter: relaying("none", sending, async (method, params) => {
          const [tx] = params as [TransactionRequest | undefined];
          if (method === "eth_call" && tx?.data && names(tx) === "split") {
            behind = ethers.toQuantity(await provider.getBlockNumber());
            await (await copyOf(tx)).wait();
          }
          return provider.send(method, [...params]);
        }),
      });
      const at = await funded();
      const err = await clientRefusal(client.split(at, 1n));
      expect(err.code).to.equal("UNCONFIRMED");
      expect(err.message).to.match(
        /the pool says its note is spent, and no node shows by what yet/,
      );
    });

    it("lets no other account land a deposit or a spend of the wallet's own account", async function () {
      await (
        await p.rp.token.connect(p.rival).approve(p.config.pool, AMOUNT)
      ).wait();
      const refused: string[] = [];
      const client = await p.open(
        sendingThrough(p.user, async (tx) => {
          if (tx.to === p.config.pool && names(tx) !== "checkpoint")
            await provider
              .call({ to: tx.to, data: tx.data, from: p.rival.address })
              .catch((cause: unknown) =>
                refused.push(
                  DARK_POOL_INTERFACE.parseError(revertData(cause) ?? "0x")
                    ?.name ?? "",
                ),
              );
          return p.user.sendTransaction(tx);
        }),
        USER_SEED,
      );
      await client.split(await funded(client), 1n);
      expect(refused).to.deep.equal(["SubmitterMismatch", "SubmitterMismatch"]);
    });

    it("says the note went to another action, also when that one left the same change", async function () {
      const other = ethers.Wallet.createRandom().address;
      const at = await funded();
      const client = await p.open(
        interceptingFirst("withdraw", async (tx) => {
          const earlier = await p.open(p.user, USER_SEED);
          await earlier.withdraw(at, 40n, other);
          return p.user.sendTransaction({ ...tx, gasLimit: GAS });
        }),
        USER_SEED,
      );
      const err = await clientRefusal(client.withdraw(at, 40n, recipient));
      expect(err.code).to.equal("NOTE_SPENT");
      expect(err.message).to.match(
        /another action spent its note in .* can no longer land; look at what/,
      );
      expect(await p.rp.token.balanceOf(recipient)).to.equal(0n);
      expect(await p.rp.token.balanceOf(other)).to.equal(40n);
      const again = await clientRefusal(client.withdraw(at, 40n, recipient));
      expect(again.code).to.equal("NOTE_SELECTION");
      expect(again.context.spentIn).to.equal(err.context.spentIn);
    });

    it("says so when only the second note of a join went", async function () {
      const honest = await p.open(p.user, USER_SEED);
      const halves = await honest.split(await funded(), 400n);
      const x = (await noteOf(honest, halves)).leafIndex;
      const y = (await noteOf(honest, halves, 1)).leafIndex;
      const client = await p.open(
        interceptingFirst("join", async (tx) => {
          await honest.split(y, 1n);
          // Mined and reverted, so the account's node has a receipt that says so.
          return inOneBlock(() =>
            p.user.sendTransaction({ ...tx, gasLimit: GAS }),
          );
        }),
        USER_SEED,
      );
      const err = await clientRefusal(client.join(x, y));
      expect(err.code).to.equal("NOTE_SPENT");
    });
  });

  describe("when no answer came", function () {
    it("calls a payment nothing on chain shows unknown, and names it once it landed", async function () {
      let held: TransactionRequest | null = null;
      const client = await p.open(
        interceptingFirst("privateTransfer", async (tx) => {
          held = tx;
          return { hash: ethers.id("never broadcast") };
        }),
        USER_SEED,
        { receiptTimeoutMs: 300 },
      );
      const at = await funded(client);
      const err = await clientRefusal(
        client.transfer(at, payee, 300n, [1n, 2n]),
      );
      expect(err.code).to.equal("UNCONFIRMED");
      expect(err.context.status).to.equal("unknown");
      expect(err.message).to.match(/has not shown on chain yet .* lands by/);
      expect(err.message).not.to.match(/fail|revert/);

      const late = await p.user.sendTransaction(held!);
      const again = await clientRefusal(
        client.transfer(at, payee, 300n, [1n, 2n]),
      );
      expect(again.code).to.equal("EARLIER_LANDED");
      expect(again.context.txHash).to.equal(late.hash);
      expect(await received()).to.deep.equal([300n]);
    });

    it("returns a deposit and a payment that landed though the signer or the node lost the answer", async function () {
      let lost = 0;
      let paying = false;
      const client = await p.open(
        onNode(
          interceptingFirst("deposit", async (tx) => {
            await p.user.sendTransaction(tx);
            lost++;
            throw new Error("the connection dropped after the broadcast");
          }),
          watching({
            send: async (method, params) => {
              const answer = (await provider.send(
                method as string,
                params as unknown[],
              )) as unknown;
              if (!paying || method !== "eth_getTransactionReceipt")
                return answer;
              lost++;
              return { status: "0x1", blockNumber: null };
            },
          }),
        ),
        USER_SEED,
      );
      const at = await funded(client);
      paying = true;
      const paid = await client.transfer(at, payee, 300n, [1n, 2n]);
      expect(lost).to.equal(2);
      expect((await provider.getTransaction(paid.txHash))?.from).to.equal(
        p.user.address,
      );
      expect(await received()).to.deep.equal([300n]);
    });

    it("takes no second deposit while an earlier one may still land, and names the earlier one once it landed", async function () {
      await (await p.rp.token.approve(p.config.pool, 3n * AMOUNT)).wait();
      let held: TransactionRequest | null = null;
      const client = await p.open(
        interceptingFirst("deposit", async (tx) => {
          held = tx;
          throw new Error("timed out");
        }),
        USER_SEED,
      );
      const sent = await nonce();
      const err = await clientRefusal(client.deposit(p.token, AMOUNT));
      expect(err.code).to.equal("UNCONFIRMED");
      expect(err.message).to.match(/the wallet starts nothing new until then/);
      const second = await clientRefusal(client.deposit(p.token, AMOUNT));
      expect(second.code).to.equal("ACTION_OPEN");
      expect(await nonce()).to.equal(sent);

      const late = await p.user.sendTransaction(held!);
      await late.wait();
      const again = await clientRefusal(client.deposit(p.token, AMOUNT));
      expect(again.code).to.equal("EARLIER_LANDED");
      expect(again.context.txHash).to.equal(late.hash);
      const notes = HowlClient.unspent(await client.sync());
      expect(notes.map((n) => n.note.value)).to.deep.equal([AMOUNT]);
    });

    it("keeps the first outcome when the chain cannot be read after it", async function () {
      let down = false;
      const reading = {
        receiptTimeoutMs: 5_000,
        provider: watching({
          getLogs: async (filter) => {
            if (down) throw new Error("rate limited");
            return provider.getLogs(filter as { address: string[] });
          },
        }),
      };
      const reverts = (tx: TransactionRequest) => {
        down = true;
        return inOneBlock(() =>
          p.user.sendTransaction({ ...tx, gasLimit: 300_000n }),
        );
      };
      const own = await p.open(
        interceptingFirst("privateTransfer", reverts),
        USER_SEED,
        reading,
      );
      const final = await clientRefusal(
        own.transfer(await funded(own), payee, 300n, [1n, 2n]),
      );
      expect(final.code).to.equal("SUBMISSION");
      expect(final.message).to.match(/transfer: reverted: /);

      down = false;
      const relayed = await p.open(p.user, USER_SEED, {
        ...reading,
        submitter: relaying("privateTransfer", reverts),
      });
      const err = await clientRefusal(
        relayed.transfer(await funded(relayed), payee, 300n, [1n, 2n]),
      );
      expect(err.code).to.equal("UNCONFIRMED");
      expect(err.context.status).to.equal("reverted");
    });

    it("returns a landed withdraw whose receipt cannot be read, with its payout from the log", async function () {
      const at = await funded();
      const client = await p.open(
        onNode(p.user, watching({ getTransactionReceipt: async () => null })),
        USER_SEED,
        { receiptTimeoutMs: 2_000 },
      );
      const out = await client.withdraw(at, 40n, recipient);
      expect(out.gasUsed).to.equal(null);
      expect(out.payout).to.equal(null);
      expect(
        (await provider.getTransactionReceipt(out.txHash))?.status,
      ).to.equal(1);
    });

    it("still says reverted, and only then, when the action reverted and nothing landed", async function () {
      const client = await p.open(
        interceptingFirst("privateTransfer", (tx) =>
          inOneBlock(() =>
            p.user.sendTransaction({ ...tx, gasLimit: 300_000n }),
          ),
        ),
        USER_SEED,
      );
      const at = await funded(client);
      const err = await clientRefusal(
        client.transfer(at, payee, 300n, [1n, 2n]),
      );
      expect(err.code).to.equal("SUBMISSION");
      expect(err.message).to.match(/transfer: reverted: /);
      await client.transfer(at, payee, 300n, [1n, 2n]);
      expect(await received()).to.deep.equal([300n]);
    });

    it("says that a spend the relayer refused may still land, and names it once somebody sent it", async function () {
      let held: TransactionRequest | null = null;
      const client = await p.open(p.user, USER_SEED, {
        submitter: relaying("split", async (tx) => {
          held = tx;
          throw Object.assign(new Error("refused"), { code: 4001 });
        }),
      });
      const at = await funded();
      const err = await clientRefusal(client.split(at, 1n));
      expect(err.code).to.equal("SUBMISSION");
      expect(err.message).to.match(
        /not-sent: refused; .* from the same note, .* may still send it/,
      );
      const copy = await copyOf(held!);
      await copy.wait();
      const again = await clientRefusal(client.split(at, 1n));
      expect(again.code).to.equal("NOTE_SELECTION");
      expect(again.context.spentIn).to.equal(copy.hash);
    });
  });

  describe("of a transaction it builds itself", function () {
    it("calls a lost receipt an unknown outcome, not a revert", async function () {
      await noAllowance();
      const client = await p.open(
        onNode(
          p.user,
          watching({
            getTransactionReceipt: async () => {
              throw new Error("socket hang up");
            },
          }),
        ),
        USER_SEED,
        { receiptTimeoutMs: 400 },
      );
      const err = await clientRefusal(client.deposit(p.token, AMOUNT));
      expect(err.code).to.equal("UNCONFIRMED");
      expect(err.message).to.match(/approve: .* outcome is unknown .*hang up/);
      expect(err.message).not.to.match(/revert/);
      expect(await allowance()).to.equal(AMOUNT);
    });

    it("reads a receipt of a revert as a revert", async function () {
      await noAllowance();
      const starved = await p.open(
        sendingThrough(p.user, (tx) =>
          inOneBlock(() =>
            p.user.sendTransaction({ ...tx, gasLimit: 23_000n }),
          ),
        ),
        USER_SEED,
      );
      const real = await clientRefusal(starved.deposit(p.token, AMOUNT));
      expect(real.code).to.equal("SUBMISSION");
      expect(real.message).to.match(/approve: .* reverted on chain/);
    });

    it("goes on under the new hash when the user sped the transaction up", async function () {
      await noAllowance();
      let first = true;
      const client = await p.open(
        sendingThrough(p.user, async (tx) => {
          if (!first) return p.user.sendTransaction(tx);
          first = false;
          return inOneBlock(async () => {
            const sent = await p.user.sendTransaction({ ...tx, ...FEES });
            await p.user.sendTransaction({
              ...tx,
              ...FEES,
              nonce: sent.nonce,
              maxPriorityFeePerGas: 5_000_000_000n,
              maxFeePerGas: 1_900_000_000_000n,
            });
            return sent;
          });
        }),
        USER_SEED,
      );
      const landed = await client.deposit(p.token, AMOUNT);
      expect((await noteOf(client, landed)).note.value).to.equal(AMOUNT);
    });

    it("says a transaction the user replaced can no longer land, and reads a replacement that reverted as reverted", async function () {
      for (const [change, text] of [
        [
          { to: p.user.address, data: "0x", gasLimit: 21_000n },
          /can no longer land, since its account sent 0x\w+ in its place/,
        ],
        [{ gasLimit: 23_000n }, /sent in place of 0x\w+, reverted on chain/],
      ] as const) {
        await noAllowance();
        const seen: string[] = [];
        let replaced: Promise<TransactionReceipt | null> | null = null;
        const client = await p.open(
          onNode(
            sendingThrough(p.user, async (tx) => {
              await network.provider.send("evm_setAutomine", [false]);
              const sent = await p.user.sendTransaction({ ...tx, ...FEES });
              // Once the client has asked for the first one.
              replaced = (async () => {
                while (!seen.includes(sent.hash))
                  await new Promise((resolve) => setTimeout(resolve, 20));
                const next = await p.user.sendTransaction({
                  ...tx,
                  ...change,
                  nonce: sent.nonce,
                  maxPriorityFeePerGas: 5_000_000_000n,
                  maxFeePerGas: 1_900_000_000_000n,
                });
                await network.provider.send("evm_mine", []);
                return next.wait().catch(() => null);
              })();
              return sent;
            }),
            watching({
              getTransaction: async (hash) => {
                const tx = await provider.getTransaction(hash as string);
                seen.push(hash as string);
                return tx;
              },
            }),
          ),
          USER_SEED,
        );
        try {
          const err = await clientRefusal(client.deposit(p.token, AMOUNT));
          expect(err.code).to.equal("SUBMISSION");
          expect(err.message).to.match(text);
          expect(await allowance()).to.equal(0n);
        } finally {
          await replaced;
          await network.provider.send("evm_setAutomine", [true]);
        }
      }
    });

    it("stops waiting after the receipt timeout", async function () {
      await noAllowance();
      const client = await p.open(
        sendingThrough(p.user, async (tx) => {
          await network.provider.send("evm_setAutomine", [false]);
          return p.user.sendTransaction(tx);
        }),
        USER_SEED,
        { receiptTimeoutMs: 400 },
      );
      try {
        const err = await clientRefusal(client.deposit(p.token, AMOUNT));
        expect(err.code).to.equal("UNCONFIRMED");
        expect(err.message).to.match(/approve: .* is not in a block yet/);
      } finally {
        await network.provider.send("evm_setAutomine", [true]);
      }
    });

    it("keeps its failure when the chain cannot be read after it", async function () {
      // The first deposit saves a root when the last one is ten minutes old, so the second needs one.
      await funded();
      const at = await funded();
      let down = false;
      const client = await p.open(
        interceptingFirst("checkpoint", async () => {
          down = true;
          throw new Error("socket hang up");
        }),
        USER_SEED,
        {
          provider: watching({
            call: async (tx) => {
              if (down) throw new Error("rate limited");
              return provider.call(tx as TransactionRequest);
            },
          }),
        },
      );
      const err = await clientRefusal(client.split(at, 1n));
      expect(err.code).to.equal("UNCONFIRMED");
      expect(err.message).to.match(/checkpoint: .*hang up.*rate limited/);
    });
  });

  describe("of a registration", function () {
    /** A client whose first registration lands, is followed by another account's, and comes back as an error. */
    const registeredThenLost = async () => {
      const rival = await p.open(p.rival, RIVAL_SEED);
      let first = true;
      return p.open(
        sendingThrough(p.user, async (tx) => {
          const sent = await p.user.sendTransaction(tx);
          if (!first) return sent;
          first = false;
          await sent.wait();
          await rival.registerAccount();
          throw new Error("socket hang up");
        }),
        USER_SEED,
      );
    };

    for (const slot of [undefined, 1234n])
      it(`finds the wallet's own account ${slot === undefined ? "at a random slot" : "at the slot it named"} after the keystore moved on, and pays for no second`, async function () {
        const client = await registeredThenLost();
        const paid = await nonce();
        const err = await clientRefusal(client.registerAccount(slot));
        expect(err.code).to.equal("EARLIER_LANDED");
        expect(err.message).to.match(/is registered at slot \d+, though/);
        expect(await nonce()).to.equal(paid + 1);
        const accounts = (await client.sync()).restored.keystoreAccounts;
        expect(accounts).to.have.length(1);
        expect(accounts[0].leaf.accountId.toString()).to.equal(
          err.context.accountId,
        );
        await client.settleAccount(accounts[0].leaf.accountId);
        const again = await clientRefusal(
          client.registerAccount(accounts[0].slot),
        );
        expect(again.code).to.equal("EARLIER_LANDED");
        expect(again.message).to.match(/already holds this wallet's account/);
        expect(await nonce()).to.equal(paid + 1);
      });

    it("names a registration that landed after its answer was given up, and pays for a second only when asked again", async function () {
      let held: TransactionRequest | null = null;
      const client = await p.open(
        sendingThrough(p.user, async (tx) => {
          if (held !== null) return p.user.sendTransaction(tx);
          held = tx;
          throw new Error("timed out");
        }),
        USER_SEED,
      );
      const err = await clientRefusal(client.registerAccount());
      expect(err.code).to.equal("UNCONFIRMED");
      await (await p.user.sendTransaction(held!)).wait();
      const again = await clientRefusal(client.registerAccount());
      expect(again.code).to.equal("EARLIER_LANDED");
      expect(again.message).to.match(/earlier attempt that got no answer/);
      const [first] = (await client.sync()).restored.keystoreAccounts;
      expect(again.context.accountId).to.equal(first.leaf.accountId.toString());
      expect((await client.registerAccount()).n).to.equal(first.n + 1n);
    });

    it("sends no second registration while the first is in no block yet", async function () {
      const client = await p.open(p.user, USER_SEED, {
        receiptTimeoutMs: 500,
      });
      const waiting = async (): Promise<number> =>
        Number(
          await provider.send("eth_getBlockTransactionCountByNumber", [
            "pending",
          ]),
        );
      await provider.send("evm_setAutomine", [false]);
      try {
        const first = await clientRefusal(client.registerAccount());
        expect(first.code).to.equal("UNCONFIRMED");
        expect(first.message).to.match(/is not in a block yet/);
        expect(await waiting()).to.equal(1);
        const second = await clientRefusal(client.registerAccount());
        expect(second.code).to.equal("UNCONFIRMED");
        expect(second.context.txHash).to.equal(first.context.txHash);
        expect(await waiting()).to.equal(1);
      } finally {
        await provider.send("evm_setAutomine", [true]);
      }
      await provider.send("evm_mine", []);
      const landed = await clientRefusal(client.registerAccount());
      expect(landed.code).to.equal("EARLIER_LANDED");
      expect((await client.sync()).restored.keystoreAccounts).to.have.length(1);
    });

    it("sends a registration again once the node has dropped its transaction", async function () {
      const client = await p.open(p.user, USER_SEED, {
        receiptTimeoutMs: 500,
      });
      await provider.send("evm_setAutomine", [false]);
      let dropped = "";
      try {
        const first = await clientRefusal(client.registerAccount());
        expect(first.code).to.equal("UNCONFIRMED");
        dropped = first.context.txHash;
        await provider.send("hardhat_dropTransaction", [dropped]);
      } finally {
        await provider.send("evm_setAutomine", [true]);
      }
      const done = await client.registerAccount();
      expect(done.txHash).to.not.equal(dropped);
      expect(done.n).to.equal(0n);
      expect((await client.sync()).restored.keystoreAccounts).to.have.length(1);
    });

    it("has the account on record before the prover sees it, and takes the same slot up again", async function () {
      const asked: bigint[] = [];
      const client = await p.open(p.user, USER_SEED, {
        prover: {
          ...LOCAL_PROVER,
          keystoreRegister: async (w) => {
            asked.push(w.slot);
            if (asked.length === 1) throw new Error("the prover went away");
            return LOCAL_PROVER.keystoreRegister(w);
          },
        },
      });
      const err = await clientRefusal(client.registerAccount());
      expect(err.code).to.equal("PROVER");
      expect(err.message).to.match(/the prover went away/);
      const done = await client.registerAccount();
      expect(asked).to.deep.equal([done.slot, done.slot]);
    });

    it("says a prover may have sent it", async function () {
      const client = await p.open(p.user, USER_SEED, {
        prover: {
          ...LOCAL_PROVER,
          keystoreRegister: async (w) => {
            const x = await LOCAL_PROVER.keystoreRegister(w);
            await (
              await p.rp.keystore
                .connect(p.rival)
                .register(x.proof, x.publicInputs)
            ).wait();
            return { proof: x.proof, publicInputs: x.publicInputs.slice(1) };
          },
        },
      });
      const err = await clientRefusal(client.registerAccount());
      expect(err.code).to.equal("PROOF_MISMATCH");
      expect(err.message).to.match(
        /this wallet did not send the keystore register, but .* sync before/,
      );
      const { accountId } = (await client.sync()).restored.keystoreAccounts[0]
        .leaf;
      const again = await clientRefusal(client.registerAccount());
      expect(again.code).to.equal("EARLIER_LANDED");
      expect(again.context.accountId).to.equal(accountId.toString());
    });
  });

  describe("of a withdraw past what the pool pays at once", function () {
    const DELAY = 86_400n;

    const limited = async (instant: bigint, daily: bigint) => {
      const [, , upgrader] = await ethers.getSigners();
      const queue = await (
        await ethers.getContractFactory("ExitQueue")
      ).deploy(p.config.pool, DELAY);
      const guards = poolGuards(p.rp.pool.connect(upgrader));
      await (await guards.setExitQueue(await queue.getAddress())).wait();
      await (await guards.setOutflowLimits(p.token, instant, daily)).wait();
      return queue;
    };

    it("names the payout the exit queue holds, warns before the proof, and the payout releases as it said", async function () {
      const at = await funded();
      const queue = await limited(100n, 1_000_000n);
      await time.increase(2 * 86_400);
      const lines: string[] = [];
      const client = await p.open(p.user, USER_SEED, {
        log: (line) => lines.push(line),
        prover: {
          ...LOCAL_PROVER,
          withdraw: (w) => (lines.push("proving"), LOCAL_PROVER.withdraw(w)),
        },
      });
      const out = await client.withdraw(at, 500n, recipient);
      const mined = await provider.getBlock(out.blockNumber);
      const releaseAt = BigInt(mined!.timestamp) + DELAY;
      expect(out.payout).to.deep.equal({
        queue: await queue.getAddress(),
        id: 0n,
        asset: p.token,
        recipient,
        value: 500n,
        releaseAt,
      });
      const told = lines.filter((l) => /exit queue|proving/.test(l));
      expect(told).to.have.length(3);
      expect(told[0]).to.match(/500 is above the 100 the pool still pays/);
      expect(told[1]).to.equal("proving");
      expect(told[2]).to.match(/500 waits in exit queue 0x\w+ as payout 0 /);
      expect(await p.rp.token.balanceOf(recipient)).to.equal(0n);
      await time.increaseTo(releaseAt);
      await (await queue.connect(p.rival).release(0n)).wait();
      expect(await p.rp.token.balanceOf(recipient)).to.equal(500n);

      const change = await noteOf(client, out);
      const small = await client.withdraw(change.leafIndex, 60n, recipient);
      expect(small.payout).to.equal(null);
    });

    it("reads the booking from the queue the pool had when the withdraw landed", async function () {
      const at = await funded();
      const queue = await limited(100n, 1_000_000n);
      await time.increase(2 * 86_400);
      let next = "";
      const client = await p.open(
        onNode(
          p.user,
          watching({
            getTransactionReceipt: async (hash) => {
              const tx = await provider.getTransaction(hash as string);
              if (tx !== null && names(tx) === "withdraw")
                next = await (await limited(100n, 1_000_000n)).getAddress();
              return provider.getTransactionReceipt(hash as string);
            },
          }),
        ),
        USER_SEED,
      );
      const { payout } = await client.withdraw(at, 500n, recipient);
      expect(await poolGuards(p.rp.pool).exitQueue()).to.equal(next);
      expect(payout).to.include({
        queue: await queue.getAddress(),
        value: 500n,
      });
    });

    it("gives the command line's report and progress the payout that waits", async function () {
      const queue = await limited(1n, 1_000_000n);
      const lines: string[] = [];
      // A window's entries add to what it pays at once, so the withdraw comes in the next one.
      const signer = sendingThrough(p.user, async (tx) => {
        const sent = await p.user.sendTransaction(tx);
        if (names(tx) === "join") await time.increase(86_400);
        return sent;
      });
      const open = () =>
        p.open(signer, USER_SEED, { log: (line) => lines.push(line) });
      const report = await runUserPath(
        await open(),
        open,
        { token: p.token, amount: 800n, recipient },
        (line) => lines.push(line),
      );
      const paidAt = (await provider.getBlock(
        report.steps.find((s) => s.name === "withdraw")!.blockNumber,
      ))!.timestamp;
      const payouts = report.steps.flatMap((s) => s.payout ?? []);
      expect(payouts).to.deep.equal([
        {
          paid: "0",
          booked: {
            queue: await queue.getAddress(),
            id: "0",
            value: "100",
            releaseAt: (BigInt(paidAt) + DELAY).toString(),
          },
        },
        { paid: "100", booked: null },
      ]);
      const told = lines.filter((l) =>
        /waits in exit queue .* payout 0 /.test(l),
      );
      expect(told).to.have.length(1);
    });

    it("says before the proof that the pool will refuse one that cannot wait in the queue", async function () {
      const at = await funded();
      const lines: string[] = [];
      const client = await p.open(p.user, USER_SEED, {
        log: (line) => lines.push(line),
      });
      const [, , upgrader] = await ethers.getSigners();
      const guards = poolGuards(p.rp.pool.connect(upgrader));
      await (await guards.setOutflowLimits(p.token, 100n, 1_000_000n)).wait();
      await time.increase(2 * 86_400);
      const unset = await clientRefusal(client.withdraw(at, 500n, recipient));
      expect(unset.message).to.match(/ExitQueueUnset/);
      expect(lines.join("\n")).to.match(/has no exit queue, so the pool ref/);

      lines.length = 0;
      await limited(100n, 1_000_000n);
      const coded = await clientRefusal(client.withdraw(at, 500n, p.token));
      expect(coded.code).to.equal("SUBMISSION");
      expect(lines.join("\n")).to.match(/a recipient with code is never paid/);
    });

    it("says before the proof that the pool will refuse one above the day's limit", async function () {
      const at = await funded();
      await limited(100n, 200n);
      await time.increase(2 * 86_400);
      const lines: string[] = [];
      const client = await p.open(p.user, USER_SEED, {
        log: (line) => lines.push(line),
      });
      const err = await clientRefusal(client.withdraw(at, 500n, recipient));
      expect(err.message).to.match(/DailyOutflowLimitReached/);
      expect(lines.join("\n")).to.match(
        /500 is above the 200 that can still leave .* refuses it until 20/,
      );
    });
  });

  describe("of a deposit's approval", function () {
    it("approves nothing for a proof the pool's verifier refuses", async function () {
      await (await p.rp.token.approve(p.config.pool, 0n)).wait();
      const client = await p.open(p.user, USER_SEED, {
        prover: {
          ...LOCAL_PROVER,
          deposit: async (w) => {
            const x = await LOCAL_PROVER.deposit(w);
            return { ...x, proof: new Uint8Array(x.proof.length) };
          },
        },
      });
      const sent = await nonce();
      const err = await clientRefusal(client.deposit(p.token, AMOUNT));
      expect(err.code).to.equal("PROOF_INVALID");
      expect(await nonce()).to.equal(sent);
      expect(await allowance()).to.equal(0n);
    });

    it("clears a smaller allowance first, and says what is left when the deposit does not follow", async function () {
      await (await p.rp.token.approve(p.config.pool, 7n)).wait();
      const approvals: bigint[] = [];
      const client = await p.open(
        sendingThrough(p.user, (tx) => {
          if (names(tx) === "deposit")
            throw Object.assign(new Error("refused"), { code: 4001 });
          const call = p.rp.token.interface.parseTransaction({
            data: String(tx.data),
          });
          approvals.push(call?.args[1] as bigint);
          return p.user.sendTransaction(tx);
        }),
        USER_SEED,
      );
      const err = await clientRefusal(client.deposit(p.token, AMOUNT));
      expect(approvals).to.deep.equal([0n, AMOUNT]);
      expect(err.code).to.equal("DECLINED");
      expect(err.context.allowance).to.equal(AMOUNT.toString());
      expect(err.message).to.match(
        /approval of 1000 was sent before it, .* is now 1000; approve 0/,
      );
    });

    it("says that the allowance was cleared, and what it is, when the approval after that fails", async function () {
      for (const [fails, code, text, left] of [
        [
          "refused",
          "DECLINED",
          /approve: your account did not send it \(refused\)/,
          0n,
        ],
        [
          "rate limited",
          "SUBMISSION",
          /approve: .* it was not sent \(.*rate limited/,
          0n,
        ],
        ["hang up", "UNCONFIRMED", /outcome is unknown \(.*hang up/, AMOUNT],
      ] as const) {
        await (await p.rp.token.approve(p.config.pool, 7n)).wait();
        let estimates = 0;
        let sends = 0;
        const client = await p.open(
          onNode(
            sendingThrough(p.user, async (tx) => {
              if (++sends === 2 && fails === "refused")
                throw Object.assign(new Error(fails), { code: 4001 });
              return p.user.sendTransaction(tx);
            }),
            watching({
              estimateGas: async (tx) => {
                if (++estimates === 2 && fails === "rate limited")
                  throw new Error(fails);
                return provider.estimateGas(tx as TransactionRequest);
              },
              getTransactionReceipt: async (hash) => {
                if (sends === 2 && fails === "hang up") throw new Error(fails);
                return provider.getTransactionReceipt(hash as string);
              },
            }),
          ),
          USER_SEED,
          { receiptTimeoutMs: 400 },
        );
        const err = await clientRefusal(client.deposit(p.token, AMOUNT));
        expect(err.code).to.equal(code);
        expect(err.message).to.match(
          new RegExp(
            `the allowance was set to 0 before it, .* is now ${left}(;|$)`,
          ),
        );
        expect(err.message).to.match(text);
        expect(err.message).not.to.match(/nothing was sent|revert/);
        expect(err.context.allowance).to.equal(left.toString());
        expect(await allowance()).to.equal(left);
        await base.restore();
      }
    });

    it("raises a smaller allowance directly on a token that refuses an approval of 0, and says so", async function () {
      const token = await (
        await ethers.getContractFactory("MockZeroApprovalRefusingERC20")
      ).deploy("Refusing", "RFS", 18);
      const address = await token.getAddress();
      await (await token.mint(p.user.address, AMOUNT)).wait();
      await (await token.approve(p.config.pool, 7n)).wait();
      const lines: string[] = [];
      const client = await p.open(p.user, USER_SEED, {
        log: (line) => lines.push(line),
      });
      const landed = await client.deposit(address, AMOUNT);
      expect((await noteOf(client, landed)).note.value).to.equal(AMOUNT);
      expect(await token.allowance(p.user.address, p.config.pool)).to.equal(0n);
      expect(lines.join("\n")).to.match(
        /refuses an approval of 0, so the allowance goes from 7 to 1000 /,
      );
    });
  });

  describe("of a payment to an address that expires", function () {
    const paidUntil = async (
      left: bigint,
      lifetime?: bigint,
    ): Promise<{ readonly bound: bigint; readonly expiry: bigint }> => {
      // A block at the chain's present time, which an earlier test may have moved.
      await network.provider.send("evm_mine", []);
      const client = await p.open(
        p.user,
        USER_SEED,
        lifetime === undefined
          ? {}
          : {
              prover: { ...LOCAL_PROVER, runsOn: "remote" },
              delegation: {
                actionLifetimeSeconds: lifetime,
                revealAccountSecret: false,
              },
            },
      );
      const at = await funded(client);
      const expiry = BigInt(await time.latest()) + left;
      const paid = await client.transfer(at, { ...payee, expiry }, 300n, [
        1n,
        2n,
      ]);
      const tx = await provider.getTransaction(paid.txHash);
      const call = p.rp.pool.interface.parseTransaction({ data: tx!.data });
      expect(await received()).to.deep.equal([300n]);
      return { bound: (call!.args[2] as { expiry: bigint }).expiry, expiry };
    };

    it("binds the address's expiry when this device proves, and when it comes before the delegation's", async function () {
      for (const lifetime of [undefined, 1_200n]) {
        const { bound, expiry } = await paidUntil(600n, lifetime);
        expect(bound).to.equal(expiry);
        await base.restore();
      }
    });

    it("binds the delegation's when that comes first", async function () {
      const { bound, expiry } = await paidUntil(86_400n, 600n);
      expect(bound > 0n && bound < expiry - 80_000n).to.equal(true);
    });
  });
});
