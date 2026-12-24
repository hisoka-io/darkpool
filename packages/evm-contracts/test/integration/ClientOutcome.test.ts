import { expect } from "chai";
import { ethers } from "hardhat";
import type { TransactionRequest } from "ethers";
import { takeSnapshot, time } from "@nomicfoundation/hardhat-network-helpers";
import { HowlClient, type LandedAction } from "@hisoka/wallet-runtime/client";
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

// What the client says a registration came to when its answer was lost, and how long a payment to an address that
// expires may still land. The client reads the chain before it reports, so nobody pays twice.
const AMOUNT = 1_000n;

describe("What the client reports of an action", function () {
  this.timeout(3_600_000);

  let p: ClientPool;
  let payeeClient: HowlClient;
  let payee: PaymentAddress;
  let base: Awaited<ReturnType<typeof takeSnapshot>>;

  const { provider } = ethers;
  const nonce = () => provider.getTransactionCount(p.user.address);
  const noteOf = async (client: HowlClient, landed: LandedAction) => {
    const note = HowlClient.unspent(await client.sync()).find(
      (n) => n.leaf === landed.minted[0].leaf,
    );
    if (note === undefined) throw new Error("the note is not restored");
    return note;
  };
  const received = async () =>
    HowlClient.unspent(await payeeClient.sync()).map((n) => n.note.value);

  before(async function () {
    p = await deployClientPool();
    payeeClient = await p.open(p.rival, RIVAL_SEED);
    payee = (await payeeClient.nextAddress(await payeeClient.sync())).address;
    base = await takeSnapshot();
  });
  afterEach(async () => base.restore());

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
      expect(err.code).to.equal("SUBMISSION");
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
        expect(first.code).to.equal("SUBMISSION");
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
        expect(first.code).to.equal("SUBMISSION");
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
  });

  describe("of a payment to an address that expires", function () {
    const paidUntil = async (
      left: bigint,
      lifetime?: bigint,
    ): Promise<{ readonly bound: bigint; readonly expiry: bigint }> => {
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
      const at = (await noteOf(client, await client.deposit(p.token, AMOUNT)))
        .leafIndex;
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
