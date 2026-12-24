import { expect } from "chai";
import { ethers } from "hardhat";
import type { TransactionRequest } from "ethers";
import { mine, takeSnapshot } from "@nomicfoundation/hardhat-network-helpers";
import {
  type ClientProvider,
  HowlClient,
  type RegisteredAccount,
  runUserPath,
} from "@hisoka/wallet-runtime/client";
import type { RuntimeStore } from "@hisoka/wallet-runtime";
import {
  type ClientPool,
  clientRefusal,
  deployClientPool,
  RIVAL_SEED,
  sendingThrough,
  USER_SEED,
} from "../helpers/clientPool";

// Every keystore mutation names the keystore's one root, so a reorganisation that puts another one first undoes a
// registration, while a deposit to its account would still land. The client pays an account only once its registration
// is settled, and registers a displaced one again at its own slot and number. A spend started on one note never moves to
// another note that a reorganisation put at its leaf.
class MapStore implements RuntimeStore {
  readonly #entries = new Map<string, string>();
  async get(key: string): Promise<string | null> {
    return this.#entries.get(key) ?? null;
  }
  async set(key: string, value: string): Promise<void> {
    this.#entries.set(key, value);
  }
  async setMany(
    entries: readonly (readonly [string, string | null])[],
  ): Promise<void> {
    for (const [k, v] of entries)
      if (v === null) this.#entries.delete(k);
      else this.#entries.set(k, v);
  }
}

describe("The client across a reorganisation", function () {
  this.timeout(3_600_000);

  let p: ClientPool;
  let base: Awaited<ReturnType<typeof takeSnapshot>>;
  const recipient = ethers.Wallet.createRandom().address;

  before(async function () {
    p = await deployClientPool();
    base = await takeSnapshot();
  });
  afterEach(async () => base.restore());

  /** Drops every block since `base`, lets a rival register first, and mines past the old head. */
  const reorg = async (rivalSlot?: bigint) => {
    const head = await ethers.provider.getBlockNumber();
    await base.restore();
    await (await p.open(p.rival, RIVAL_SEED)).registerAccount(rivalSlot);
    await mine(head + 1);
  };
  const accountIds = async (client: HowlClient) =>
    (await client.sync()).restored.keystoreAccounts.map(
      (a) => a.leaf.accountId,
    );

  it("pays no account before its registration has the required depth", async function () {
    const client = await p.open(p.user, USER_SEED, { accountDepth: 5 });
    const { accountId } = await client.registerAccount();
    const eager = await p.open(p.user, USER_SEED, { accountDepth: 0 });
    const to = await eager.nextAddress(await eager.sync(), accountId);
    for (const act of [
      async () => client.nextAddress(await client.sync(), accountId),
      () => client.deposit(p.token, 100n, to),
    ]) {
      const err = await clientRefusal(act());
      expect(err.code).to.equal("NOTE_SELECTION");
      expect(err.message).to.match(/registration .* not settled/);
    }
    await mine(5);
    await client.settleAccount(accountId);
    await client.deposit(
      p.token,
      100n,
      await client.nextAddress(await client.sync(), accountId),
    );
    expect(HowlClient.unspent(await client.sync())).to.have.length(1);
  });

  it("reads the depth from the node's finalized block when none is configured for the chain", async function () {
    let finalized = 0;
    const provider = new Proxy(ethers.provider, {
      get(target, prop) {
        if (prop === "getBlock")
          return (tag: unknown) =>
            target.getBlock(
              (tag === "finalized" ? finalized : tag) as string | number,
            );
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    }) as unknown as ClientProvider;
    const client = await p.open(p.user, USER_SEED, {
      provider,
      accountDepth: "finalized",
    });
    const { accountId, blockNumber } = await client.registerAccount();
    for (finalized of [p.config.startBlock, blockNumber - 1])
      expect(
        (
          await clientRefusal(
            (async () => client.nextAddress(await client.sync(), accountId))(),
          )
        ).message,
      ).to.match(/not settled/);
    finalized = blockNumber;
    await client.nextAddress(await client.sync(), accountId);
  });

  it("registers a displaced account again at its slot and number, before the next new one, and spends from it", async function () {
    const client = await p.open(p.user, USER_SEED);
    const mine0 = await client.registerAccount();
    await reorg();
    expect(await accountIds(client)).to.deep.equal([]);
    const next = await client.registerAccount();
    expect(await accountIds(client)).to.have.members([
      mine0.accountId,
      next.accountId,
    ]);
    expect(next.n).to.equal(mine0.n + 1n);
    const paid = await client.deposit(
      p.token,
      500n,
      await client.nextAddress(await client.sync(), mine0.accountId),
    );
    const note = HowlClient.unspent(await client.sync()).find(
      (n) => n.leaf === paid.minted[0].leaf,
    );
    if (note === undefined) throw new Error("the deposit is not restored");
    await client.withdraw(note.leafIndex, 500n, recipient);
    expect(await p.rp.token.balanceOf(recipient)).to.equal(500n);
  });

  it("while it waits for the depth, and in a later session that shares its store", async function () {
    const store = new MapStore();
    const client = await p.open(p.user, USER_SEED, { store });
    const first: RegisteredAccount = await client.registerAccount();
    await reorg();
    await client.settleAccount(first.accountId);
    expect(await accountIds(client)).to.deep.equal([first.accountId]);

    await reorg();
    const later = await p.open(p.user, USER_SEED, { store });
    await later.settleAccount(first.accountId);
    expect(await accountIds(later)).to.deep.equal([first.accountId]);
  });

  it("brings back an account whose receipt the wallet never saw", async function () {
    let cut = true;
    const signer = sendingThrough(p.user, async (tx) => {
      const sent = await p.user.sendTransaction(tx);
      if (cut) throw new Error("the connection dropped after the broadcast");
      return sent;
    });
    const client = await p.open(signer, USER_SEED);
    const err = await clientRefusal(client.registerAccount());
    expect(err.message).to.match(/is registered at slot \d+, though/);
    cut = false;
    const accountId = BigInt(err.context.accountId);
    expect(await accountIds(client)).to.deep.equal([accountId]);
    await reorg();
    await client.settleAccount(accountId);
    expect(await accountIds(client)).to.deep.equal([accountId]);
  });

  it("registers a known slot and number by hand after the number was used at another slot", async function () {
    const lost = await (await p.open(p.user, USER_SEED)).registerAccount();
    await reorg();
    const client = await p.open(p.user, USER_SEED);
    const other = await client.registerAccount();
    expect(other.n).to.equal(lost.n);
    const back = await client.registerAccount(lost.slot, lost.n);
    expect(back.accountId).to.equal(lost.accountId);
    expect(await accountIds(client)).to.have.members([
      other.accountId,
      lost.accountId,
    ]);
  });

  it("says so when another account took the slot, and opens the next one under the free number", async function () {
    const client = await p.open(p.user, USER_SEED);
    const lost = await client.registerAccount();
    await reorg(lost.slot);
    const err = await clientRefusal(client.settleAccount(lost.accountId));
    expect(err.code).to.equal("CHAIN_STATE");
    expect(err.message).to.match(/slot \d+ .* another account/);
    const next = await client.registerAccount();
    expect(next.n).to.equal(lost.n);
    expect(next.slot).to.not.equal(lost.slot);
    expect(await accountIds(client)).to.deep.equal([next.accountId]);
  });

  it("an attempt the signer answered with an error is taken up again at the same slot and number", async function () {
    let refuse = true;
    const sent: string[] = [];
    const signer = sendingThrough(p.user, async (tx) => {
      sent.push(String(tx.data));
      if (refuse) throw new Error("the signer went away");
      return p.user.sendTransaction(tx);
    });
    const client = await p.open(signer, USER_SEED);
    expect((await clientRefusal(client.registerAccount())).code).to.equal(
      "OUTCOME_UNKNOWN",
    );
    refuse = false;
    const done = await client.registerAccount();
    const slotOf = (data: string) =>
      BigInt(
        (
          p.rp.keystore.interface.decodeFunctionData(
            "register",
            data,
          )[1] as string[]
        )[0],
      );
    expect(sent.map(slotOf)).to.deep.equal([done.slot, done.slot]);
    expect(await accountIds(client)).to.deep.equal([done.accountId]);
  });

  it("counts the depth from this account's own registration, not from an earlier one", async function () {
    await (await p.open(p.rival, RIVAL_SEED)).registerAccount();
    const client = await p.open(p.user, USER_SEED, { accountDepth: 5 });
    const { accountId } = await client.registerAccount();
    const next = async () => client.nextAddress(await client.sync(), accountId);
    await mine(4);
    expect((await clientRefusal(next())).message).to.match(/not settled/);
    await mine(1);
    await next();
  });

  it("gives out no address from a state read before the reorganisation", async function () {
    const client = await p.open(p.user, USER_SEED);
    const { accountId } = await client.registerAccount();
    const state = await client.sync();
    await client.nextAddress(state, accountId);
    await reorg();
    expect(
      (await clientRefusal(client.nextAddress(state, accountId))).message,
    ).to.match(/not settled/);
  });

  it("gives out no address when the node's header of the registration's block is not the block its rows came in", async function () {
    let moved = -1;
    const provider = new Proxy(ethers.provider, {
      get(target, prop) {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") return value;
        if (prop !== "getBlock") return value.bind(target);
        return async (tag: unknown, ...rest: unknown[]) => {
          const block = await target.getBlock(tag as number, ...(rest as []));
          if (block === null || tag !== moved) return block;
          return new Proxy(block, {
            get: (b, key) =>
              key === "hash" ? ethers.id("another block") : Reflect.get(b, key),
          });
        };
      },
    }) as unknown as ClientProvider;
    const client = await p.open(p.user, USER_SEED, { provider });
    const { accountId, blockNumber } = await client.registerAccount();
    await mine(1);
    const state = await client.sync();
    await client.nextAddress(state, accountId);
    moved = blockNumber;
    expect(
      (await clientRefusal(client.nextAddress(state, accountId))).message,
    ).to.match(/not settled/);
  });

  it("settles an account on a node that keeps no state of older blocks", async function () {
    const provider = new Proxy(ethers.provider, {
      get(target, prop) {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") return value;
        if (prop !== "call" && prop !== "getCode") return value.bind(target);
        return async (first: { blockTag?: unknown }, tag?: unknown) => {
          const at = prop === "call" ? first.blockTag : tag;
          if (typeof at === "number" && at < (await target.getBlockNumber()))
            throw new Error("missing trie node");
          return value.call(target, first, tag);
        };
      },
    }) as unknown as ClientProvider;
    const client = await p.open(p.user, USER_SEED, {
      provider,
      accountDepth: 5,
    });
    const { accountId } = await client.registerAccount();
    await mine(5);
    await client.settleAccount(accountId);
    await client.nextAddress(await client.sync(), accountId);
  });

  it("brings back an account that landed after the client gave up on it", async function () {
    let held: TransactionRequest | null = null;
    const signer = sendingThrough(p.user, async (tx) => {
      if (held !== null) return p.user.sendTransaction(tx);
      held = tx;
      throw new Error("timed out, still pending");
    });
    const client = await p.open(signer, USER_SEED);
    expect((await clientRefusal(client.registerAccount())).code).to.equal(
      "OUTCOME_UNKNOWN",
    );
    await (await p.user.sendTransaction(held!)).wait();
    const [accountId] = await accountIds(client);
    await reorg();
    expect(await accountIds(client)).to.deep.equal([]);
    await client.settleAccount(accountId);
    expect(await accountIds(client)).to.deep.equal([accountId]);
  });

  it("asks once for a registration the signer refuses, also when the keystore moves meanwhile", async function () {
    const rival = await p.open(p.rival, RIVAL_SEED);
    let asked = 0;
    const signer = sendingThrough(p.user, async () => {
      asked++;
      await rival.registerAccount();
      throw Object.assign(new Error("refused"), { code: "ACTION_REJECTED" });
    });
    const client = await p.open(signer, USER_SEED);
    expect((await clientRefusal(client.registerAccount())).code).to.equal(
      "DECLINED",
    );
    expect(asked).to.equal(1);
  });

  it("stops the user path before its first transaction when the node names no finalized block, and still withdraws", async function () {
    const provider = new Proxy(ethers.provider, {
      get(target, prop) {
        if (prop === "getBlock")
          return async (tag: string | number) =>
            tag === "finalized" ? null : target.getBlock(tag);
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    }) as unknown as ClientProvider;
    const open = () =>
      p.open(p.user, USER_SEED, { provider, accountDepth: "finalized" });
    const client = await open();
    const sent = await ethers.provider.getTransactionCount(p.user.address);
    const err = await clientRefusal(
      runUserPath(
        client,
        open,
        { token: p.token, amount: 1_000n, recipient },
        () => undefined,
      ),
    );
    expect(err.message).to.match(/names no finalized block/);
    expect(await ethers.provider.getTransactionCount(p.user.address)).to.equal(
      sent,
    );
    await client.deposit(p.token, 100n);
    const [note] = HowlClient.unspent(await client.sync());
    await client.withdraw(note.leafIndex, 40n, recipient);
  });

  describe("a spend whose leaf goes to another note", function () {
    const CHECKPOINT = ethers.id("checkpoint()").slice(0, 10);

    /** A client whose first checkpoint meets a reorganisation that leaves the user's deposits of `values` in place of
     *  its own, and is then dropped or `lands`. */
    const reorganised = async (values: readonly bigint[], lands: boolean) => {
      let first = true;
      const signer = sendingThrough(p.user, async (tx) => {
        if (String(tx.data) !== CHECKPOINT || !first)
          return p.user.sendTransaction(tx);
        first = false;
        const head = await ethers.provider.getBlockNumber();
        await base.restore();
        const again = await p.open(p.user, USER_SEED);
        const to = await again.nextAddress(await again.sync());
        for (const v of values) await again.deposit(p.token, v, to);
        await (await p.open(p.rival, RIVAL_SEED)).deposit(p.token, 1n);
        await mine(head + 1);
        if (lands) return p.user.sendTransaction(tx);
        throw new Error("dropped by a reorganisation");
      });
      return p.open(signer, USER_SEED);
    };
    const values = async (client: HowlClient) =>
      HowlClient.unspent(await client.sync()).map((n) => n.note.value);

    for (const lands of [false, true])
      it(`is refused when its checkpoint ${lands ? "lands after" : "is dropped by"} the reorganisation`, async function () {
        const client = await reorganised([70n], lands);
        await client.deposit(p.token, 100n);
        const [note] = HowlClient.unspent(await client.sync());
        const err = await clientRefusal(
          client.withdraw(note.leafIndex, 40n, recipient),
        );
        expect(err.code).to.equal("NOTE_SELECTION");
        expect(err.message).to.match(/holds another note/);
        expect(await values(client)).to.deep.equal([70n]);
      });

    it("is refused for the second note of a join too", async function () {
      const client = await reorganised([100n, 70n], false);
      const to = await client.nextAddress(await client.sync());
      await client.deposit(p.token, 100n, to);
      await client.deposit(p.token, 50n, to);
      const [x, y] = HowlClient.unspent(await client.sync());
      const err = await clientRefusal(client.join(x.leafIndex, y.leafIndex));
      expect(err.code).to.equal("NOTE_SELECTION");
      expect(err.context.leafIndex).to.equal(y.leafIndex.toString());
      expect(err.message).to.match(/holds another note/);
      expect(await values(client)).to.deep.equal([100n, 70n]);
    });
  });
});
