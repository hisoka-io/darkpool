import { expect } from "chai";
import { ethers } from "hardhat";
import type { TransactionRequest } from "ethers";
import { proveKeystoreRegister } from "@hisoka/prover";
import type {
  ClientProver,
  LandedAction,
  ProvedStatement,
} from "@hisoka/wallet-runtime/client";
import { HowlClient } from "@hisoka/wallet-runtime/client";
import {
  addressGenerationKey,
  incomingViewingKey,
  SeedRoot,
  type SpendingKey,
} from "@hisoka/wallets/keys";
import {
  DepositLane,
  InMemoryDepositCounters,
  issueAddress,
  laneAfterSeedRestore,
} from "@hisoka/wallets/state";
import { assembleDeposit, type DepositWitness } from "@hisoka/wallets/tx";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import {
  type ClientPool,
  clientRefusal,
  deployClientPool,
  RIVAL_SEED,
  sendingThrough,
  USER_SEED,
} from "../helpers/clientPool";

// The client sends only the statement it computed itself, whatever its prover answers, and hands a prover it does not
// run only what the delegation rule lets out.
const AMOUNT = 1_000n;

const spendingOf = async (mnemonic: string): Promise<SpendingKey> =>
  (await SeedRoot.fromMnemonic(mnemonic)).account(0n, null);

const changed = (proof: ProvedStatement, word: number): ProvedStatement => ({
  proof: proof.proof,
  publicInputs: proof.publicInputs.map((w, i) =>
    i === word ? ethers.toBeHex(BigInt(w) ^ 1n, 32) : w,
  ),
});

describe("The client and its prover", function () {
  this.timeout(3_600_000);

  let p: ClientPool;
  let honest: HowlClient;
  const recipient = ethers.Wallet.createRandom().address;
  const nonce = () => ethers.provider.getTransactionCount(p.user.address);

  before(async function () {
    p = await deployClientPool();
    honest = await p.open(p.user, USER_SEED);
  });

  it("refuses a deposit proven to another wallet's address, and keeps the tokens", async function () {
    const other = await p.open(p.rival, RIVAL_SEED);
    const otherState = await other.sync();
    const toItself = async (w: DepositWitness): Promise<ProvedStatement> => {
      const lane = DepositLane.open(
        new InMemoryDepositCounters(),
        laneAfterSeedRestore(otherState.restored.depositLanes),
        null,
      );
      const own = await assembleDeposit({
        spending: await spendingOf(RIVAL_SEED),
        at: {
          chainId: p.config.chainId,
          pool: p.config.pool,
          submitter: ethers.ZeroAddress,
          expiry: 0n,
        },
        compliance: w.compliancePk,
        to: await other.nextAddress(otherState),
        keystore: null,
        reservation: await lane.reserve(),
        assetId: w.note.assetId,
        value: w.note.value,
      });
      return LOCAL_PROVER.deposit({
        ...own.witness,
        boundParamsHash: w.boundParamsHash,
      });
    };
    const client = await p.open(p.user, USER_SEED, {
      prover: { ...LOCAL_PROVER, deposit: toItself },
    });
    const balance = await p.rp.token.balanceOf(p.user.address);
    const err = await clientRefusal(client.deposit(p.token, AMOUNT));
    expect(err.code).to.equal("PROOF_MISMATCH");
    expect(err.message).to.match(
      /deposit: public word 3 .* this wallet did not send the deposit/,
    );
    expect(await p.rp.token.balanceOf(p.user.address)).to.equal(balance);
    expect(HowlClient.unspent(await other.sync())).to.have.length(0);
  });

  it("refuses a registration proven under another wallet's key, and registers nothing", async function () {
    const otherKey = (await spendingOf(RIVAL_SEED)).fullViewingKey.AK;
    const client = await p.open(p.user, USER_SEED, {
      prover: {
        ...LOCAL_PROVER,
        keystoreRegister: (w) =>
          LOCAL_PROVER.keystoreRegister({ ...w, spendKey: otherKey }),
      },
    });
    const root = await p.rp.keystore.currentRoot();
    const err = await clientRefusal(client.registerAccount());
    expect(err.code).to.equal("PROOF_MISMATCH");
    expect(await p.rp.keystore.currentRoot()).to.equal(root);
  });

  it("refuses an answer that differs in one word in each action, before anything is sent", async function () {
    type Act = Exclude<keyof ClientProver, "runsOn">;
    let altered: { readonly action: Act; readonly word: number } | null = null;
    const answering =
      <W>(action: Act, prove: (w: W) => Promise<ProvedStatement>) =>
      async (w: W) => {
        const proof = await prove(w);
        return altered?.action === action
          ? changed(proof, altered.word)
          : proof;
      };
    const client = await p.open(p.user, USER_SEED, {
      prover: {
        runsOn: "device",
        deposit: answering("deposit", LOCAL_PROVER.deposit),
        transfer: answering("transfer", LOCAL_PROVER.transfer),
        split: answering("split", LOCAL_PROVER.split),
        join: answering("join", LOCAL_PROVER.join),
        withdraw: answering("withdraw", LOCAL_PROVER.withdraw),
        keystoreRegister: answering(
          "keystoreRegister",
          LOCAL_PROVER.keystoreRegister,
        ),
      },
    });
    const payee = await honest.nextAddress(await honest.sync());
    const landed: LandedAction = await client.deposit(p.token, AMOUNT);
    const note = HowlClient.unspent(await client.sync()).find(
      (n) => n.leaf === landed.minted[0].leaf,
    );
    if (note === undefined) throw new Error("the deposit is not restored");
    const halves = await client.split(note.leafIndex, 400n);
    const [x, y] = HowlClient.unspent(await client.sync())
      .filter((n) => halves.minted.some((m) => m.leaf === n.leaf))
      .map((n) => n.leafIndex);
    await (await p.rp.pool.checkpoint()).wait();
    const acts: [Act, number, () => Promise<unknown>][] = [
      ["deposit", 11, () => client.deposit(p.token, AMOUNT)],
      ["transfer", 12, () => client.transfer(x, payee.address, 100n, [1n, 2n])],
      ["split", 15, () => client.split(x, 100n)],
      ["join", 9, () => client.join(x, y)],
      ["withdraw", 11, () => client.withdraw(x, 100n, recipient)],
      ["keystoreRegister", 2, () => client.registerAccount()],
    ];
    for (const [action, word, act] of acts) {
      altered = { action, word };
      const sent = await nonce();
      const err = await clientRefusal(act());
      expect(err.code, action).to.equal("PROOF_MISMATCH");
      expect(err.context.word, action).to.equal(word.toString());
      expect(await nonce(), action).to.equal(sent);
    }
  });

  it("refuses to give out, settle or pay an account whose live key is not this wallet's", async function () {
    const state = await honest.sync();
    const slot = 77n;
    const spending = await spendingOf(USER_SEED);
    const n = BigInt(state.restored.keystoreAccounts.length);
    const proof = await proveKeystoreRegister({
      slot,
      path: state.keystoreTree.path(slot),
      accSecret: await spending.keystoreSecret(
        p.config.chainId,
        p.config.keystore,
        n,
      ),
      spendKey: (await spendingOf(RIVAL_SEED)).fullViewingKey.AK,
    });
    await (
      await p.rp.keystore.register(proof.proof, proof.publicInputs)
    ).wait();
    const after = await honest.sync();
    const account = after.restored.keystoreAccounts.find(
      (a) => a.slot === slot,
    );
    if (account === undefined) throw new Error("the account is not restored");
    expect(account.seedKey.stored).to.equal(false);
    const { accountId } = account.leaf;
    const to = await issueAddress(
      addressGenerationKey(await incomingViewingKey(spending.fullViewingKey)),
      spending.recovery(p.config.pool),
      p.config.chainId,
      0n,
      null,
      { accountId },
    );
    for (const act of [
      () => honest.nextAddress(after, accountId),
      () => honest.settleAccount(accountId),
      () => honest.deposit(p.token, AMOUNT, to),
    ]) {
      const err = await clientRefusal(act());
      expect(err.code).to.equal("NOTE_SELECTION");
      expect(err.message).to.match(
        /live key of keystore account .* is not this/,
      );
    }
  });

  it("asks for the proof before it approves, and approves exactly the deposit", async function () {
    const { token } = p.rp;
    const allowance = () => token.allowance(p.user.address, p.config.pool);
    const before = await allowance();
    await (await token.approve(p.config.pool, 0n)).wait();
    const client = await p.open(p.user, USER_SEED, {
      prover: {
        ...LOCAL_PROVER,
        deposit: async (w) => changed(await LOCAL_PROVER.deposit(w), 3),
      },
    });
    const sent = await nonce();
    const err = await clientRefusal(client.deposit(p.token, AMOUNT));
    expect(err.code).to.equal("PROOF_MISMATCH");
    expect(await nonce()).to.equal(sent);
    expect(await allowance()).to.equal(0n);

    await honest.deposit(p.token, AMOUNT);
    expect(await nonce()).to.equal(sent + 2);
    expect(await allowance()).to.equal(0n);
    await (await token.approve(p.config.pool, before)).wait();
  });

  describe("a prover on another machine", function () {
    const asked: string[] = [];
    const remote: ClientProver = {
      runsOn: "remote",
      deposit: (w) => (asked.push("deposit"), LOCAL_PROVER.deposit(w)),
      transfer: (w) => (asked.push("transfer"), LOCAL_PROVER.transfer(w)),
      split: (w) => (asked.push("split"), LOCAL_PROVER.split(w)),
      join: (w) => (asked.push("join"), LOCAL_PROVER.join(w)),
      withdraw: (w) => (asked.push("withdraw"), LOCAL_PROVER.withdraw(w)),
      keystoreRegister: (w) => (
        asked.push("register"),
        LOCAL_PROVER.keystoreRegister(w)
      ),
    };
    const expiries: bigint[] = [];
    const recording = () =>
      sendingThrough(p.user, (tx: TransactionRequest) => {
        const call = p.rp.pool.interface.parseTransaction({
          data: String(tx.data),
        });
        if (call !== null && call.args.length > 2)
          expiries.push((call.args[2] as { expiry: bigint }).expiry);
        return p.user.sendTransaction(tx);
      });

    beforeEach(() => {
      asked.length = 0;
      expiries.length = 0;
    });

    it("needs terms, and terms the keystore window allows", async function () {
      const err = await clientRefusal(
        p.open(p.user, USER_SEED, { prover: remote }),
      );
      expect(err.code).to.equal("CONFIG");
      const unsaid = {
        ...remote,
        runsOn: undefined,
      } as unknown as ClientProver;
      expect(
        (await clientRefusal(p.open(p.user, USER_SEED, { prover: unsaid })))
          .code,
      ).to.equal("CONFIG");
      const long = await p.open(p.user, USER_SEED, {
        prover: remote,
        delegation: {
          actionLifetimeSeconds: (await p.rp.keystore.rootWindow()) + 1n,
          revealAccountSecret: false,
        },
      });
      expect(
        (await clientRefusal(long.deposit(p.token, AMOUNT))).code,
      ).to.equal("DELEGATION");
      expect(asked).to.deep.equal([]);
    });

    it("gets a key owner's witness with a bounded expiry, and no account's secret without consent", async function () {
      const terms = { actionLifetimeSeconds: 600n, revealAccountSecret: false };
      const client = await p.open(recording(), USER_SEED, {
        prover: remote,
        delegation: terms,
      });
      await client.deposit(p.token, AMOUNT);
      const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
      expect(expiries).to.have.length(1);
      expect(expiries[0] > now && expiries[0] <= now + 600n).to.equal(true);
      expect(asked).to.deep.equal(["deposit"]);

      expect((await clientRefusal(client.registerAccount())).code).to.equal(
        "DELEGATION",
      );
      const mine = await honest.registerAccount();
      const paid = await honest.deposit(
        p.token,
        AMOUNT,
        await honest.nextAddress(await honest.sync(), mine.accountId),
      );
      const held = HowlClient.unspent(await honest.sync()).find(
        (n) => n.leaf === paid.minted[0].leaf,
      );
      if (held === undefined) throw new Error("the deposit is not restored");
      const err = await clientRefusal(
        client.withdraw(held.leafIndex, 10n, recipient),
      );
      expect(err.code).to.equal("DELEGATION");
      expect(err.message).to.match(/carries its acc_secret/);
      expect(asked).to.deep.equal(["deposit"]);

      const consenting = await p.open(p.user, USER_SEED, {
        prover: remote,
        delegation: { ...terms, revealAccountSecret: true },
      });
      await consenting.withdraw(held.leafIndex, 10n, recipient);
      await consenting.registerAccount();
      expect(asked).to.deep.equal(["deposit", "withdraw", "register"]);
    });
  });
});
