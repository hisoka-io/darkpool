import { expect } from "chai";
import { ethers } from "hardhat";
import type { Signer, TransactionRequest } from "ethers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  type ClientProvider,
  HowlClient,
  type PathReport,
  type PoolConfig,
  runUserPath,
} from "@hisoka/wallet-runtime/client";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { poolGuards } from "../helpers/poolGuards";
import { RealProofPool } from "../helpers/realProofPool";

// The client a testnet user runs, on a real pool with real proofs: deposit, a transfer to a diversified address,
// split, join, withdraw, a keystore-account spend, then a wipe and a seed-only restore that spends a restored note.
// Then the pool fails over to a keystore seeded from the live one, and the same path runs again: the account the
// first run registered is restored from both keystores and its note spends under the successor, and the client opens
// no account on the successor. After the failover ends, every account note spends under the pool's own keystore again,
// and two clients registering at once both land: the one that loses the race re-syncs and proves again.

const SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const RIVAL_SEED =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const C_SECRET = 0x0c0ffee5eedn;
const LOG_SPAN = 64;
const AMOUNT = 1_000n;

async function refusal(action: Promise<unknown>): Promise<string> {
  try {
    await action;
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  throw new Error("the action was not refused");
}

describe("User path client on a real pool, before and after a keystore failover", function () {
  this.timeout(3_600_000);

  let rp: RealProofPool;
  let user: HardhatEthersSigner;
  let upgrader: HardhatEthersSigner;
  let other: HardhatEthersSigner;
  let config: PoolConfig;
  let first: PathReport;
  let successorAddr: string;
  const recipient = ethers.Wallet.createRandom().address;

  const openAs = async (
    signer: Signer,
    mnemonic: string,
    log: (line: string) => void = () => undefined,
  ) =>
    HowlClient.open({
      provider: ethers.provider as unknown as ClientProvider,
      signer,
      config,
      seed: await SeedRoot.fromMnemonic(mnemonic),
      prover: LOCAL_PROVER,
      logSpan: LOG_SPAN,
      receiptPollMs: 50,
      receiptTimeoutMs: 120_000,
      log,
    });
  const open = async () => openAs(user, SEED);

  const run = async () =>
    runUserPath(
      await open(),
      open,
      { token: await rp.token.getAddress(), amount: AMOUNT, recipient },
      () => undefined,
    );

  before(async function () {
    let pauser: HardhatEthersSigner;
    let hardPauser: HardhatEthersSigner;
    [user, pauser, upgrader, , hardPauser, , other] = await ethers.getSigners();
    const startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin: user,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    config = {
      chainId: rp.chainId,
      pool: rp.addresses.pool,
      keystore: rp.addresses.keystore,
      startBlock,
    };
  });

  it("runs the whole path and restores every note and the account from the seed alone", async function () {
    const paidOut = await rp.token.balanceOf(recipient);
    first = await run();
    expect(first.steps.map((s) => s.name)).to.deep.equal([
      "deposit",
      "transfer",
      "split",
      "join",
      "withdraw",
      "register account",
      "deposit to the account",
      "withdraw from the account",
      "split a restored note",
    ]);
    expect(first.spendKeystore).to.equal(rp.addresses.keystore);
    expect(first.checks).to.have.length(3);
    expect(first.restored.keystoreAccounts).to.deep.equal([
      {
        keystore: rp.addresses.keystore,
        heldIn: rp.addresses.keystore,
        slot: first.restored.keystoreAccounts[0].slot,
      },
    ]);
    expect((await rp.token.balanceOf(recipient)) - paidOut).to.equal(
      AMOUNT / 8n + AMOUNT / 8n,
    );
  });

  it("after a failover to a seeded keystore, restores the account from both keystores, spends its note under the successor and opens no account there", async function () {
    const seedRoot = await rp.keystore.currentRoot();
    const successor = await (
      await ethers.getContractFactory("SeededKeystore")
    ).deploy(
      await rp.keystore.registerVerifier(),
      await rp.keystore.rotateVerifier(),
      await rp.keystore.rootWindow(),
      rp.addresses.keystore,
      seedRoot,
    );
    successorAddr = await successor.getAddress();
    const beforeFailover = await open();
    const late = await beforeFailover.registerAccount();
    const lateNote = await beforeFailover.deposit(
      await rp.token.getAddress(),
      AMOUNT / 4n,
      await beforeFailover.nextAddress(
        await beforeFailover.sync(),
        late.accountId,
      ),
    );
    await (
      await rp.pool.connect(upgrader).failoverKeystore(successorAddr)
    ).wait();
    expect((await rp.pool.spendContext())[0]).to.equal(successorAddr);

    const client = await open();
    const state = await client.sync();
    expect(state.failoverUntil).to.equal(
      (await poolGuards(rp.pool).exitState()).closureEndsAt,
    );
    const stranded = HowlClient.unspent(state).filter(
      (n) => !HowlClient.spendableNow(state, n),
    );
    expect(stranded.map((n) => n.leaf)).to.deep.equal([
      lateNote.minted[0].leaf,
    ]);
    expect(await refusal(client.registerAccount())).to.match(
      new RegExp(
        `the pool reads failover keystore ${successorAddr} until .* and then its own keystore ${rp.addresses.keystore} again`,
      ),
    );
    expect(
      await refusal(
        client.deposit(
          await rp.token.getAddress(),
          AMOUNT,
          await client.nextAddress(state, late.accountId),
        ),
      ),
    ).to.match(/is not held in both the keystore the pool reads now/);

    const second = await run();
    expect(second.spendKeystore).to.equal(successorAddr);
    expect(second.steps.map((s) => s.name)).to.include(
      "withdraw from an earlier account",
    );
    expect(second.steps.map((s) => s.name)).to.not.include("register account");
    expect(second.checks[0]).to.match(
      new RegExp(`^spent account note \\d+ under keystore ${successorAddr}$`),
    );
    const slot = first.restored.keystoreAccounts[0].slot;
    expect(
      second.restored.keystoreAccounts.filter((k) => k.slot === slot),
    ).to.deep.equal([
      { keystore: rp.addresses.keystore, heldIn: rp.addresses.keystore, slot },
      { keystore: rp.addresses.keystore, heldIn: successorAddr, slot },
    ]);
    expect(
      second.restored.keystoreAccounts.filter(
        (k) => k.keystore === successorAddr,
      ),
    ).to.have.length(0);
  });

  it("once the failover ends, every account note spends under the pool's own keystore again", async function () {
    const { closureEndsAt } = await poolGuards(rp.pool).exitState();
    await ethers.provider.send("evm_setNextBlockTimestamp", [
      Number(closureEndsAt) + 1,
    ]);
    await ethers.provider.send("evm_mine", []);
    const state = await (await open()).sync();
    expect(state.spendKeystore).to.equal(rp.addresses.keystore);
    expect(state.failoverUntil).to.equal(null);
    const accountNotes = HowlClient.unspent(state).filter(
      (n) => n.holder.kind === "account",
    );
    expect(accountNotes).to.not.have.length(0);
    expect(
      accountNotes.filter((n) => !HowlClient.spendableNow(state, n)),
    ).to.deep.equal([]);

    const third = await run();
    expect(third.spendKeystore).to.equal(rp.addresses.keystore);
    expect(third.steps.map((s) => s.name)).to.include.members([
      "withdraw from an earlier account",
      "register account",
    ]);
  });

  it("two clients registering at once both land: the one whose proof went stale re-syncs and proves again", async function () {
    const lines: string[] = [];
    const rival = await openAs(other, RIVAL_SEED);
    let raced = false;
    const keystore = rp.addresses.keystore.toLowerCase();
    const racing = new Proxy(user, {
      get(target, prop) {
        if (prop === "sendTransaction")
          return async (tx: TransactionRequest) => {
            if (!raced && String(tx.to).toLowerCase() === keystore) {
              raced = true;
              await rival.registerAccount();
            }
            return target.sendTransaction(tx);
          };
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const client = await openAs(racing, SEED, (line) => lines.push(line));
    const before = await client.sync();
    const mine = await client.registerAccount();
    expect(raced).to.equal(true);
    expect(
      lines.some((l) =>
        /registerAccount: RACE: keystore 0x[0-9a-fA-F]{40} moved from the root the registration proved against .*keystore register: (transaction 0x[0-9a-f]{64} reverted on chain|the transaction failed before the node returned its hash).*building it again \(attempt 2 of 3\)/.test(
          l,
        ),
      ),
      lines.join("\n"),
    ).to.equal(true);
    const after = await client.sync();
    expect(
      after.restored.keystoreAccounts.filter(
        (k) => k.heldIn === rp.addresses.keystore,
      ),
    ).to.have.length(
      before.restored.keystoreAccounts.filter(
        (k) => k.heldIn === rp.addresses.keystore,
      ).length + 1,
    );
    expect(
      after.restored.keystoreAccounts.some(
        (k) => k.leaf.accountId === mine.accountId,
      ),
    ).to.equal(true);
    const rivalState = await rival.sync();
    expect(rivalState.restored.keystoreAccounts).to.have.length(1);
  });
});
