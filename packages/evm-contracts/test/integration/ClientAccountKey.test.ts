import { expect } from "chai";
import { ethers } from "hardhat";
import { takeSnapshot, time } from "@nomicfoundation/hardhat-network-helpers";
import { proveKeystoreRegister, proveKeystoreRotate } from "@hisoka/prover";
import { HowlClient } from "@hisoka/wallet-runtime/client";
import { SeedRoot, type SpendingKey } from "@hisoka/wallets/keys";
import {
  actionMessage,
  gridFloor,
  keyCommit,
  type KeystoreLeaf,
  KeystoreOp,
  leafHash,
  nextLeaf,
  registrationLeaf,
  signKeystoreAction,
} from "@hisoka/wallets/keystore";
import { type AffinePoint, fixedBase } from "@hisoka/wallets/note";
import {
  type ClientPool,
  clientRefusal,
  deployClientPool,
  RIVAL_SEED,
  USER_SEED,
} from "../helpers/clientPool";

// The client gives out and pays an account's address only while its own key is the account's live one, in every keystore
// the pool reads now or goes back to.
describe("An account whose live key changes hands", function () {
  this.timeout(3_600_000);

  const SLOT = 77n;
  const GUARDIAN = 5n;
  const HOUR = 3_600n;
  const NOT_OURS = /live key of keystore account .* is not this wallet's/;

  let p: ClientPool;
  let client: HowlClient;
  let user: SpendingKey;
  let rival: SpendingKey;
  let base: Awaited<ReturnType<typeof takeSnapshot>>;
  const recipient = ethers.Wallet.createRandom().address;

  before(async function () {
    p = await deployClientPool();
    user = await (await SeedRoot.fromMnemonic(USER_SEED)).account(0n, null);
    rival = await (await SeedRoot.fromMnemonic(RIVAL_SEED)).account(0n, null);
    base = await takeSnapshot();
  });
  beforeEach(async () => {
    client = await p.open(p.user, USER_SEED);
  });
  afterEach(async () => base.restore());

  /** Registers the user's account 0 at `SLOT` under `spendKey`, with a guardian. */
  const register = async (spendKey: AffinePoint): Promise<KeystoreLeaf> => {
    const args = {
      slot: SLOT,
      accSecret: await user.keystoreSecret(
        p.config.chainId,
        p.config.keystore,
        0n,
      ),
      spendKey,
      recoveryKey: await fixedBase(GUARDIAN),
    };
    const { keystoreTree } = await client.sync();
    const proof = await proveKeystoreRegister({
      ...args,
      path: keystoreTree.path(SLOT),
    });
    await (
      await p.rp.keystore.register(proof.proof, proof.publicInputs)
    ).wait();
    return registrationLeaf(args);
  };

  /** The guardian's RECOVER of the account to `newKey`; the time that key goes live, half an hour past a grid hour. */
  const recover = async (
    leaf: KeystoreLeaf,
    newKey: AffinePoint,
  ): Promise<bigint> => {
    const { keystoreTree } = await client.sync();
    const now = gridFloor(BigInt(await time.latest())) + 2n * HOUR + HOUR / 2n;
    await time.setNextBlockTimestamp(now);
    const newCommit = await keyCommit(leaf.accountId, newKey);
    const op = KeystoreOp.Recover;
    const next = nextLeaf(op, leaf, now, newCommit);
    const { chainId } = p.config;
    const proof = await proveKeystoreRotate({
      chainId,
      slot: SLOT,
      now,
      op,
      path: keystoreTree.path(SLOT),
      leaf,
      signer: await fixedBase(GUARDIAN),
      signature: await signKeystoreAction(
        GUARDIAN,
        await actionMessage({
          chainId,
          op,
          slot: SLOT,
          oldLeaf: await leafHash(leaf),
          newLeaf: await leafHash(next),
        }),
      ),
      newCommit,
    });
    await (await p.rp.keystore.rotate(proof.proof, proof.publicInputs)).wait();
    return next.pendingEta;
  };

  const addressOf = async (id: bigint) =>
    client.nextAddress(await client.sync(), id);
  const expectNotOurs = async (action: Promise<unknown>) => {
    const err = await clientRefusal(action);
    expect(err.code).to.equal("NOTE_SELECTION");
    expect(err.message).to.match(NOT_OURS);
  };

  it("is refused from the hour in which another wallet's scheduled key goes live", async function () {
    const leaf = await register(user.fullViewingKey.AK);
    const eta = await recover(leaf, rival.fullViewingKey.AK);
    const hour = gridFloor(eta);
    await time.increaseTo(hour - 600n);
    const to = await addressOf(leaf.accountId);
    await client.settleAccount(leaf.accountId);
    await time.increaseTo(hour + 600n);
    await expectNotOurs(addressOf(leaf.accountId));
    await expectNotOurs(client.settleAccount(leaf.accountId));
    await expectNotOurs(client.deposit(p.token, 100n, to));
  });

  it("takes no deposit while another wallet's key is scheduled on it, before that key is live", async function () {
    const leaf = await register(user.fullViewingKey.AK);
    const to = await addressOf(leaf.accountId);
    const eta = await recover(leaf, rival.fullViewingKey.AK);
    await time.increaseTo(gridFloor(eta) - 600n);
    await addressOf(leaf.accountId);
    await client.settleAccount(leaf.accountId);
    const sent = await ethers.provider.getTransactionCount(p.user.address);
    const err = await clientRefusal(client.deposit(p.token, 100n, to));
    expect(err.code).to.equal("NOTE_SELECTION");
    expect(err.message).to.match(
      /another wallet's key is scheduled on keystore account .* nothing was sent/,
    );
    expect(err.context.pendingEta).to.equal(eta.toString());
    expect(await ethers.provider.getTransactionCount(p.user.address)).to.equal(
      sent,
    );
    expect(HowlClient.unspent(await client.sync())).to.have.length(0);
  });

  it("is taken once this wallet's scheduled key goes live, and its note spends", async function () {
    const leaf = await register(rival.fullViewingKey.AK);
    const eta = await recover(leaf, user.fullViewingKey.AK);
    const hour = gridFloor(eta);
    await time.increaseTo(hour - 600n);
    await expectNotOurs(addressOf(leaf.accountId));
    await time.increaseTo(hour + 600n);
    await client.deposit(p.token, 100n, await addressOf(leaf.accountId));
    await time.increaseTo(hour + HOUR);
    const [note] = HowlClient.unspent(await client.sync());
    await client.withdraw(note.leafIndex, 100n, recipient);
    expect(await p.rp.token.balanceOf(recipient)).to.equal(100n);
  });

  it("is refused when only one of the two keystores in a failover holds it under this wallet's key", async function () {
    const leaf = await register(user.fullViewingKey.AK);
    const to = await addressOf(leaf.accountId);
    const { keystore } = p.rp;
    const successor = await (
      await ethers.getContractFactory("SeededKeystore")
    ).deploy(
      await keystore.registerVerifier(),
      await keystore.rotateVerifier(),
      await keystore.rootWindow(),
      p.config.keystore,
      await keystore.currentRoot(),
    );
    await time.increaseTo(await recover(leaf, rival.fullViewingKey.AK));
    const upgrader = (await ethers.getSigners())[2];
    await (
      await p.rp.pool
        .connect(upgrader)
        .failoverKeystore(await successor.getAddress())
    ).wait();
    const state = await client.sync();
    expect(
      HowlClient.durableAccounts(state).map((a) => a.leaf.accountId),
    ).to.deep.equal([leaf.accountId]);
    await expectNotOurs(client.nextAddress(state, leaf.accountId));
    await expectNotOurs(client.deposit(p.token, 100n, to));
  });

  it("is refused when no keystore the pool reads holds it", async function () {
    const leaf = await register(user.fullViewingKey.AK);
    const state = await client.sync();
    await client.nextAddress(state, leaf.accountId);
    const elsewhere = ethers.Wallet.createRandom().address;
    await expectNotOurs(
      client.nextAddress(
        { ...state, spendKeystore: elsewhere, baseKeystore: elsewhere },
        leaf.accountId,
      ),
    );
  });
});
