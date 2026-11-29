import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { Fr, isEvenY } from "@hisoka/wallets";
import {
  KeyRepository,
  InMemoryEphemeralCounterStore,
} from "@hisoka/wallets/reference";
import {
  deployDarkPoolFixture,
  testKeyRepository,
  userSpendScalar,
} from "../helpers/fixtures";
import { TestWallet } from "../helpers/TestWallet";

// The fixed EOA of the wallets key-tree golden vectors (keyVectors.test.ts); its in_pub_0..2 are odd-y.
const VECTOR_EOA_KEY = "0x" + "11".repeat(32);
const VECTOR_SELF_SPEND_KEY =
  0x00ba5376dc0a109d752dbabf7ea918058420a6bf73d69ff020ab747d97ed3bban;
const VECTOR_IN_KEY_3 =
  0x00533e54f23bad24079e0dfd636b1dc178d842ab7c78116c0710b8560ea19ae6n;
const VECTOR_IN_PUB_3_X =
  0x2a28c9261e3eb92d3db787be3b5b36e480251a91beac93b0f5d7187aa91a50c7n;

describe("Key tree: production keys and per-counterparty addresses", function () {
  this.timeout(600000);

  it("fixture spend keys and issued addresses come from the production key tree", async function () {
    const eoa = new ethers.Wallet(VECTOR_EOA_KEY);
    expect((await userSpendScalar(eoa)).toBigInt()).to.equal(
      VECTOR_SELF_SPEND_KEY,
    );

    const repo = await testKeyRepository(eoa);
    const first = await repo.nextIncomingAddress();
    expect(first.index).to.equal(3);
    expect(first.inKey.toBigInt()).to.equal(VECTOR_IN_KEY_3);
    expect(first.inPub[0]).to.equal(VECTOR_IN_PUB_3_X);

    const second = await repo.nextIncomingAddress();
    expect(second.index).to.be.greaterThan(first.index);
    expect(isEvenY(second.inPub)).to.equal(true);
    expect(second.inPub[0]).to.not.equal(first.inPub[0]);
  });

  it("a reused address repeats its tag on chain, a per-counterparty address does not, and a restore never reissues an index", async function () {
    const { darkPool, token, alice, bob, charlie } = await loadFixture(
      deployDarkPoolFixture,
    );
    const aliceWallet = await TestWallet.create(alice, darkPool, token);
    const bobWallet = await TestWallet.create(bob, darkPool, token);
    const charlieWallet = await TestWallet.create(charlie, darkPool, token);
    const wallets = [aliceWallet, bobWallet, charlieWallet];
    const publish = async (...commitments: Fr[]) => {
      for (const commitment of commitments)
        for (const w of wallets) await w.syncTree(commitment);
      for (const w of wallets) await w.sync();
    };

    await publish((await aliceWallet.deposit(100n)).commitment);
    await publish((await charlieWallet.deposit(100n)).commitment);

    const forAlice = await bobWallet.getReceiveAddress();
    const forCharlie = await bobWallet.getReceiveAddress();
    expect(forCharlie.index).to.be.greaterThan(forAlice.index);
    expect(forCharlie.inPub[0]).to.not.equal(forAlice.inPub[0]);

    for (const [payer, address] of [
      [aliceWallet, forAlice],
      [aliceWallet, forAlice],
      [charlieWallet, forCharlie],
    ] as const) {
      const paid = await payer.transfer(10n, address.inPub);
      await publish(paid.memoCommitment, paid.changeCommitment);
    }

    const tags = (
      await darkPool.queryFilter(darkPool.filters.NewPrivateMemo())
    ).map((e) => e.args.tag);
    expect(tags).to.deep.equal([
      forAlice.inPub[0],
      forAlice.inPub[0],
      forCharlie.inPub[0],
    ]);
    expect(bobWallet.getBalance()).to.equal(30n);

    const restored = new KeyRepository(
      bobWallet.account,
      new InMemoryEphemeralCounterStore(),
    );
    await restored.restore(bobWallet.keyRepo.getState());
    expect(restored.matchIncomingTag(forAlice.inPub[0])?.index).to.equal(
      forAlice.index,
    );
    expect(restored.matchIncomingTag(forCharlie.inPub[0])?.index).to.equal(
      forCharlie.index,
    );
    const afterRestore = await restored.nextIncomingAddress();
    expect(afterRestore.index).to.be.greaterThan(forCharlie.index);
    expect(tags).to.not.include(afterRestore.inPub[0]);
  });

  it("a seed-only restore never reissues an address already paid on chain", async function () {
    const [, , bob] = await ethers.getSigners();
    const issuer = await testKeyRepository(bob);
    const paid = await issuer.nextIncomingAddress();

    const cold = await testKeyRepository(bob);
    await cold.restore({
      selfMintCounter: 0,
      selfScanIndex: 0,
      incomingIssueCounter: 0,
      incomingScanIndex: 0,
      highestMatchedSelf: -1,
      highestMatchedIncoming: -1,
    });
    const match = cold.matchIncomingTag(paid.inPub[0]);
    expect(match?.index).to.equal(paid.index);
    if (match !== null) cold.recordIncomingMatch(match.index);

    // Issuance restarts a lookahead window past the highest matched index, so the paid address never goes out
    // again to link two counterparties.
    const reissued = await cold.nextIncomingAddress();
    expect(reissued.index).to.be.greaterThan(paid.index);
    expect(reissued.inPub[0]).to.not.equal(paid.inPub[0]);
  });
});
