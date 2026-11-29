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

// The fixed EOA of the wallets key-tree golden vectors (keyVectors.test.ts); its in_pub_0 and in_pub_1 are odd-y.
const VECTOR_EOA_KEY = "0x" + "11".repeat(32);
const VECTOR_SELF_SPEND_KEY =
  0x044f6acb8c0f076f891d17a22064b0810d6c1c1dd14f6e2ef9c3ae38cb602d65n;
const VECTOR_IN_KEY_2 =
  0x00ee8056c8e343d13afebabea6140db96c7c3d44dabb2a62bb01262a84958211n;
const VECTOR_IN_PUB_2_X =
  0x1dc36276083764337c195224b46c555da3c38060940ee833e4bc34549f9f4c5en;

describe("Key tree: production keys and per-counterparty addresses", function () {
  this.timeout(600000);

  it("fixture spend keys and issued addresses come from the production key tree", async function () {
    const eoa = new ethers.Wallet(VECTOR_EOA_KEY);
    expect((await userSpendScalar(eoa)).toBigInt()).to.equal(
      VECTOR_SELF_SPEND_KEY,
    );

    const repo = await testKeyRepository(eoa);
    const first = await repo.nextIncomingAddress();
    expect(first.index).to.equal(2);
    expect(first.inKey.toBigInt()).to.equal(VECTOR_IN_KEY_2);
    expect(first.inPub[0]).to.equal(VECTOR_IN_PUB_2_X);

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

  it("known gap: a seed-only restore reissues an address already paid on chain", async function () {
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

    // Issuance resumes at the issue counter, not above the highest matched index, so the paid address goes out
    // again and links its two counterparties. Invert this expectation when issuance skips matched indices.
    const reissued = await cold.nextIncomingAddress();
    expect(reissued.index).to.equal(paid.index);
  });
});
