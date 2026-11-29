import { expect } from "chai";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployDarkPoolFixture,
  makeDeposit,
  mintSelfNote,
  mintIncomingNote,
  evenYEphemeral,
  newSeededTree,
  testKeyRepository,
  COMPLIANCE_PK,
  COMPLIANCE_SK,
} from "../helpers/fixtures";
import {
  Fr,
  toFr,
  addressToFr,
  packParents,
  PARENTS_HIDDEN,
  recoverEvenY,
  deriveCek,
  demDecrypt,
} from "@hisoka/wallets";
import { proveTransfer, TransferInputs } from "@hisoka/prover";
import { Point } from "@zk-kit/baby-jubjub";

const ZERO_PATH = () => Array(32).fill(toFr(0n));

describe("DarkPool Behavior: Private Transfer", function () {
  it("should execute a valid transfer from Alice to Bob", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );
    const assetFr = addressToFr(await token.getAddress());

    const dep = await makeDeposit(darkPool, token, alice, 100n);
    const tree = await newSeededTree();
    await tree.insert(dep.commitment);

    const bobAddress = await (
      await testKeyRepository(bob)
    ).nextIncomingAddress();
    const bobInKey = bobAddress.inKey;
    const bobInPub = bobAddress.inPub;

    const parents = packParents([{ leafIndex: 1 }, { leafIndex: 0 }]);
    const memo = await mintIncomingNote(
      evenYEphemeral(12345n),
      40n,
      bobInPub,
      bobInKey,
      assetFr,
      PARENTS_HIDDEN,
    );
    const change = await mintSelfNote(
      evenYEphemeral(67890n),
      60n,
      dep.spendScalar,
      assetFr,
      parents,
    );

    const inputs: TransferInputs = {
      compliancePk: COMPLIANCE_PK,
      recipientInPub: bobInPub,
      oldNote: dep.built.note,
      spendScalar: dep.spendScalar,
      oldNoteIndex: 1,
      oldNotePath: tree.getMerklePath(1),
      memoNote: memo.note,
      memoEph: memo.eph,
      changeNote: change.note,
      changeEph: change.eph,
    };

    const proof = await proveTransfer(inputs);

    await expect(
      darkPool.connect(alice).privateTransfer(proof.proof, proof.publicInputs),
    )
      .to.emit(darkPool, "NewPrivateMemo")
      .and.to.emit(darkPool, "NewNote")
      .and.to.emit(darkPool, "NullifierSpent");

    const nullifierHash = proof.publicInputs[2];
    expect(await darkPool.isNullifierSpent(nullifierHash)).to.equal(true);
  });

  it("Should prevent Double Transfer", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );
    const assetFr = addressToFr(await token.getAddress());
    const dep = await makeDeposit(darkPool, token, alice, 100n);
    const tree = await newSeededTree();
    await tree.insert(dep.commitment);

    const bobAddress = await (
      await testKeyRepository(bob)
    ).nextIncomingAddress();
    const bobInKey = bobAddress.inKey;
    const bobInPub = bobAddress.inPub;

    const parents = packParents([{ leafIndex: 1 }, { leafIndex: 0 }]);
    const memo = await mintIncomingNote(
      evenYEphemeral(5n),
      50n,
      bobInPub,
      bobInKey,
      assetFr,
      PARENTS_HIDDEN,
    );
    const change = await mintSelfNote(
      evenYEphemeral(2n),
      50n,
      dep.spendScalar,
      assetFr,
      parents,
    );

    const inputs: TransferInputs = {
      compliancePk: COMPLIANCE_PK,
      recipientInPub: bobInPub,
      oldNote: dep.built.note,
      spendScalar: dep.spendScalar,
      oldNoteIndex: 1,
      oldNotePath: tree.getMerklePath(1),
      memoNote: memo.note,
      memoEph: memo.eph,
      changeNote: change.note,
      changeEph: change.eph,
    };

    const proof = await proveTransfer(inputs);
    await darkPool
      .connect(alice)
      .privateTransfer(proof.proof, proof.publicInputs);

    await expect(
      darkPool.connect(alice).privateTransfer(proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(darkPool, "NullifierAlreadySpent");
  });

  it("PRIV-1: two rotated payments to one recipient share no on-chain linkable field, and compliance still decrypts both", async function () {
    const { darkPool, token, alice, bob } = await loadFixture(
      deployDarkPoolFixture,
    );
    const assetFr = addressToFr(await token.getAddress());

    // Unlinkability requires rotating in_pub_j: the on-chain tag is in_pub_j.x, so a reused address links.
    const bobKeys = await testKeyRepository(bob);
    async function transferToBob(
      memoEph: bigint,
      changeEph: bigint,
    ): Promise<string[]> {
      const { inKey: bobInKey, inPub: bobInPub } =
        await bobKeys.nextIncomingAddress();
      const dep = await makeDeposit(darkPool, token, alice, 100n);
      const memo = await mintIncomingNote(
        evenYEphemeral(memoEph),
        40n,
        bobInPub,
        bobInKey,
        assetFr,
        PARENTS_HIDDEN,
      );
      const change = await mintSelfNote(
        evenYEphemeral(changeEph),
        60n,
        dep.spendScalar,
        assetFr,
      );
      const inputs: TransferInputs = {
        compliancePk: COMPLIANCE_PK,
        recipientInPub: bobInPub,
        oldNote: dep.built.note,
        spendScalar: dep.spendScalar,
        oldNoteIndex: 0,
        oldNotePath: ZERO_PATH(),
        memoNote: memo.note,
        memoEph: memo.eph,
        changeNote: change.note,
        changeEph: change.eph,
      };
      return (await proveTransfer(inputs)).publicInputs;
    }

    const p1 = await transferToBob(11111n, 22222n);
    const p2 = await transferToBob(33333n, 44444n);

    const norm = (x: string): string => toFr(x).toString();
    expect(p1.length).to.equal(24);
    expect(p2.length).to.equal(24);

    // Past the protocol-public prefix (compliance x/y, nullifier, root), no value repeats across payments.
    const tail1 = new Set(p1.slice(4).map(norm));
    const shared = p2
      .slice(4)
      .map(norm)
      .filter((v) => tail1.has(v));
    expect(shared).to.deep.equal([]);

    for (const pub of [p1, p2]) {
      const fr = pub.map((s) => toFr(s));
      const ephPub: Point<bigint> = recoverEvenY(fr[5].toBigInt());
      const cek = deriveCek(new Fr(COMPLIANCE_SK), ephPub);
      const plaintext = await demDecrypt(cek, fr.slice(8, 15));
      expect(plaintext[4].equals(toFr(40n))).to.equal(true);
    }
  });
});
