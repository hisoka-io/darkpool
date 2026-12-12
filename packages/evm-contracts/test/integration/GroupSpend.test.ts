import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { ContractTransactionReceipt } from "ethers";
import {
  type GroupMembership,
  type GroupPost,
  GroupError,
  acceptGroupPost,
  groupAddress,
  groupDoorOf,
  groupSpendKey,
} from "@hisoka/wallets/frost";
import {
  type IssuedAddress,
  SeedRoot,
  addressViewingKey,
  incomingViewingKey,
  openPayment,
} from "@hisoka/wallets/keys";
import { fixedBase, pointFromX } from "@hisoka/wallets/note";
import {
  type GroupRecord,
  type GroupSecretStore,
  groupCreation,
  readGroupPosts,
  restoreGroups,
  restoreGroupsFromStore,
  storeGroup,
} from "@hisoka/wallets/state";
import {
  type LocalGroupCreation,
  localGroupSpendSign,
  runLocalGroupCreation,
} from "@hisoka/wallets/unsafe-sim";
import type { GjkrKeyShare } from "@hisoka/wallets/frost";
import type { GroupBoard } from "../../typechain-types";
import { OPEN_CONTEXT } from "../helpers/statement";
import { keySpender, type Owned, type Spender } from "../helpers/noteActions";
import { RealProofPool } from "../helpers/realProofPool";

// A 2-of-3 group on one pool with real proofs: a member pays the group, a quorum of two spends, a member is removed
// by a new ceremony whose quorum sweeps the old group's note, and the removed member derives nothing of the new
// group. Group keys come from a simulated ceremony; every spend is an ordinary key-owner proof under `AK_d`.

const PHRASES = [
  "test test test test test test test test test test test junk",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
];
const SIGNING_ROUNDS = 4;

class MemoryGroupStore implements GroupSecretStore {
  rows: GroupRecord[] = [];
  async save(record: GroupRecord): Promise<void> {
    this.rows.push(record);
  }
  async all(): Promise<readonly GroupRecord[]> {
    return this.rows;
  }
}

describe("Group spends end to end with real proofs", function () {
  this.timeout(1_800_000);

  let rp: RealProofPool;
  let board: GroupBoard;
  let relayer: HardhatEthersSigner;
  let recipient: HardhatEthersSigner;
  let at: { chainId: bigint; board: bigint };
  let seeds: SeedRoot[];
  let first: LocalGroupCreation;
  let second: LocalGroupCreation;
  let posted: GroupPost[];
  const notes: Record<string, Owned> = {};
  const removedView: { receipt?: ContractTransactionReceipt } = {};
  const groups: Record<string, { spender: Spender; issued: IssuedAddress }> =
    {};

  async function asSpender(
    membership: GroupMembership,
    keys: readonly GjkrKeyShare[],
    signers: bigint[],
  ): Promise<{ spender: Spender; issued: IssuedAddress }> {
    const door = groupDoorOf(membership.post);
    const key = await groupSpendKey(membership.viewing, door, {
      chainId: rp.chainId,
      d: 0n,
      account: null,
    });
    const issued = await groupAddress(membership.viewing, door, rp.chainId, 0n);
    const threshold = membership.post.threshold;
    const spender: Spender = {
      ak: key.authority,
      nk: key.nk,
      nkPub: await fixedBase(key.nk),
      ownerTag: key.ownerTag,
      owner: key.owner,
      view: await pointFromX(issued.address.viewX),
      signer: async (m) => {
        for (let round = 0; round < SIGNING_ROUNDS; round++) {
          const sig = await localGroupSpendSign(
            keys,
            signers,
            threshold,
            key,
            m,
          );
          if (sig !== null) return sig;
        }
        throw new Error(
          `no signature in (0, p) after ${SIGNING_ROUNDS} rounds`,
        );
      },
    };
    return { spender, issued };
  }

  /** The group's own discovery: the payment row under the address's tag, opened with its address viewing key. */
  async function discover(
    receipt: ContractTransactionReceipt,
    membership: GroupMembership,
    issued: IssuedAddress,
  ) {
    const avk = await addressViewingKey(
      await incomingViewingKey(membership.viewing),
      issued,
    );
    for (const log of receipt.logs) {
      const parsed = rp.pool.interface.parseLog(log);
      if (parsed?.name !== "NewPrivateMemo") continue;
      if (BigInt(parsed.args.tag) !== issued.address.viewX) continue;
      const received = await openPayment(
        avk,
        {
          tag: BigInt(parsed.args.tag),
          leaf: BigInt(parsed.args.commitment),
          ephX: BigInt(parsed.args.ephemeralPK_x),
          cekWrap: BigInt(parsed.args.cekWrap),
          ciphertext: (parsed.args.packedCiphertext as string[]).map((w) =>
            BigInt(w),
          ),
          cMintX: rp.c.x,
        },
        issued.d,
      );
      return { opened: received.opened, index: BigInt(parsed.args.leafIndex) };
    }
    return null;
  }

  async function transferTo(
    label: string,
    input: Owned,
    payee: Spender,
    value: bigint,
  ) {
    const { proof, payNote, change } = await rp.transferProof(
      input,
      payee,
      value,
    );
    const tx = rp.pool
      .connect(relayer)
      .privateTransfer(proof.proof, proof.publicInputs, OPEN_CONTEXT);
    const receipt = await (await tx).wait();
    if (receipt === null) throw new Error(`${label}: no receipt`);
    rp.gas[label] = receipt.gasUsed;
    const [payIndex, changeIndex] = await rp.mirror.follow(receipt);
    return {
      receipt,
      payment: { note: payNote, index: BigInt(payIndex), owner: payee },
      change: {
        note: change.note,
        index: BigInt(changeIndex),
        owner: input.owner,
      },
    };
  }

  async function withdrawTo(label: string, input: Owned, value: bigint) {
    const { proof, change } = await rp.withdrawProof({
      input,
      value,
      recipient: recipient.address,
    });
    const before = await rp.token.balanceOf(recipient.address);
    const [index] = await rp.land(
      label,
      rp.pool
        .connect(relayer)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    );
    expect((await rp.token.balanceOf(recipient.address)) - before).to.equal(
      value,
    );
    return { note: change.note, index: BigInt(index), owner: input.owner };
  }

  async function postOnBoard(post: GroupPost) {
    const receipt = await (await board.post(groupCreation(post))).wait();
    if (receipt === null) throw new Error("board post: no receipt");
    return receipt.blockNumber;
  }

  async function boardPosts(toBlock: number) {
    return readGroupPosts(ethers.provider, {
      chainId: at.chainId,
      board: await board.getAddress(),
      fromBlock: 0,
      toBlock,
      maxBlockSpan: 1000,
    });
  }

  before(async function () {
    const [admin, pauser, upgrader, hardPauser, r, rec] =
      await ethers.getSigners();
    relayer = r;
    recipient = rec;
    rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: 0x6c0ffee5eedn,
    });
    board = await (await ethers.getContractFactory("GroupBoard")).deploy();
    at = { chainId: rp.chainId, board: BigInt(await board.getAddress()) };
    seeds = await Promise.all(PHRASES.map((p) => SeedRoot.fromMnemonic(p)));
    first = await runLocalGroupCreation({
      copyKeys: await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null))),
      doorKeys: await Promise.all(
        seeds.map((s) =>
          s.groupDoorKey(0n, rp.chainId, rp.addresses.pool, null),
        ),
      ),
      threshold: 2,
      signers: [1n, 2n],
      at,
      context: 0x6701n,
    });
    const block = await postOnBoard(first.post);
    posted = await boardPosts(block);
    expect(posted).to.have.length(1);
  });

  after(function () {
    for (const [label, g] of Object.entries(rp.gas))
      console.log(`      group real-proof gas ${label}: ${g}`);
  });

  it("a member's restore from seed plus chain finds the group; a payer pays its address and the group discovers it", async function () {
    const restored = await restoreGroups(seeds[2], posted, at);
    expect(restored.groups).to.have.length(1);
    const membership = restored.groups[0].membership;
    expect(membership.secret).to.equal(first.secret);
    groups.first = await asSpender(membership, first.keys, [1n, 3n]);

    const alice = await keySpender(0xa11cen, 0x8a11cen);
    const funding = await rp.landDeposit("deposit", alice, 1_000n);
    const sent = await transferTo(
      "transfer to group",
      funding,
      groups.first.spender,
      600n,
    );
    const found = await discover(sent.receipt, membership, groups.first.issued);
    if (found === null) throw new Error("the group found no payment row");
    expect(found.index).to.equal(sent.payment.index);
    expect(found.opened.note).to.deep.equal(sent.payment.note);
    notes.groupPayment = {
      note: found.opened.note,
      index: found.index,
      owner: groups.first.spender,
    };
  });

  it("a quorum of two (members 1 and 3) withdraws from the group's note with a real proof", async function () {
    notes.groupChange = await withdrawTo(
      "group withdraw (2 of 3)",
      notes.groupPayment,
      100n,
    );
    expect(notes.groupChange.note.owner).to.equal(groups.first.spender.owner);
  });

  it("one member alone cannot sign a group spend", async function () {
    const membership = await acceptGroupPost(first.post, at, {
      copyKeySecret: (await seeds[0].groupCopyKey(0n, null)).secret,
    });
    const key = await groupSpendKey(
      membership.viewing,
      groupDoorOf(membership.post),
      {
        chainId: rp.chainId,
        d: 0n,
        account: null,
      },
    );
    let refused: unknown;
    try {
      await localGroupSpendSign(first.keys, [1n], 1, key, 0x5e7dn);
    } catch (e) {
      refused = e;
    }
    expect(refused).to.be.instanceOf(GroupError);
    expect((refused as GroupError).reason).to.equal("BAD_SIGNATURE");
  });

  it("removal: a new ceremony without member 3 and a new secret; the old quorum sweeps into the new group", async function () {
    const stayKeys = await Promise.all(
      seeds.slice(0, 2).map((s) => s.groupCopyKey(1n, 0n)),
    );
    second = await runLocalGroupCreation({
      copyKeys: stayKeys,
      doorKeys: await Promise.all(
        seeds
          .slice(0, 2)
          .map((s) => s.groupDoorKey(1n, rp.chainId, rp.addresses.pool, 0n)),
      ),
      threshold: 2,
      signers: [1n, 2n],
      at,
      context: 0x6702n,
    });
    expect(second.secret).to.not.equal(first.secret);
    posted = await boardPosts(await postOnBoard(second.post));
    expect(posted).to.have.length(2);

    const stay = await restoreGroups(seeds[1], posted, at);
    expect(stay.refused).to.deep.equal([]);
    expect(stay.groups.map((g) => g.membership.secret)).to.deep.equal([
      first.secret,
      second.secret,
    ]);
    groups.second = await asSpender(stay.groups[1].membership, second.keys, [
      1n,
      2n,
    ]);
    const oldQuorum = await asSpender(stay.groups[0].membership, first.keys, [
      1n,
      2n,
    ]);
    const sweep = await transferTo(
      "group sweep",
      { ...notes.groupChange, owner: oldQuorum.spender },
      groups.second.spender,
      notes.groupChange.note.value,
    );
    expect(sweep.change.note.value).to.equal(0n);
    const found = await discover(
      sweep.receipt,
      stay.groups[1].membership,
      groups.second.issued,
    );
    if (found === null) throw new Error("the new group found no swept row");
    expect(found.opened.note.value).to.equal(500n);
    notes.swept = {
      note: found.opened.note,
      index: found.index,
      owner: groups.second.spender,
    };
    removedView.receipt = sweep.receipt;
  });

  it("the removed member derives nothing new: no copy, no restore, no view of the swept note", async function () {
    const removed = seeds[2];
    for (const i of [0n, 1n, 2n]) {
      const k = await removed.groupCopyKey(i, i === 0n ? null : i - 1n);
      let refused: unknown;
      try {
        await acceptGroupPost(second.post, at, { copyKeySecret: k.secret });
      } catch (e) {
        refused = e;
      }
      expect((refused as GroupError).reason).to.equal("NOT_A_MEMBER");
    }
    const restored = await restoreGroups(removed, posted, at);
    expect(restored.groups.map((g) => g.membership.secret)).to.deep.equal([
      first.secret,
    ]);
    const oldMembership = restored.groups[0].membership;
    const oldIssued = await groupAddress(
      oldMembership.viewing,
      groupDoorOf(oldMembership.post),
      rp.chainId,
      0n,
    );
    if (removedView.receipt === undefined) throw new Error("sweep not landed");
    expect(
      await discover(removedView.receipt, oldMembership, oldIssued),
    ).to.equal(null);
    const oldKey = await groupSpendKey(
      oldMembership.viewing,
      groupDoorOf(oldMembership.post),
      {
        chainId: rp.chainId,
        d: 0n,
        account: null,
      },
    );
    expect(oldKey.owner).to.not.equal(notes.swept.note.owner);
    expect(oldKey.nk).to.not.equal(groups.second.spender.nk);
  });

  it("the new group's quorum spends the swept note with a real proof", async function () {
    await withdrawTo("new group withdraw (2 of 2)", notes.swept, 200n);
  });

  it("a member who stays restores the new group's secret from PSS alone", async function () {
    const store = new MemoryGroupStore();
    const membership = await acceptGroupPost(second.post, at, {
      copyKeySecret: (await seeds[0].groupCopyKey(1n, 0n)).secret,
    });
    await storeGroup(store, membership, 1n, at);
    const restored = await restoreGroupsFromStore(store);
    expect(restored.refused).to.deep.equal([]);
    expect(restored.groups[0].membership.secret).to.equal(second.secret);
    const key = await groupSpendKey(
      restored.groups[0].membership.viewing,
      groupDoorOf(restored.groups[0].membership.post),
      {
        chainId: rp.chainId,
        d: 0n,
        account: null,
      },
    );
    expect(key.owner).to.equal(notes.swept.note.owner);
  });
});
