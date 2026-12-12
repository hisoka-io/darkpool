import { expect } from "chai";
import { ethers } from "hardhat";
import { SeedRoot } from "@hisoka/wallets/keys";
import { FR_MODULUS, GRUMPKIN_ORDER } from "@hisoka/wallets/note";
import { type GroupPost, acceptGroupPost } from "@hisoka/wallets/frost";
import {
  type GroupCreationWords,
  groupCreation,
  readGroupPosts,
  restoreGroups,
} from "@hisoka/wallets/state";
import { runLocalGroupCreation } from "@hisoka/wallets/unsafe-sim";
import type { GroupBoard } from "../../typechain-types";

/** The pool the test group's door names; the board stores it as a word and checks only its range. */
const POOL = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const PHRASES = [
  "test test test test test test test test test test test junk",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
];

describe("GroupBoard", function () {
  this.timeout(120_000);

  let board: GroupBoard;
  let at: { chainId: bigint; board: bigint };
  let seeds: SeedRoot[];
  let post: GroupPost;
  let secret: bigint;

  before(async () => {
    board = await (await ethers.getContractFactory("GroupBoard")).deploy();
    const { chainId } = await ethers.provider.getNetwork();
    at = { chainId, board: BigInt(await board.getAddress()) };
    seeds = await Promise.all(PHRASES.map((p) => SeedRoot.fromMnemonic(p)));
    const created = await runLocalGroupCreation({
      copyKeys: await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null))),
      doorKeys: await Promise.all(
        seeds.map((s) => s.groupDoorKey(0n, chainId, POOL, null)),
      ),
      threshold: 2,
      signers: [2n, 3n],
      at,
      context: 0x6772n,
    });
    post = created.post;
    secret = created.secret;
  });

  it("posts a signed creation that every member restores from seed plus chain, showing the member count, the pool and the door keys", async () => {
    const tx = await board.post(groupCreation(post));
    const receipt = await tx.wait();
    if (receipt === null) throw new Error("no receipt");
    console.log(`      GroupBoard.post (3 members) gas: ${receipt.gasUsed}`);
    const parsed = receipt.logs.map((l) => board.interface.parseLog(l));
    expect(parsed).to.have.length(1);
    expect(parsed[0]?.args[0].copies.length).to.equal(6);
    expect(parsed[0]?.args[0].acks.length).to.equal(9);
    expect(parsed[0]?.args[0].pool).to.equal(BigInt(POOL));
    expect(parsed[0]?.args[0].doorKeys).to.deep.equal([...post.doorKeys]);
    const posts = await readGroupPosts(ethers.provider, {
      chainId: at.chainId,
      board: await board.getAddress(),
      fromBlock: 0,
      toBlock: receipt.blockNumber,
      maxBlockSpan: 1000,
    });
    expect(posts).to.deep.equal([post]);
    for (const seed of seeds) {
      const restored = await restoreGroups(seed, posts, at);
      expect(restored.refused).to.deep.equal([]);
      expect(restored.groups).to.have.length(1);
      expect(restored.groups[0].membership.secret).to.equal(secret);
      expect(restored.nextCopyIndex).to.equal(1n);
    }
    const accepted = await acceptGroupPost(posts[0], at, {
      copyKeySecret: (await seeds[0].groupCopyKey(0n, null)).secret,
    });
    expect(accepted.copy).to.equal(0);
  });

  it("refuses a creation of the wrong shape or with a word out of range", async () => {
    const base = groupCreation(post);
    const withCopies = (copies: bigint[]): GroupCreationWords => ({
      ...base,
      copies,
    });
    const withAcks = (acks: bigint[]): GroupCreationWords => ({
      ...base,
      acks,
    });
    const withDoorKeys = (doorKeys: bigint[]): GroupCreationWords => ({
      ...base,
      doorKeys,
    });
    const set = (
      field: keyof Omit<GroupCreationWords, "copies" | "acks" | "doorKeys">,
      v: bigint,
    ) => ({ ...base, [field]: v }) as GroupCreationWords;
    const copies = base.copies;
    const cases: [GroupCreationWords, string][] = [
      [withCopies(copies.slice(0, 5)), "OddCopyWords"],
      [withCopies([]), "MemberCount"],
      [withCopies(Array.from({ length: 66 }, () => 1n)), "MemberCount"],
      [set("threshold", 0n), "Threshold"],
      [set("threshold", 4n), "Threshold"],
      [set("gpkX", FR_MODULUS), "NonCanonicalWord"],
      [set("secretCommit", FR_MODULUS), "NonCanonicalWord"],
      [set("sigRY", FR_MODULUS), "NonCanonicalWord"],
      [set("sigZ", GRUMPKIN_ORDER), "ResponseOutOfRange"],
      [withCopies([...copies.slice(0, 5), FR_MODULUS]), "NonCanonicalWord"],
      [withCopies([0n, ...copies.slice(1)]), "ZeroEphemeral"],
      [withAcks(base.acks.slice(0, 8)), "AckWords"],
      [withAcks([...base.acks, 1n, 1n, 1n]), "AckWords"],
      [withAcks([...base.acks.slice(0, 8), FR_MODULUS]), "NonCanonicalWord"],
      [set("pool", 0n), "PoolWord"],
      [set("pool", 1n << 160n), "PoolWord"],
      [withDoorKeys(base.doorKeys.slice(0, 2)), "DoorKeyWords"],
      [withDoorKeys([...base.doorKeys, 1n]), "DoorKeyWords"],
      [
        withDoorKeys([...base.doorKeys.slice(0, 2), FR_MODULUS]),
        "NonCanonicalWord",
      ],
    ];
    for (const [tuple, error] of cases)
      await expect(board.post(tuple)).to.be.revertedWithCustomError(
        board,
        error,
      );
    await expect(
      board.post({
        ...base,
        copies: Array.from({ length: 64 }, () => 1n),
        acks: Array.from({ length: 96 }, () => 1n),
        doorKeys: Array.from({ length: 32 }, (_, i) => BigInt(i + 1)),
      }),
    ).to.emit(board, "GroupCreated");
    await expect(board.post(set("sigZ", GRUMPKIN_ORDER - 1n))).to.emit(
      board,
      "GroupCreated",
    );
    await expect(board.post(set("pool", (1n << 160n) - 1n))).to.emit(
      board,
      "GroupCreated",
    );
  });

  it("refuses a creation that carries one door key at two positions", async () => {
    const base = groupCreation(post);
    const [k0, k1, k2] = base.doorKeys;
    for (const [doorKeys, first, second] of [
      [[k0, k0, k2], 0, 1],
      [[k0, k1, k0], 0, 2],
      [[k0, k2, k2], 1, 2],
    ] as const)
      await expect(board.post({ ...base, doorKeys: [...doorKeys] }))
        .to.be.revertedWithCustomError(board, "DuplicateDoorKey")
        .withArgs(first, second);
    const keys = Array.from({ length: 32 }, (_, i) => BigInt(i + 1));
    keys[31] = keys[30];
    await expect(
      board.post({
        ...base,
        copies: Array.from({ length: 64 }, () => 1n),
        acks: Array.from({ length: 96 }, () => 1n),
        doorKeys: keys,
      }),
    )
      .to.be.revertedWithCustomError(board, "DuplicateDoorKey")
      .withArgs(30, 31);
  });
});
