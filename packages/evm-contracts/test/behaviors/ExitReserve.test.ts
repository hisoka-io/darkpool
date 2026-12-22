import { expect } from "chai";
import { ethers } from "hardhat";
import {
  loadFixture,
  setStorageAt,
  time,
} from "@nomicfoundation/hardhat-network-helpers";
import { DARK_POOL_INTERFACE } from "@hisoka/wallet-runtime";
import {
  completionActionParams,
  postingActionParams,
} from "@hisoka/wallets/note";
import { partialNote, type Partial } from "../helpers/partialNotes";
import { unlimitedOutflow } from "../helpers/poolGuards";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  CIRCUIT_POSTING,
  OPEN_CONTEXT,
  assetId,
  b32,
  boundParamsHash,
  currentSpendWords,
  depositStatement,
  freshWord,
  spendStatement,
} from "../helpers/statement";

/** `tree.nextLeafIndex`, the third word of hisoka.darkpool.tree (DarkPool.sol TREE_LOCATION). */
const NEXT_LEAF_SLOT =
  0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n + 2n;
const CAPACITY = 1n << 32n;
const RESERVE = 1n << 24n;
const ANSWER = ethers.id("onAdaptorSpend(address,uint256,bytes)").slice(0, 10);

async function fixture() {
  const f = await deployStubbedPool();
  const pool = await f.darkPool.getAddress();
  const token = await f.token.getAddress();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const asset = assetId(token, chainId);
  await unlimitedOutflow(f.darkPool, token, f.upgrader.address);
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, token, 10_000n),
    OPEN_CONTEXT,
  );
  await f.darkPool.checkpoint();

  const terms = async (partial: Partial) => ({
    core: partial.core,
    assetId: asset,
    minValue: 1n,
    refundTo: f.admin.address,
    expiry: BigInt(await time.latest()) + 3600n,
  });
  const posting = async (
    partial: Partial,
    t: { minValue: bigint; refundTo: string; expiry: bigint },
  ) => {
    const [cx, cy] = await f.darkPool.complianceKey();
    const bound = boundParamsHash({
      chainId,
      pool,
      circuitId: CIRCUIT_POSTING,
      ctx: OPEN_CONTEXT,
      actionParams: postingActionParams(
        partial.core,
        asset,
        t.minValue,
        t.refundTo,
        t.expiry,
      ),
    });
    return {
      proof: "0x",
      publicInputs: [
        bound,
        cx,
        cy,
        partial.core,
        partial.ephX,
        ...partial.ciphertext,
      ].map(b32),
      ctx: OPEN_CONTEXT,
    };
  };
  const setLeafCount = (n: bigint) => setStorageAt(pool, NEXT_LEAF_SLOT, n);
  const withdraw = async () => {
    const pi = spendStatement(
      CIRCUIT.WITHDRAW,
      await currentSpendWords(f.darkPool, f.keystore),
      {
        recipient: ethers.Wallet.createRandom().address,
        value: 3n,
        asset,
        intent: ethers.ZeroHash,
      },
    );
    return f.darkPool.withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash);
  };
  return {
    ...f,
    pool,
    tokenAddr: token,
    asset,
    terms,
    posting,
    setLeafCount,
    withdraw,
  };
}

describe("DarkPool: the last leaves serve exits", function () {
  it("refuses every entry and every reshaping of notes once 2^24 leaves are free, and takes them one leaf before", async function () {
    const f = await loadFixture(fixture);
    const words = () => currentSpendWords(f.darkPool, f.keystore);
    const deposit = async () =>
      f.darkPool.deposit(
        "0x",
        await depositStatement(f.darkPool, f.tokenAddr, 5n),
        OPEN_CONTEXT,
      );
    await f.setLeafCount(CAPACITY - RESERVE - 1n);
    await deposit();
    expect(await f.darkPool.getNextLeafIndex()).to.equal(CAPACITY - RESERVE);

    const refused: [string, () => Promise<unknown>][] = [
      ["deposit", deposit],
      [
        "payPosting",
        async () =>
          f.darkPool.payPosting(
            await f.terms(await partialNote(freshWord())),
            5n,
          ),
      ],
      [
        "privateTransfer",
        async () =>
          f.darkPool.privateTransfer(
            "0x",
            spendStatement(CIRCUIT.TRANSFER, await words()),
            OPEN_CONTEXT,
          ),
      ],
      [
        "join",
        async () =>
          f.darkPool.join(
            "0x",
            spendStatement(CIRCUIT.JOIN, await words()),
            OPEN_CONTEXT,
          ),
      ],
      [
        "split",
        async () =>
          f.darkPool.split(
            "0x",
            spendStatement(CIRCUIT.SPLIT, await words()),
            OPEN_CONTEXT,
          ),
      ],
      ["settle", () => f.darkPool.settle("0x", [])],
      [
        "settlePair",
        () =>
          f.darkPool.settlePair(
            { proof: "0x", publicInputs: [] },
            { proof: "0x", publicInputs: [] },
          ),
      ],
    ];
    for (const [name, act] of refused)
      await expect(act(), name).to.be.revertedWithCustomError(
        f.darkPool,
        "TreeReservedForExits",
      );
    expect(
      DARK_POOL_INTERFACE.getError("TreeReservedForExits")?.selector,
    ).to.equal(ethers.id("TreeReservedForExits()").slice(0, 10));
    expect(await f.darkPool.getNextLeafIndex()).to.equal(CAPACITY - RESERVE);
  });

  it("keeps the withdraw, the adaptor spend and the completion of a paid posting open to the last leaf", async function () {
    const f = await loadFixture(fixture);
    const paid = await partialNote(freshWord());
    const t = await f.terms(paid);
    await f.darkPool.payPosting(t, 50n);
    await f.setLeafCount(CAPACITY - RESERVE);
    await f.withdraw();
    await expect(
      f.darkPool.completePosting(t, 50n, await f.posting(paid, t)),
    ).to.emit(f.darkPool, "NoteCompleted");

    const adaptor = await (
      await ethers.getContractFactory("ScriptedAdaptor")
    ).deploy();
    const target = await adaptor.getAddress();
    const swapped = await partialNote(freshWord());
    const expiry = BigInt(await time.latest()) + 3600n;
    const cores = [{ core: swapped.core, assetId: f.asset, minValue: 1n }];
    const data = ethers.AbiCoder.defaultAbiCoder().encode(
      ["address[]", "uint256[]", "bytes", "bytes4"],
      [[f.tokenAddr], [5n], "0x", ANSWER],
    );
    await f.token.mint(target, 5n);
    const w = await currentSpendWords(f.darkPool, f.keystore);
    w.actionParams = completionActionParams(
      target,
      ethers.keccak256(data),
      cores,
      ethers.ZeroAddress,
      expiry,
    );
    const pi = spendStatement(CIRCUIT.WITHDRAW, w, {
      recipient: target,
      value: 5n,
      asset: f.asset,
      intent: ethers.ZeroHash,
    });
    await expect(
      f.darkPool.withdrawToAdaptor(
        "0x",
        pi,
        OPEN_CONTEXT,
        { data, cores, refund: ethers.ZeroAddress, expiry },
        [
          await f.posting(swapped, {
            minValue: 1n,
            refundTo: ethers.ZeroAddress,
            expiry,
          }),
        ],
      ),
    ).to.emit(f.darkPool, "NoteCompleted");

    await f.setLeafCount(CAPACITY - 1n);
    await f.withdraw();
    await expect(f.withdraw()).to.be.revertedWithCustomError(
      f.darkPool,
      "TreeIsFull",
    );
  });

  it("refunds an escrow at a full tree", async function () {
    const f = await loadFixture(fixture);
    const paid = await partialNote(freshWord());
    const t = await f.terms(paid);
    await f.darkPool.payPosting(t, 50n);
    await f.setLeafCount(CAPACITY);
    await time.increaseTo(t.expiry + 144n * 3600n);
    await expect(f.darkPool.refundPosting(t, 50n)).to.changeTokenBalance(
      f.token,
      f.admin,
      50n,
    );
  });
});
