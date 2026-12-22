import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type { Signer } from "ethers";
import type { KageSettlement } from "../../typechain-types";
import {
  KEYSTORE_WINDOW,
  NO_BOUND,
  PAIR_LAYOUT,
  SETTLE_ID,
  SIDE,
  SIDE_WORDS,
  b32,
  boundHash,
  deployPairPool,
  freshWord,
  proven,
  sideWords,
  spendWords,
  type SpendWords,
} from "./pairFixtures";

// KageSettlement on a verifier that accepts every statement proven as it stands: what the module itself checks (each
// side's statement length, bound hash and expiry, spent notes), that anyone may submit, and that the taker is the
// first side. The pool's pairing rules are in PairSettlement.test.ts.

const abi = ethers.AbiCoder.defaultAbiCoder();
const TAKER = 0;
const MAKER = 1;
const LOW_64 = (1n << 64n) - 1n;

/** The side statement's action parameters: the swap action with no parameters of its own. */
const SIDE_ACTION_PARAMS = ethers.keccak256(
  abi.encode(["bytes32"], [ethers.id("hisoka.howl.action.swap")]),
);

interface BoundFields {
  chainId: bigint;
  pool: string;
  circuitId: bigint;
  submitter: string;
  expiry: bigint;
  actionParams: string;
  record: [bigint, bigint];
}

interface Side {
  proof: string;
  publicInputs: string[];
  expiry: bigint;
  record: [bigint, bigint];
}

async function deployFixture() {
  const pool = await deployPairPool();
  const settlement = (await (
    await ethers.getContractFactory("KageSettlement")
  ).deploy(await pool.darkPool.getAddress())) as unknown as KageSettlement;
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await settlement.getAddress(),
      await pool.hashVerifier.getAddress(),
      await settlement.NULLIFIER_COUNT(),
      await settlement.OUTPUT_COUNT(),
      await settlement.EXTRA_COUNT(),
      NO_BOUND,
      NO_BOUND,
    );
  return {
    ...pool,
    settlement,
    chainId: (await ethers.provider.getNetwork()).chainId,
  };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

interface Swap {
  taker: Side;
  maker: Side;
}

/**
 * Two sides the verifier accepts and the module's checks pass: each side's bound hash over this chain, the pool, the
 * side statement id, the module as submitter, its expiry, the swap action and its record. `edit` changes one side's
 * signed fields before its bound hash is made, so a test can sign something the module will not rebuild; `words`
 * changes statement words before the proofs are made.
 */
async function swap(
  f: Fixture,
  opts: {
    expiry?: readonly [bigint, bigint];
    edit?: (fields: [BoundFields, BoundFields]) => void;
    words?: (taker: string[], maker: string[]) => void;
    spend?: readonly [SpendWords | undefined, SpendWords | undefined];
  } = {},
): Promise<Swap> {
  const w = await spendWords(f);
  const pis = [
    sideWords(opts.spend?.[TAKER] ?? w),
    sideWords(opts.spend?.[MAKER] ?? w),
  ];
  pis[MAKER][SIDE.want] = pis[TAKER][SIDE.give];
  pis[MAKER][SIDE.give] = pis[TAKER][SIDE.want];
  opts.words?.(pis[TAKER], pis[MAKER]);
  const pool = await f.darkPool.getAddress();
  const submitter = await f.settlement.getAddress();
  const fieldsOf = (p: number): BoundFields => ({
    chainId: f.chainId,
    pool,
    circuitId: SETTLE_ID,
    submitter,
    expiry: opts.expiry?.[p] ?? (BigInt(pis[p][SIDE.timeWord]) & LOW_64) + 600n,
    actionParams: SIDE_ACTION_PARAMS,
    record: [freshWord(), freshWord()],
  });
  const fields: [BoundFields, BoundFields] = [fieldsOf(TAKER), fieldsOf(MAKER)];
  const sides = fields.map((b) => ({ expiry: b.expiry, record: b.record }));
  opts.edit?.(fields);
  const sideOf = (p: number): Side => {
    pis[p][SIDE.bound] = b32(boundHash(fields[p]));
    return { ...proven(pis[p]), ...sides[p] };
  };
  return { taker: sideOf(TAKER), maker: sideOf(MAKER) };
}

const submit = (f: Fixture, s: Swap, from: Signer = f.user) =>
  f.settlement.connect(from).settleSwap(s.taker, s.maker);

describe("KageSettlement", function () {
  describe("layout", function () {
    it("the side statement id and the pair module layout", async function () {
      const { settlement } = await loadFixture(deployFixture);
      expect(await settlement.SETTLE_CIRCUIT_ID()).to.equal(SETTLE_ID);
      expect([
        await settlement.NULLIFIER_COUNT(),
        await settlement.OUTPUT_COUNT(),
        await settlement.EXTRA_COUNT(),
      ]).to.deep.equal(PAIR_LAYOUT.map(BigInt));
      expect(SIDE.fee + 7).to.equal(SIDE_WORDS);
    });
  });

  describe("settles", function () {
    it("anyone may submit: two unrelated senders each land a swap, with both nullifiers, six leaves, both sender records and both fee notes taker first", async function () {
      const f = await loadFixture(deployFixture);
      const [, , , , , first, second] = await ethers.getSigners();
      const poolAddr = await f.darkPool.getAddress();
      const balance = await f.token.balanceOf(poolAddr);
      for (const sender of [first, second]) {
        const s = await swap(f);
        const leafBefore = await f.darkPool.getNextLeafIndex();
        const tx = submit(f, s, sender);
        await expect(tx)
          .to.emit(f.settlement, "KageSwapSettled")
          .withArgs(
            s.taker.publicInputs[SIDE.nullifier],
            s.maker.publicInputs[SIDE.nullifier],
          );
        const receipt = await (await tx).wait();
        const moduleLogs = receipt!.logs
          .filter((l) => l.address === (f.settlement.target as string))
          .map((l) => f.settlement.interface.parseLog(l));
        const records = moduleLogs
          .filter((p) => p?.name === "SenderRecord")
          .map((p) => [p!.args.record0, p!.args.record1]);
        expect(records).to.deep.equal([s.taker.record, s.maker.record]);
        const fees = moduleLogs
          .filter((p) => p?.name === "SolverFeeNote")
          .map((p) => [p!.args.tag, p!.args.leaf, p!.args.cekWrap]);
        expect(fees).to.deep.equal(
          [s.taker, s.maker].map((side) => [
            BigInt(side.publicInputs[SIDE.feeTag]),
            side.publicInputs[SIDE.fee],
            BigInt(side.publicInputs[SIDE.feeCekWrap]),
          ]),
        );
        await expect(tx)
          .to.emit(f.darkPool, "ModuleSettled")
          .withArgs(await f.settlement.getAddress(), leafBefore, 6n);
        const poolLogs = receipt!.logs
          .filter((l) => l.address === poolAddr)
          .map((l) => f.darkPool.interface.parseLog(l)!);
        expect(
          poolLogs
            .filter((l) => l.name === "NullifierSpent")
            .map((l) => l.args.nullifierHash),
        ).to.deep.equal([
          s.taker.publicInputs[SIDE.nullifier],
          s.maker.publicInputs[SIDE.nullifier],
        ]);
        expect(
          poolLogs
            .filter((l) => l.name === "NewNote")
            .map((l) => l.args.commitment),
        ).to.deep.equal(
          [s.taker, s.maker].flatMap((side) =>
            [SIDE.change, SIDE.received, SIDE.fee].map(
              (at) => side.publicInputs[at],
            ),
          ),
        );
        expect(await f.darkPool.getNextLeafIndex()).to.equal(leafBefore + 6n);
      }
      expect(await f.token.balanceOf(poolAddr)).to.equal(balance);
    });

    it("a replay, and a swap reusing either party's note, revert NoteAlreadySpent before the pool verifies anything", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      await submit(f, s);
      await expect(submit(f, s))
        .to.be.revertedWithCustomError(f.settlement, "NoteAlreadySpent")
        .withArgs(s.taker.publicInputs[SIDE.nullifier]);
      const makerReuse = await swap(f, {
        words: (_, maker) => {
          maker[SIDE.nullifier] = s.maker.publicInputs[SIDE.nullifier];
        },
      });
      await expect(submit(f, makerReuse))
        .to.be.revertedWithCustomError(f.settlement, "NoteAlreadySpent")
        .withArgs(s.maker.publicInputs[SIDE.nullifier]);
    });

    it("refuses a side statement of any other length before reading it, on either side", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      const shapes = [
        s.taker.publicInputs.slice(0, SIDE_WORDS - 1),
        [...s.taker.publicInputs, b32(1n)],
        [],
      ];
      for (const pi of shapes) {
        await expect(
          f.settlement.settleSwap({ ...s.taker, publicInputs: pi }, s.maker),
        )
          .to.be.revertedWithCustomError(f.settlement, "SwapStatementLength")
          .withArgs(pi.length);
        await expect(
          f.settlement.settleSwap(s.taker, { ...s.maker, publicInputs: pi }),
        )
          .to.be.revertedWithCustomError(f.settlement, "SwapStatementLength")
          .withArgs(pi.length);
      }
    });

    it("a side without its fee note is refused: the fee words and the fee note dropped leave a 25-word shape", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      const bare = [
        ...s.maker.publicInputs.slice(0, SIDE.feeTag),
        ...s.maker.publicInputs.slice(SIDE.change, SIDE.fee),
      ];
      expect(bare).to.have.length(25);
      await expect(
        f.settlement.settleSwap(s.taker, { ...s.maker, publicInputs: bare }),
      )
        .to.be.revertedWithCustomError(f.settlement, "SwapStatementLength")
        .withArgs(25);
      await expect(submit(f, s)).to.emit(f.settlement, "SolverFeeNote");
    });

    it("the pool's pairing rules apply: sides whose legs do not cross are refused by the pool", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f, {
        words: (_, maker) => {
          maker[SIDE.give] = b32(freshWord());
        },
      });
      await expect(submit(f, s)).to.be.revertedWithCustomError(
        f.darkPool,
        "PairLegMismatch",
      );
    });

    it("a disabled module settles nothing", async function () {
      const f = await loadFixture(deployFixture);
      await f.darkPool
        .connect(f.pauser)
        .disableModule(await f.settlement.getAddress());
      await expect(submit(f, await swap(f)))
        .to.be.revertedWithCustomError(f.darkPool, "ModuleNotActive")
        .withArgs(await f.settlement.getAddress());
    });
  });

  describe("each side's bound hash", function () {
    const edits: Array<[string, (b: BoundFields) => void]> = [
      ["chain id", (b) => (b.chainId += 1n)],
      ["pool", (b) => (b.pool = ethers.Wallet.createRandom().address)],
      ["statement id", (b) => (b.circuitId = 1n)],
      ["submitter", (b) => (b.submitter = ethers.ZeroAddress)],
      ["action", (b) => (b.actionParams = ethers.ZeroHash)],
      ["record", (b) => (b.record = [b.record[0], b.record[1] + 1n])],
    ];
    for (const [side, name] of [
      [TAKER, "taker"],
      [MAKER, "maker"],
    ] as const) {
      it(`the ${name}'s bound hash over another chain, pool, statement id, submitter, action or record is refused SwapBoundMismatch`, async function () {
        const f = await loadFixture(deployFixture);
        for (const [label, edit] of edits) {
          const s = await swap(f, { edit: (b) => edit(b[side]) });
          await expect(submit(f, s), label).to.be.revertedWithCustomError(
            f.settlement,
            "SwapBoundMismatch",
          );
        }
        const signed = await swap(f);
        const other = { ...signed[name] };
        other.expiry -= 1n;
        const tx =
          name === "maker"
            ? f.settlement.settleSwap(signed.taker, other)
            : f.settlement.settleSwap(other, signed.maker);
        await expect(tx, "expiry").to.be.revertedWithCustomError(
          f.settlement,
          "SwapBoundMismatch",
        );
        await expect(submit(f, signed)).to.emit(
          f.settlement,
          "KageSwapSettled",
        );
      });
    }

    it("the sides are not interchangeable records: each side's expiry and record given to the other is refused", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      await expect(
        f.settlement.settleSwap(
          { ...s.taker, expiry: s.maker.expiry, record: s.maker.record },
          { ...s.maker, expiry: s.taker.expiry, record: s.taker.record },
        ),
      ).to.be.revertedWithCustomError(f.settlement, "SwapBoundMismatch");
    });
  });

  describe("expiry and the 6 h order life", function () {
    for (const [side, name] of [
      [TAKER, "taker"],
      [MAKER, "maker"],
    ] as const) {
      it(`the ${name}'s expiry: equal to the block time settles, one second past it is refused SwapExpired`, async function () {
        const f = await loadFixture(deployFixture);
        const at = BigInt(await time.latest()) + 60n;
        const expiry: [bigint, bigint] = [at + 600n, at + 600n];
        expiry[side] = at;
        const late = await swap(f, { expiry: [...expiry] });
        await time.setNextBlockTimestamp(at + 1n);
        await expect(submit(f, late))
          .to.be.revertedWithCustomError(f.settlement, "SwapExpired")
          .withArgs(late[name].publicInputs[SIDE.bound], at);
        expiry[side] = at + 10n;
        const atBlock = await swap(f, { expiry: [...expiry] });
        await time.setNextBlockTimestamp(at + 10n);
        await expect(submit(f, atBlock)).to.emit(
          f.settlement,
          "KageSwapSettled",
        );
      });

      it(`the ${name}'s expiry may sit exactly the keystore window after its proof time, never later (SwapExpiryPastWindow)`, async function () {
        const f = await loadFixture(deployFixture);
        const now = (await spendWords(f)).timeWord & LOW_64;
        const expiry: [bigint, bigint] = [now + 600n, now + 600n];
        expiry[side] = now + KEYSTORE_WINDOW + 1n;
        const over = await swap(f, { expiry: [...expiry] });
        await expect(submit(f, over))
          .to.be.revertedWithCustomError(f.settlement, "SwapExpiryPastWindow")
          .withArgs(
            over[name].publicInputs[SIDE.bound],
            now + KEYSTORE_WINDOW + 1n,
            KEYSTORE_WINDOW,
          );
        expiry[side] = now + KEYSTORE_WINDOW;
        await expect(submit(f, await swap(f, { expiry: [...expiry] }))).to.emit(
          f.settlement,
          "KageSwapSettled",
        );
      });
    }

    it("an order past 6 h is refused: the taker's order expires at most the keystore window after its proof", async function () {
      const f = await loadFixture(deployFixture);
      const old = await spendWords(f);
      const takerNow = old.timeWord & LOW_64;
      await time.setNextBlockTimestamp(takerNow + KEYSTORE_WINDOW + 1n);
      await ethers.provider.send("evm_mine", []);
      const fresh = await spendWords(f);
      const s = await swap(f, {
        spend: [old, fresh],
        expiry: [takerNow + KEYSTORE_WINDOW, (fresh.timeWord & LOW_64) + 600n],
      });
      await expect(submit(f, s))
        .to.be.revertedWithCustomError(f.settlement, "SwapExpired")
        .withArgs(s.taker.publicInputs[SIDE.bound], takerNow + KEYSTORE_WINDOW);
    });

    it("each party's keystore root and hook root go through the pool's checks; a proof older than the window never reaches the pool", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f, {
        words: (_, maker) => {
          maker[SIDE.ksRoot] = b32(0xabcn);
        },
      });
      await expect(submit(f, s))
        .to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent")
        .withArgs(b32(0xabcn));
      for (const side of [TAKER, MAKER]) {
        const h = await swap(f, {
          words: (taker, maker) => {
            (side === TAKER ? taker : maker)[SIDE.hookRoot] = b32(7n);
          },
        });
        await expect(submit(f, h)).to.be.revertedWithCustomError(
          f.darkPool,
          "HookRootStale",
        );
      }
      const w = await spendWords(f);
      const latest = BigInt(await time.latest());
      const stale = await swap(f, {
        spend: [
          w,
          {
            ...w,
            timeWord:
              (latest - KEYSTORE_WINDOW - 60n) | ((w.timeWord >> 64n) << 64n),
          },
        ],
        expiry: [latest + 600n, latest + 600n],
      });
      await expect(submit(f, stale)).to.be.revertedWithCustomError(
        f.settlement,
        "SwapExpiryPastWindow",
      );
    });
  });

  describe("constructor", function () {
    it("rejects a zero or code-less pool", async function () {
      const Factory = await ethers.getContractFactory("KageSettlement");
      await expect(
        Factory.deploy(ethers.ZeroAddress),
      ).to.be.revertedWithCustomError(Factory, "ZeroAddress");
      await expect(
        Factory.deploy(ethers.Wallet.createRandom().address),
      ).to.be.revertedWithCustomError(Factory, "PoolHasNoCode");
    });
  });
});
