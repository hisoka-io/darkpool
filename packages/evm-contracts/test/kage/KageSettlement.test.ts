import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { boundParamsHash, swapActionParams } from "@hisoka/wallets/note";
import { SETTLE_LAYOUT, SWAP_SETTLE_CIRCUIT_ID } from "@hisoka/prover";
import {
  NO_BOUND,
  b32,
  deployStubbedPool,
} from "../helpers/settlementFixtures";
import {
  KEYSTORE_WINDOW,
  OPEN_CONTEXT,
  currentSpendWords,
  dataHash,
  depositStatement,
  freshWord,
  moduleContextIndex,
  moduleNullifierIndex,
  moduleRootIndex,
  moduleStatement,
  timeWord,
  type ModuleLayout,
  type PartyWords,
  type SpendWords,
} from "../helpers/statement";
import type { KageSettlement } from "../../typechain-types";

// KageSettlement on an accept-all module verifier: what the module itself checks (each side's bound hash and expiry,
// the statement length, spent notes) and that anyone may submit. The real swap_settle proof runs in
// KageSettlementRealProof.test.ts.

const LAYOUT: ModuleLayout = { k: 2, m: 6, e: 6 };
const MAKER = 0;
const TAKER = 1;

interface Side {
  expiry: bigint;
  record: [bigint, bigint];
}

interface BoundFields {
  chainId: bigint;
  pool: string;
  circuitId: bigint;
  submitter: string;
  expiry: bigint;
  terms: bigint;
  record: readonly [bigint, bigint];
}

function swapBound(b: BoundFields): bigint {
  return boundParamsHash({
    chainId: b.chainId,
    pool: b.pool,
    circuitId: b.circuitId,
    submitter: b.submitter,
    expiry: b.expiry,
    actionParams: swapActionParams(b.terms),
    dataHash: dataHash(b.record),
  });
}

async function deployFixture() {
  const pool = await deployStubbedPool();
  const settlement = (await (
    await ethers.getContractFactory("KageSettlement")
  ).deploy(await pool.darkPool.getAddress())) as unknown as KageSettlement;
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await settlement.getAddress(),
      await pool.stub.getAddress(),
      await settlement.NULLIFIER_COUNT(),
      await settlement.OUTPUT_COUNT(),
      await settlement.EXTRA_COUNT(),
      NO_BOUND,
      NO_BOUND,
    );
  await pool.darkPool.deposit(
    "0x",
    await depositStatement(
      pool.darkPool,
      await pool.token.getAddress(),
      1_000n,
    ),
    OPEN_CONTEXT,
  );
  await pool.darkPool.checkpoint();
  return {
    ...pool,
    settlement,
    chainId: (await ethers.provider.getNetwork()).chainId,
  };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

interface Swap {
  pi: string[];
  maker: Side;
  taker: Side;
  /** The bound fields each side signed, maker first. */
  fields: [BoundFields, BoundFields];
}

/**
 * A settle statement the stub verifier accepts and the module's checks pass: each side's bound hash over this chain,
 * the pool, the settle id, the module as submitter, its expiry, its terms commitment and its record. `edit` changes
 * one side's signed fields after the honest ones are drawn, so a test can sign something the module will not rebuild.
 */
async function swap(
  f: Fixture,
  opts: {
    parties?: readonly PartyWords[];
    expiry?: readonly [bigint, bigint];
    edit?: (fields: [BoundFields, BoundFields]) => void;
  } = {},
): Promise<Swap> {
  const w: SpendWords = await currentSpendWords(f.darkPool, f.keystore);
  const pi = moduleStatement(LAYOUT, w, opts.parties ?? []);
  const nowOf = (p: number) =>
    BigInt(pi[moduleContextIndex(p) + 1]) & ((1n << 64n) - 1n);
  const sideOf = (p: number): Side => ({
    expiry: opts.expiry?.[p] ?? nowOf(p) + 600n,
    record: [freshWord(), freshWord()],
  });
  const sides: [Side, Side] = [sideOf(MAKER), sideOf(TAKER)];
  const terms = [
    BigInt(pi[SETTLE_LAYOUT.makerTerms]),
    BigInt(pi[SETTLE_LAYOUT.takerTerms]),
  ];
  const pool = await f.darkPool.getAddress();
  const submitter = await f.settlement.getAddress();
  const fieldsOf = (p: number): BoundFields => ({
    chainId: f.chainId,
    pool,
    circuitId: SWAP_SETTLE_CIRCUIT_ID,
    submitter,
    expiry: sides[p].expiry,
    terms: terms[p],
    record: sides[p].record,
  });
  const fields: [BoundFields, BoundFields] = [fieldsOf(MAKER), fieldsOf(TAKER)];
  opts.edit?.(fields);
  pi[SETTLE_LAYOUT.makerBound] = b32(swapBound(fields[MAKER]));
  pi[SETTLE_LAYOUT.takerBound] = b32(swapBound(fields[TAKER]));
  return { pi, maker: sides[MAKER], taker: sides[TAKER], fields };
}

const submit = (f: Fixture, s: Swap, from = f.user) =>
  f.settlement.connect(from).settleSwap("0x", s.pi, s.maker, s.taker);

describe("KageSettlement", function () {
  describe("layout", function () {
    it("the settle id and module layout match the TypeScript settle layout and the pool's generic module layout", async function () {
      const { settlement } = await loadFixture(deployFixture);
      expect(await settlement.SETTLE_CIRCUIT_ID()).to.equal(
        SWAP_SETTLE_CIRCUIT_ID,
      );
      expect([
        await settlement.NULLIFIER_COUNT(),
        await settlement.OUTPUT_COUNT(),
        await settlement.EXTRA_COUNT(),
      ]).to.deep.equal([2n, 6n, 6n]);
      expect(SETTLE_LAYOUT.takerBound).to.equal(moduleContextIndex(1));
      expect(SETTLE_LAYOUT.takerTerms).to.equal(moduleContextIndex(2));
      expect([
        SETTLE_LAYOUT.makerTerms,
        SETTLE_LAYOUT.takerFeeTag,
        SETTLE_LAYOUT.takerFeeCekWrap,
        SETTLE_LAYOUT.makerFeeTag,
        SETTLE_LAYOUT.makerFeeCekWrap,
      ]).to.deep.equal([11, 12, 13, 14, 15]);
      expect(SETTLE_LAYOUT.takerNullifier).to.equal(
        moduleNullifierIndex(LAYOUT),
      );
      expect(SETTLE_LAYOUT.root).to.equal(moduleRootIndex(LAYOUT));
      expect(SETTLE_LAYOUT.outputs).to.have.length(6);
      expect(SETTLE_LAYOUT.outputs[5].ciphertext + 5).to.equal(61);
    });
  });

  describe("settles", function () {
    it("anyone may submit: two unrelated senders each land a swap, with both nullifiers, six leaves, both sender records maker first and both fee notes taker first", async function () {
      const f = await loadFixture(deployFixture);
      const [, , , , , first, second] = await ethers.getSigners();
      const poolAddr = await f.darkPool.getAddress();
      const balance = await f.token.balanceOf(poolAddr);
      for (const sender of [first, second]) {
        const s = await swap(f);
        const leafBefore = await f.darkPool.getNextLeafIndex();
        const tx = submit(f, s, sender);
        const L = SETTLE_LAYOUT;
        await expect(tx)
          .to.emit(f.settlement, "KageSwapSettled")
          .withArgs(s.pi[L.takerNullifier], s.pi[L.makerNullifier]);
        const receipt = await (await tx).wait();
        const moduleLogs = receipt!.logs
          .filter((l) => l.address === (f.settlement.target as string))
          .map((l) => f.settlement.interface.parseLog(l));
        const records = moduleLogs
          .filter((p) => p?.name === "SenderRecord")
          .map((p) => [p!.args.record0, p!.args.record1]);
        expect(records).to.deep.equal([s.maker.record, s.taker.record]);
        const fees = moduleLogs
          .filter((p) => p?.name === "SolverFeeNote")
          .map((p) => [p!.args.tag, p!.args.leaf, p!.args.cekWrap]);
        expect(fees).to.deep.equal([
          [
            BigInt(s.pi[L.takerFeeTag]),
            s.pi[L.outputs[4].leaf],
            BigInt(s.pi[L.takerFeeCekWrap]),
          ],
          [
            BigInt(s.pi[L.makerFeeTag]),
            s.pi[L.outputs[5].leaf],
            BigInt(s.pi[L.makerFeeCekWrap]),
          ],
        ]);
        await expect(tx)
          .to.emit(f.darkPool, "ModuleSettled")
          .withArgs(await f.settlement.getAddress(), leafBefore, 6n);
        expect(
          await f.darkPool.isNullifierSpent(s.pi[L.takerNullifier]),
        ).to.equal(true);
        expect(
          await f.darkPool.isNullifierSpent(s.pi[L.makerNullifier]),
        ).to.equal(true);
        expect(await f.darkPool.getNextLeafIndex()).to.equal(leafBefore + 6n);
      }
      expect(await f.token.balanceOf(poolAddr)).to.equal(balance);
    });

    it("a replay, and a swap reusing either party's note, revert NoteAlreadySpent before the pool verifies anything", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      await submit(f, s);
      const { takerNullifier: tn, makerNullifier: mn } = SETTLE_LAYOUT;
      await expect(submit(f, s))
        .to.be.revertedWithCustomError(f.settlement, "NoteAlreadySpent")
        .withArgs(s.pi[tn]);
      const makerReuse = await swap(f);
      makerReuse.pi[mn] = s.pi[mn];
      await expect(submit(f, makerReuse))
        .to.be.revertedWithCustomError(f.settlement, "NoteAlreadySpent")
        .withArgs(s.pi[mn]);
    });

    it("refuses a statement of any other length before reading it", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      for (const pi of [s.pi.slice(0, 60), [...s.pi, b32(1n)], []]) {
        await expect(f.settlement.settleSwap("0x", pi, s.maker, s.taker))
          .to.be.revertedWithCustomError(f.settlement, "SwapStatementLength")
          .withArgs(pi.length);
      }
    });

    it("a settlement without its fee legs is refused: the four fee words and both fee notes dropped leave the 43-word shape", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f);
      const L = SETTLE_LAYOUT;
      const bare = [
        ...s.pi.slice(0, L.takerFeeTag),
        ...s.pi.slice(L.takerNullifier, L.outputs[4].leaf),
      ];
      expect(bare).to.have.length(43);
      await expect(f.settlement.settleSwap("0x", bare, s.maker, s.taker))
        .to.be.revertedWithCustomError(f.settlement, "SwapStatementLength")
        .withArgs(43);
      await expect(submit(f, s)).to.emit(f.settlement, "SolverFeeNote");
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
      ["settle id", (b) => (b.circuitId = 1n)],
      ["submitter", (b) => (b.submitter = ethers.ZeroAddress)],
      ["terms", (b) => (b.terms += 1n)],
      ["record", (b) => (b.record = [b.record[0], b.record[1] + 1n])],
    ];
    for (const [side, name] of [
      [MAKER, "maker"],
      [TAKER, "taker"],
    ] as const) {
      it(`the ${name}'s bound hash over another chain, pool, settle id, submitter, terms or record is refused SwapBoundMismatch`, async function () {
        const f = await loadFixture(deployFixture);
        for (const [label, edit] of edits) {
          const s = await swap(f, { edit: (b) => edit(b[side]) });
          await expect(submit(f, s), label).to.be.revertedWithCustomError(
            f.settlement,
            "SwapBoundMismatch",
          );
        }
        const signed = await swap(f);
        const other = { ...signed[name === "maker" ? "maker" : "taker"] };
        other.expiry -= 1n;
        const tx =
          name === "maker"
            ? f.settlement.settleSwap("0x", signed.pi, other, signed.taker)
            : f.settlement.settleSwap("0x", signed.pi, signed.maker, other);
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
  });

  describe("expiry and the 6 h order life", function () {
    for (const [side, name] of [
      [MAKER, "maker"],
      [TAKER, "taker"],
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
          .withArgs(late.pi[side === MAKER ? 0 : 6], at);
        const atBlock = await swap(f, {
          expiry: [...expiry].map((e) => (e === at ? at + 10n : e)) as [
            bigint,
            bigint,
          ],
        });
        await time.setNextBlockTimestamp(at + 10n);
        await expect(submit(f, atBlock)).to.emit(
          f.settlement,
          "KageSwapSettled",
        );
      });

      it(`the ${name}'s expiry may sit exactly the keystore window after its proof time, never later (SwapExpiryPastWindow)`, async function () {
        const f = await loadFixture(deployFixture);
        const w = await currentSpendWords(f.darkPool, f.keystore);
        const now = w.timeWord & ((1n << 64n) - 1n);
        const expiry: [bigint, bigint] = [now + 600n, now + 600n];
        expiry[side] = now + KEYSTORE_WINDOW + 1n;
        const over = await swap(f, { expiry: [...expiry] });
        await expect(submit(f, over))
          .to.be.revertedWithCustomError(f.settlement, "SwapExpiryPastWindow")
          .withArgs(
            over.pi[side === MAKER ? 0 : 6],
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

    it("an intent past 6 h is refused: the taker's order expires at most the keystore window after its proof", async function () {
      const f = await loadFixture(deployFixture);
      const w = await currentSpendWords(f.darkPool, f.keystore);
      const takerNow = w.timeWord & ((1n << 64n) - 1n);
      await time.setNextBlockTimestamp(takerNow + KEYSTORE_WINDOW + 1n);
      await ethers.provider.send("evm_mine", []);
      const fresh = await currentSpendWords(f.darkPool, f.keystore);
      const s = await swap(f, {
        parties: [{ timeWord: fresh.timeWord }, { timeWord: w.timeWord }],
        expiry: [
          (fresh.timeWord & ((1n << 64n) - 1n)) + 600n,
          takerNow + KEYSTORE_WINDOW,
        ],
      });
      await expect(submit(f, s))
        .to.be.revertedWithCustomError(f.settlement, "SwapExpired")
        .withArgs(s.pi[6], takerNow + KEYSTORE_WINDOW);
    });

    it("each party's keystore root and hook root go through the pool's checks; a proof older than the window never reaches the pool", async function () {
      const f = await loadFixture(deployFixture);
      const s = await swap(f, { parties: [{}, { ksRoot: b32(0xabcn) }] });
      await expect(submit(f, s))
        .to.be.revertedWithCustomError(f.keystore, "KeystoreRootNotRecent")
        .withArgs(b32(0xabcn));
      for (const parties of [
        [{ hookRoot: 7n }, {}],
        [{}, { hookRoot: 7n }],
      ]) {
        const h = await swap(f, { parties });
        await expect(submit(f, h)).to.be.revertedWithCustomError(
          f.darkPool,
          "HookRootStale",
        );
      }
      const stale = await swap(f, {
        parties: [
          {},
          {
            timeWord: timeWord(
              BigInt(await time.latest()) - KEYSTORE_WINDOW - 60n,
              (await currentSpendWords(f.darkPool, f.keystore)).timeWord >> 64n,
            ),
          },
        ],
        expiry: [
          BigInt(await time.latest()) + 600n,
          BigInt(await time.latest()) + 600n,
        ],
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
