import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  NoteDecryptError,
  ecdhX,
  fixedBase,
  leafOf,
  openNote,
  pointFromX,
  postingActionParams,
} from "@hisoka/wallets/note";
import type { MockERC20 } from "../../typechain-types";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  COMPLIANCE_SECRET,
  completions,
  partialNote,
  type Partial as PartialNote,
} from "../helpers/partialNotes";
import {
  CIRCUIT_POSTING,
  OPEN_CONTEXT,
  assetId,
  b32,
  boundParamsHash,
  depositStatement,
  freshWord,
} from "../helpers/statement";
import { poolGuards, unlimitedOutflow } from "../helpers/poolGuards";

const TWO_POW_128 = 1n << 128n;
const HOUR = 3600n;
const HARD_PAUSE = 72n * HOUR;
const REFUND_DELAY = HARD_PAUSE + 72n * HOUR;

/** An escrow's key: keccak256(abi.encode(leaf, posting action parameters)). */
function escrowId(leaf: bigint, t: Terms): string {
  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "bytes32"],
      [
        b32(leaf),
        postingActionParams(
          t.core,
          t.assetId,
          t.minValue,
          t.refundTo,
          t.expiry,
        ),
      ],
    ),
  );
}

interface Terms {
  core: bigint;
  assetId: bigint;
  minValue: bigint;
  refundTo: string;
  expiry: bigint;
}

async function fixture() {
  const f = await deployStubbedPool();
  const pool = await f.darkPool.getAddress();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const tokenAddr = await f.token.getAddress();
  const [, , , , , payer, stranger] = await ethers.getSigners();
  await f.token.mint(payer.address, 10n ** 24n);
  await f.token.connect(payer).approve(pool, ethers.MaxUint256);
  const [cx, cy] = await f.darkPool.complianceKey();
  await unlimitedOutflow(f.darkPool, tokenAddr, f.upgrader.address);

  /** Terms a payee posts for `partial` in the seed token, refunded to the payer. */
  async function terms(
    partial: PartialNote,
    over: Partial<Terms> = {},
  ): Promise<Terms> {
    const now = BigInt(await time.latest());
    return {
      core: partial.core,
      assetId: assetId(tokenAddr, chainId),
      minValue: 100n,
      refundTo: payer.address,
      expiry: now + 24n * HOUR,
      ...over,
    };
  }

  /** The payee's posting proof of `partial` over `t` (the stubbed verifier accepts any proof bytes). */
  function posting(partial: PartialNote, t: Terms) {
    return {
      proof: "0x",
      publicInputs: [
        b32(
          boundParamsHash({
            chainId,
            pool,
            circuitId: CIRCUIT_POSTING,
            ctx: OPEN_CONTEXT,
            actionParams: postingActionParams(
              t.core,
              t.assetId,
              t.minValue,
              t.refundTo,
              t.expiry,
            ),
          }),
        ),
        b32(cx),
        b32(cy),
        b32(partial.core),
        b32(partial.ephX),
        ...partial.ciphertext.map(b32),
      ],
      ctx: OPEN_CONTEXT,
    };
  }

  const pay = (t: Terms, value: bigint) =>
    f.darkPool.connect(payer).payPosting(t, value);
  const complete = (partial: PartialNote, t: Terms, value: bigint) =>
    f.darkPool.connect(stranger).completePosting(t, value, posting(partial, t));
  const refund = (t: Terms, value: bigint) =>
    f.darkPool.connect(stranger).refundPosting(t, value);

  return {
    ...f,
    pool,
    chainId,
    tokenAddr,
    payer,
    stranger,
    terms,
    posting,
    pay,
    complete,
    refund,
  };
}

describe("DarkPool: public payers pay into a posted core", function () {
  it("escrows the payment, and the payee's posting completes it into a note that opens from event data plus c", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    const leaf = await leafOf(partial.core, t.assetId, 250n);
    const poolBefore = await f.token.balanceOf(f.pool);
    const payerBefore = await f.token.balanceOf(f.payer.address);
    await expect(f.pay(t, 250n))
      .to.emit(f.darkPool, "PostingPaid")
      .withArgs(
        escrowId(leaf, t),
        b32(leaf),
        b32(partial.core),
        t.assetId,
        250n,
        t.minValue,
        t.refundTo,
        t.expiry,
      );
    expect(await f.token.balanceOf(f.pool)).to.equal(poolBefore + 250n);
    expect(await f.token.balanceOf(f.payer.address)).to.equal(
      payerBefore - 250n,
    );
    const nextLeaf = await f.darkPool.getNextLeafIndex();

    const receipt = (await (await f.complete(partial, t, 250n)).wait())!;
    const [done] = completions(f.darkPool, receipt);
    expect(done.leafIndex).to.equal(nextLeaf);
    expect(done.leaf).to.equal(leaf);
    expect(done.core).to.equal(partial.core);
    expect(await f.token.balanceOf(f.pool)).to.equal(poolBefore + 250n);

    const c = await fixedBase(COMPLIANCE_SECRET);
    const cek = await ecdhX(COMPLIANCE_SECRET, await pointFromX(done.ephX));
    const opened = await openNote(cek, c.x, {
      ciphertext: done.ct,
      leaf: done.leaf,
      core: done.core,
    });
    expect(opened.note.value).to.equal(250n);
    expect(opened.note.assetId).to.equal(t.assetId);
    expect(opened.note.owner).to.equal(partial.note.owner);
    const withoutCore = await openNote(cek, c.x, {
      ciphertext: done.ct,
      leaf: done.leaf,
    }).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(withoutCore).to.be.instanceOf(NoteDecryptError);
  });

  it("escrows a leaf on one set of terms once: no second payment of one value into one core, before or after it closes", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    const id = escrowId(await leafOf(partial.core, t.assetId, 300n), t);
    await f.pay(t, 300n);
    await expect(f.pay(t, 300n))
      .to.be.revertedWithCustomError(f.darkPool, "PostingEscrowUsed")
      .withArgs(id);
    await f.complete(partial, t, 300n);
    await expect(f.pay(t, 300n))
      .to.be.revertedWithCustomError(f.darkPool, "PostingEscrowUsed")
      .withArgs(id);
    await expect(f.complete(partial, t, 300n))
      .to.be.revertedWithCustomError(f.darkPool, "PostingNotOpen")
      .withArgs(id);
    // Another value is another leaf, so a 1-wei front-run cannot burn the payee's core.
    await f.pay(t, 301n);
    await f.complete(partial, t, 301n);
  });

  it("refuses a payment without a refund address, past its expiry, of zero, below the minimum or of 2^128", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await expect(
      f.pay({ ...t, refundTo: ethers.ZeroAddress }, 200n),
    ).to.be.revertedWithCustomError(f.darkPool, "PostingRefundUnset");
    const now = BigInt(await time.latest());
    await expect(f.pay({ ...t, expiry: now + 1n }, 200n))
      .to.be.revertedWithCustomError(f.darkPool, "PostingExpiryPassed")
      .withArgs(now + 1n);
    await expect(f.pay(t, 0n)).to.be.revertedWithCustomError(
      f.darkPool,
      "ValueZero",
    );
    await expect(f.pay(t, 99n))
      .to.be.revertedWithCustomError(f.darkPool, "CompletionBelowMinimum")
      .withArgs(b32(partial.core), 99n, 100n);
    const noteLib = await ethers.getContractFactory("NoteLibHarness");
    await expect(f.pay(t, TWO_POW_128))
      .to.be.revertedWithCustomError(noteLib, "NoteValueOutOfRange")
      .withArgs(TWO_POW_128);
  });

  it("pulls exactly like a deposit: the asset policy, a fee-on-transfer token and a token reporting 2^128 more", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());

    const fot = (await (
      await ethers.getContractFactory("MockFeeOnTransferERC20")
    ).deploy("Fee", "FEE", 18, 100)) as unknown as MockERC20;
    await fot.mint(f.payer.address, 10n ** 20n);
    await fot.connect(f.payer).approve(f.pool, ethers.MaxUint256);
    const fotTerms = await f.terms(partial, {
      assetId: assetId(await fot.getAddress(), f.chainId),
    });
    await expect(f.pay(fotTerms, 1000n)).to.be.revertedWithCustomError(
      f.darkPool,
      "FeeOnTransferUnsupported",
    );

    const inflating = await (
      await ethers.getContractFactory("MockInflatingERC20")
    ).deploy();
    await inflating.mint(f.payer.address, 10n ** 20n);
    await inflating.connect(f.payer).approve(f.pool, ethers.MaxUint256);
    await inflating.arm(f.pool, TWO_POW_128);
    const infTerms = await f.terms(partial, {
      assetId: assetId(await inflating.getAddress(), f.chainId),
    });
    await expect(f.pay(infTerms, 1000n)).to.be.revertedWithCustomError(
      f.darkPool,
      "FeeOnTransferUnsupported",
    );

    const policy = await (
      await ethers.getContractFactory("RevertingAssetPolicy")
    ).deploy();
    await f.darkPool
      .connect(f.upgrader)
      .setAssetPolicy(await policy.getAddress());
    await expect(f.pay(await f.terms(partial), 1000n)).to.be.reverted;
  });

  it("refuses an unproven core: terms the escrow does not hold, a posting over other terms or another core, a rejected proof", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await f.pay(t, 500n);
    const leaf = await leafOf(partial.core, t.assetId, 500n);

    // Other terms are another escrow, which nobody paid.
    const lowered = { ...t, minValue: 1n };
    await expect(f.complete(partial, lowered, 500n))
      .to.be.revertedWithCustomError(f.darkPool, "PostingNotOpen")
      .withArgs(escrowId(leaf, lowered));
    await expect(f.complete(partial, t, 499n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingNotOpen",
    );

    // A posting proven over other terms does not verify against the escrow's.
    const wrongTerms = f.posting(partial, {
      ...t,
      refundTo: f.stranger.address,
    });
    await expect(
      f.darkPool.completePosting(t, 500n, wrongTerms),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");

    // A posting of another core under the escrow's terms.
    const other = f.posting(partial, t);
    other.publicInputs[3] = b32(freshWord());
    await expect(
      f.darkPool.completePosting(t, 500n, other),
    ).to.be.revertedWithCustomError(f.darkPool, "PostingCoreMismatch");

    const falseVerifier = await (
      await ethers.getContractFactory("FalseVerifier")
    ).deploy();
    await f.darkPool
      .connect(f.upgrader)
      .setVerifier(CIRCUIT_POSTING, await falseVerifier.getAddress());
    await expect(f.complete(partial, t, 500n)).to.be.revertedWithCustomError(
      f.darkPool,
      "InvalidProof",
    );
  });

  it("refunds exactly the escrow once, only from the refund delay after expiry, and never after completion", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await f.pay(t, 400n);
    const leaf = await leafOf(partial.core, t.assetId, 400n);
    const id = escrowId(leaf, t);
    const opensAt = t.expiry + REFUND_DELAY;

    await time.increaseTo(t.expiry + 1n);
    await expect(f.refund(t, 400n))
      .to.be.revertedWithCustomError(f.darkPool, "PostingRefundNotOpen")
      .withArgs(id, opensAt);
    // A refund names the terms and value it escrowed; another value is another (unopened) leaf.
    await expect(f.refund(t, 399n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingNotOpen",
    );
    await time.setNextBlockTimestamp(opensAt - 1n);
    await expect(f.refund(t, 400n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingRefundNotOpen",
    );

    await time.setNextBlockTimestamp(opensAt);
    const payerBefore = await f.token.balanceOf(f.payer.address);
    const poolBefore = await f.token.balanceOf(f.pool);
    await expect(f.refund(t, 400n))
      .to.emit(f.darkPool, "PostingRefunded")
      .withArgs(id, b32(leaf), f.payer.address, 400n);
    expect(await f.token.balanceOf(f.payer.address)).to.equal(
      payerBefore + 400n,
    );
    expect(await f.token.balanceOf(f.pool)).to.equal(poolBefore - 400n);
    await expect(f.refund(t, 400n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingNotOpen",
    );
    await expect(f.complete(partial, t, 400n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingNotOpen",
    );
  });

  it("completes after the expiry until the refund opens, and a completed escrow never refunds", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await f.pay(t, 400n);
    await time.increaseTo(t.expiry + REFUND_DELAY - 10n);
    await f.complete(partial, t, 400n);
    await time.increaseTo(t.expiry + REFUND_DELAY + 1n);
    await expect(f.refund(t, 400n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingNotOpen",
    );
  });

  it("pause classes: payment stops under a soft pause, completion runs under it and stops under a hard pause, refund runs under the soft pause", async function () {
    const f = await loadFixture(fixture);
    const a = await partialNote(freshWord());
    const b = await partialNote(freshWord());
    const ta = await f.terms(a);
    const tb = await f.terms(b);
    await f.pay(ta, 200n);
    await f.pay(tb, 200n);

    await f.darkPool.connect(f.pauser).pause();
    await expect(
      f.pay(await f.terms(await partialNote(freshWord())), 200n),
    ).to.be.revertedWithCustomError(f.darkPool, "EnforcedPause");
    await f.complete(a, ta, 200n);

    await time.increaseTo(tb.expiry + REFUND_DELAY);
    await f.refund(tb, 200n);

    const c = await partialNote(freshWord());
    await f.darkPool.connect(f.admin).unpause();
    const tc = await f.terms(c);
    await f.pay(tc, 200n);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await expect(f.complete(c, tc, 200n)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
  });

  it("a hard pause over the expiry never turns a payment into a refund: the payee completes after it lifts", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await f.pay(t, 600n);
    await time.increaseTo(t.expiry - HOUR);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await time.increaseTo(t.expiry + HOUR);
    await expect(f.complete(partial, t, 600n)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
    await expect(f.refund(t, 600n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingRefundNotOpen",
    );
    const [hardPausedUntil] = await poolGuards(f.darkPool).exitState();
    expect(hardPausedUntil).to.be.lessThan(t.expiry + REFUND_DELAY);
    await time.increaseTo(hardPausedUntil);
    await f.complete(partial, t, 600n);
  });

  it("refunds under a running hard pause once the refund is open", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await f.pay(t, 700n);
    await time.increaseTo(t.expiry + REFUND_DELAY);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await expect(f.complete(partial, t, 700n)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
    const leaf = await leafOf(partial.core, t.assetId, 700n);
    await expect(f.refund(t, 700n))
      .to.emit(f.darkPool, "PostingRefunded")
      .withArgs(escrowId(leaf, t), b32(leaf), f.payer.address, 700n);
  });

  it("a hard pause that starts after the expiry still leaves the payee a whole episode to complete before the refund opens", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    await time.setNextBlockTimestamp(t.expiry - 2n);
    await f.pay(t, 650n);
    await time.setNextBlockTimestamp(t.expiry + 1n);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await time.increaseTo(t.expiry + HARD_PAUSE - 10n);
    await expect(f.complete(partial, t, 650n)).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
    await expect(f.refund(t, 650n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingRefundNotOpen",
    );
    const [hardPausedUntil] = await poolGuards(f.darkPool).exitState();
    expect(t.expiry + REFUND_DELAY - hardPausedUntil).to.be.greaterThanOrEqual(
      HARD_PAUSE - 1n,
    );
    await time.increaseTo(hardPausedUntil + HOUR);
    await expect(f.refund(t, 650n)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingRefundNotOpen",
    );
    await time.increaseTo(t.expiry + REFUND_DELAY - 2n);
    await f.complete(partial, t, 650n);
  });

  it("a payment on the payer's own terms into the payee's leaf never blocks the payment on the payee's terms", async function () {
    const f = await loadFixture(fixture);
    const partial = await partialNote(freshWord());
    const t = await f.terms(partial);
    const griefer = await f.terms(partial, {
      refundTo: f.stranger.address,
      expiry: t.expiry - HOUR,
    });
    await f.token.mint(f.stranger.address, 1000n);
    await f.token.connect(f.stranger).approve(f.pool, 1000n);
    await f.darkPool.connect(f.stranger).payPosting(griefer, 800n);

    await f.pay(t, 800n);
    const poolBefore = await f.token.balanceOf(f.pool);
    await f.complete(partial, t, 800n);
    expect(await f.token.balanceOf(f.pool)).to.equal(poolBefore);

    // The griefer's escrow takes no proof over the payee's terms and only refunds to its own address.
    await expect(
      f.darkPool.completePosting(griefer, 800n, f.posting(partial, t)),
    ).to.be.revertedWithCustomError(f.darkPool, "BoundParamsMismatch");
    await time.increaseTo(griefer.expiry + REFUND_DELAY);
    await expect(f.refund(griefer, 800n))
      .to.emit(f.darkPool, "PostingRefunded")
      .withArgs(
        escrowId(await leafOf(partial.core, t.assetId, 800n), griefer),
        b32(await leafOf(partial.core, t.assetId, 800n)),
        f.stranger.address,
        800n,
      );
    expect(await f.token.balanceOf(f.pool)).to.equal(poolBefore - 800n);
  });

  it("keeps deposits on their own small statement and exact pull", async function () {
    const f = await loadFixture(fixture);
    const before = await f.token.balanceOf(f.pool);
    await f.darkPool.deposit(
      "0x",
      await depositStatement(f.darkPool, f.tokenAddr, 123n),
      OPEN_CONTEXT,
    );
    expect(await f.token.balanceOf(f.pool)).to.equal(before + 123n);
  });
});
