import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { ContractTransactionReceipt } from "ethers";
import {
  deployDarkPoolFixture,
  mintSelfNote,
  evenYEphemeral,
  newSeededTree,
  userSpendScalar,
  COMPLIANCE_PK,
  BuiltNote,
} from "../../helpers/fixtures";
import { deployShareVault, UNIT } from "./yieldFixtures";
import { toFr, addressToFr, packParents, publicKey, Fr } from "@hisoka/wallets";
import {
  proveDeposit,
  proveWithdraw,
  provePublicClaim,
  ProofData,
} from "@hisoka/prover";
import {
  YieldSwitchAdaptor,
  YieldSwitchAdaptor__factory,
} from "../../../typechain-types";

const BN254_P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const TO_YIELD = 0;
const TO_PLAIN = 1;
const SHARE_UNIT = 10n ** 24n;
// The bb --optimized verifier reverts from assembly rather than returning false, so DarkPool's InvalidProof never
// fires for a proof whose public inputs were altered; the transcript diverges and sumcheck fails.
const SUMCHECK_FAILED = ethers.id("SumcheckFailed()").slice(0, 10);

async function expectVerifierRejects(tx: Promise<unknown>) {
  try {
    await tx;
  } catch (e) {
    const data = (e as { data?: string }).data;
    expect(data, "revert data").to.equal(SUMCHECK_FAILED);
    return;
  }
  throw new Error("expected the verifier to reject the proof");
}

interface SwitchTerms {
  vault: string;
  direction: number;
  minOut: bigint;
  recipient: { ownerX: bigint; ownerY: bigint };
  salt: bigint;
}

/** Mirror of YieldSwitchAdaptor.intentHashOf: keccak256 of the ABI-encoded terms, reduced into BN254 Fr. */
function switchIntent(
  chainId: bigint,
  adaptor: string,
  s: SwitchTerms,
  deadline: bigint,
): bigint {
  const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
    [
      "uint256",
      "uint256",
      "address",
      "address",
      "uint8",
      "uint256",
      "uint256",
      "uint256",
      "uint256",
      "uint256",
    ],
    [
      1n,
      chainId,
      adaptor,
      s.vault,
      s.direction,
      s.minOut,
      s.recipient.ownerX,
      s.recipient.ownerY,
      s.salt,
      deadline,
    ],
  );
  return BigInt(ethers.keccak256(encoded)) % BN254_P;
}

function gas(label: string, receipt: ContractTransactionReceipt | null) {
  if (!receipt) throw new Error(`${label}: no receipt`);
  console.log(`      GAS|${label}|${receipt.gasUsed}`);
  return receipt.gasUsed;
}

async function yieldFixture() {
  const base = await deployDarkPoolFixture();
  const { deployer, compliance } = base;
  const { vault, venue } = await deployShareVault({
    token: base.token,
    owner: deployer,
    feeRecipient: compliance.address,
    seed: UNIT,
  });
  const adaptor: YieldSwitchAdaptor = await (
    (await ethers.getContractFactory(
      "YieldSwitchAdaptor",
    )) as unknown as YieldSwitchAdaptor__factory
  ).deploy(await base.darkPool.getAddress(), deployer.address);
  await adaptor.listVault(await vault.getAddress());
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { ...base, vault, venue, adaptor, chainId };
}

/** loadFixture returns the same object every time, so the local tree is built fresh per test. */
async function setup() {
  return { ...(await loadFixture(yieldFixture)), tree: await newSeededTree() };
}

type Ctx = Awaited<ReturnType<typeof setup>>;

/** Inserts every leaf the receipt appended, in leaf-index order, so the local tree tracks the pool. */
async function syncTree(ctx: Ctx, receipt: ContractTransactionReceipt | null) {
  if (!receipt) throw new Error("syncTree: no receipt");
  const pool = await ctx.darkPool.getAddress();
  const leaves: { index: bigint; commitment: string }[] = [];
  for (const log of receipt.logs) {
    if (log.address.toLowerCase() !== pool.toLowerCase()) continue;
    const parsed = ctx.darkPool.interface.parseLog(log);
    if (parsed?.name === "NewNote" || parsed?.name === "NewPrivateMemo") {
      leaves.push({ index: parsed.args[0], commitment: parsed.args[1] });
    }
  }
  leaves.sort((a, b) => (a.index < b.index ? -1 : 1));
  for (const l of leaves) await ctx.tree.insert(toFr(l.commitment));
}

function memoOf(ctx: Ctx, receipt: ContractTransactionReceipt | null) {
  if (!receipt) throw new Error("memoOf: no receipt");
  for (const log of receipt.logs) {
    const parsed = (() => {
      try {
        return ctx.darkPool.interface.parseLog(log);
      } catch {
        return null;
      }
    })();
    if (parsed?.name === "NewPublicMemo") {
      return {
        memoId: parsed.args[0] as string,
        asset: parsed.args[1] as string,
        value: parsed.args[2] as bigint,
      };
    }
  }
  throw new Error("no NewPublicMemo in receipt");
}

interface OwnedNote {
  built: BuiltNote;
  index: number;
  spendScalar: Fr;
}

let ephSeed = 0x10000n;
const nextEph = () => evenYEphemeral((ephSeed += 0x101n));

async function shield(
  ctx: Ctx,
  asset: string,
  amount: bigint,
  label: string,
): Promise<OwnedNote> {
  const spendScalar = await userSpendScalar(ctx.alice.address);
  const eph = nextEph();
  const built = await mintSelfNote(
    eph,
    amount,
    spendScalar,
    addressToFr(asset),
  );
  const proof = await proveDeposit({
    compliancePk: COMPLIANCE_PK,
    note: built.note,
    eph,
  });
  const token = await ethers.getContractAt("MockERC20", asset);
  await token
    .connect(ctx.alice)
    .approve(await ctx.darkPool.getAddress(), amount);
  const receipt = await (
    await ctx.darkPool
      .connect(ctx.alice)
      .deposit(proof.proof, proof.publicInputs)
  ).wait();
  gas(label, receipt);
  const index = ctx.tree.nextLeafIndex;
  await syncTree(ctx, receipt);
  return { built, index, spendScalar };
}

async function shieldIntoShares(ctx: Ctx, shares: bigint): Promise<OwnedNote> {
  const vaultAddr = await ctx.vault.getAddress();
  const spendScalar = await userSpendScalar(ctx.alice.address);
  const eph = nextEph();
  const built = await mintSelfNote(
    eph,
    shares,
    spendScalar,
    addressToFr(vaultAddr),
  );
  const proof = await proveDeposit({
    compliancePk: COMPLIANCE_PK,
    note: built.note,
    eph,
  });
  const maxAssets = await ctx.vault.previewMint(shares);
  await ctx.token
    .connect(ctx.alice)
    .approve(await ctx.adaptor.getAddress(), maxAssets);
  const receipt = await (
    await ctx.adaptor
      .connect(ctx.alice)
      .depositToYield(
        vaultAddr,
        shares,
        maxAssets,
        proof.proof,
        proof.publicInputs,
      )
  ).wait();
  gas("depositToYield (real deposit proof)", receipt);
  const index = ctx.tree.nextLeafIndex;
  await syncTree(ctx, receipt);
  return { built, index, spendScalar };
}

async function proveSpend(
  ctx: Ctx,
  note: OwnedNote,
  value: bigint,
  recipient: string,
  intentHash: bigint,
): Promise<ProofData> {
  const changeEph = nextEph();
  const change = await mintSelfNote(
    changeEph,
    note.built.note.value.toBigInt() - value,
    note.spendScalar,
    note.built.note.assetId,
    packParents([{ leafIndex: note.index }, { leafIndex: 0 }]),
  );
  return proveWithdraw({
    withdrawValue: toFr(value),
    recipient: addressToFr(recipient),
    intentHash: toFr(intentHash),
    compliancePk: COMPLIANCE_PK,
    oldNote: note.built.note,
    spendScalar: note.spendScalar,
    oldNoteIndex: note.index,
    oldNotePath: ctx.tree.getMerklePath(note.index),
    changeNote: change.note,
    changeEph,
  });
}

async function claim(
  ctx: Ctx,
  memo: { memoId: string; asset: string; value: bigint },
  oneTimeSk: Fr,
  salt: bigint,
  label: string,
): Promise<OwnedNote> {
  const [ownerX, ownerY] = publicKey(oneTimeSk);
  const spendScalar = await userSpendScalar(ctx.alice.address);
  const eph = nextEph();
  const assetFr = addressToFr(memo.asset);
  const noteOut = await mintSelfNote(eph, memo.value, spendScalar, assetFr);
  const latest = await ethers.provider.getBlock("latest");
  const proof = await provePublicClaim({
    memoId: toFr(memo.memoId),
    compliancePk: COMPLIANCE_PK,
    currentTimestamp: latest!.timestamp,
    val: toFr(memo.value),
    assetId: assetFr,
    timelock: toFr(0n),
    ownerX: toFr(ownerX),
    ownerY: toFr(ownerY),
    salt: toFr(salt),
    recipientSk: oneTimeSk,
    noteOut: noteOut.note,
    eph,
  });
  const receipt = await (
    await ctx.darkPool
      .connect(ctx.relayer)
      .publicClaim(proof.proof, proof.publicInputs)
  ).wait();
  gas(label, receipt);
  const index = ctx.tree.nextLeafIndex;
  await syncTree(ctx, receipt);
  return { built: noteOut, index, spendScalar };
}

async function deadlineSoon(): Promise<bigint> {
  return BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 600n;
}

function terms(
  vault: string,
  direction: number,
  minOut: bigint,
  sk: Fr,
  salt: bigint,
): SwitchTerms {
  const [ownerX, ownerY] = publicKey(sk);
  return { vault, direction, minOut, recipient: { ownerX, ownerY }, salt };
}

describe("YieldSwitchAdaptor (real proofs, local chain)", function () {
  this.timeout(600_000);

  it("switches a plain note into shares and back, exact, with no fee, exiting a round amount", async function () {
    const ctx = await setup();
    const { vault, venue, adaptor, darkPool, token } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();
    const tokenAddr = await token.getAddress();

    const plain = await shield(
      ctx,
      tokenAddr,
      100n * UNIT,
      "plain deposit (real deposit proof)",
    );
    await vault.rebalance();
    await venue.accrueInterest(UNIT / 7n);

    const sk1 = new Fr(0x5101n);
    const s1 = terms(vaultAddr, TO_YIELD, 1n, sk1, 11n);
    const d1 = await deadlineSoon();
    const intent1 = switchIntent(ctx.chainId, adaptorAddr, s1, d1);
    expect(await adaptor.intentHashOf(s1, d1)).to.equal(intent1);
    const p1 = await proveSpend(ctx, plain, 40n * UNIT, adaptorAddr, intent1);
    const expectedShares = await vault.previewDeposit(40n * UNIT);
    const r1 = await (
      await adaptor
        .connect(ctx.relayer)
        .executeSwitch(p1.proof, p1.publicInputs, s1, d1)
    ).wait();
    gas("executeSwitch ToYield (real withdraw proof)", r1);
    await syncTree(ctx, r1);
    const memo1 = memoOf(ctx, r1);
    expect(memo1.asset).to.equal(vaultAddr);
    expect(memo1.value).to.equal(expectedShares);
    expect(
      memo1.value % SHARE_UNIT,
      "a switch output after yield is not round",
    ).to.not.equal(0n);
    expect(await vault.balanceOf(adaptorAddr)).to.equal(0n);
    expect(await token.balanceOf(adaptorAddr)).to.equal(0n);

    const yieldNote = await claim(
      ctx,
      memo1,
      sk1,
      11n,
      "publicClaim of shares (real claim proof)",
    );

    await vault.rebalance();
    await venue.accrueInterest(4n * UNIT);

    const roundOut = 20n * SHARE_UNIT;
    expect(roundOut < memo1.value).to.equal(true);
    const sk2 = new Fr(0x5202n);
    const s2 = terms(vaultAddr, TO_PLAIN, 1n, sk2, 22n);
    const d2 = await deadlineSoon();
    const p2 = await proveSpend(
      ctx,
      yieldNote,
      roundOut,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s2, d2),
    );
    expect(BigInt(p2.publicInputs[0])).to.equal(roundOut);
    expect(
      p2.publicInputs.some(
        (w) =>
          BigInt(w) === memo1.value || BigInt(w) === memo1.value - roundOut,
      ),
      "the switch-back proof publishes only the round amount",
    ).to.equal(false);
    const expectedAssets = await vault.previewRedeem(roundOut);
    expect(expectedAssets).to.be.greaterThan(20n * UNIT);
    const r2 = await (
      await adaptor
        .connect(ctx.relayer)
        .executeSwitch(p2.proof, p2.publicInputs, s2, d2)
    ).wait();
    gas("executeSwitch ToPlain (real withdraw proof)", r2);
    await syncTree(ctx, r2);
    const memo2 = memoOf(ctx, r2);
    expect(memo2.asset).to.equal(tokenAddr);
    expect(memo2.value).to.equal(expectedAssets);
    await claim(
      ctx,
      memo2,
      sk2,
      22n,
      "publicClaim of underlying (real claim proof)",
    );

    const poolAddr = await darkPool.getAddress();
    expect(await token.balanceOf(poolAddr)).to.equal(
      60n * UNIT + expectedAssets,
    );
    expect(await vault.balanceOf(poolAddr)).to.equal(memo1.value - roundOut);
  });

  it("a share note exits in kind through a plain pool withdraw with the venue frozen", async function () {
    const ctx = await setup();
    const { vault, venue, darkPool, bob, deployer } = ctx;

    const plain = await shield(
      ctx,
      await ctx.token.getAddress(),
      10n * UNIT,
      "plain deposit",
    );
    const pb = await proveSpend(ctx, plain, 10n * UNIT, bob.address, 0n);
    const rb = await (
      await darkPool.connect(ctx.relayer).withdraw(pb.proof, pb.publicInputs)
    ).wait();
    gas("withdraw plain note, baseline (real withdraw proof)", rb);
    await syncTree(ctx, rb);

    const shares = 50n * UNIT * 10n ** 6n;
    const note = await shieldIntoShares(ctx, shares);
    await vault.rebalance();
    await venue.setLiquidity(0n);
    await vault.connect(deployer).setDepositsPaused(true);

    const p = await proveSpend(ctx, note, shares, bob.address, 0n);
    const r = await (
      await darkPool.connect(ctx.relayer).withdraw(p.proof, p.publicInputs)
    ).wait();
    gas("withdraw share note in kind (real withdraw proof)", r);
    expect(await vault.balanceOf(bob.address)).to.equal(shares);

    const rk = await (
      await vault.connect(bob).redeemInKind(shares, bob.address, bob.address)
    ).wait();
    gas("vault redeemInKind", rk);
    expect(await venue.balanceOf(bob.address)).to.be.greaterThan(0n);
  });

  it("a relayer that alters the switch terms makes the proof fail", async function () {
    const ctx = await setup();
    const { vault, adaptor, darkPool, token } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const plain = await shield(
      ctx,
      await token.getAddress(),
      10n * UNIT,
      "plain deposit",
    );
    const sk = new Fr(0x5303n);
    const s = terms(vaultAddr, TO_YIELD, 1n, sk, 33n);
    const d = await deadlineSoon();
    const p = await proveSpend(
      ctx,
      plain,
      10n * UNIT,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s, d),
    );
    const tampered = terms(vaultAddr, TO_YIELD, 1n, new Fr(0x6666n), 33n);
    await expectVerifierRejects(
      adaptor
        .connect(ctx.relayer)
        .executeSwitch(p.proof, p.publicInputs, tampered, d),
    );
    expect(await darkPool.isNullifierSpent(p.publicInputs[5])).to.equal(false);
  });

  it("refuses a switch whose measured output is below minOut, atomically", async function () {
    const ctx = await setup();
    const { vault, adaptor, darkPool, token } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const plain = await shield(
      ctx,
      await token.getAddress(),
      10n * UNIT,
      "plain deposit",
    );
    const tooHigh = (await vault.previewDeposit(10n * UNIT)) + 1n;
    const s = terms(vaultAddr, TO_YIELD, tooHigh, new Fr(0x5404n), 44n);
    const d = await deadlineSoon();
    const p = await proveSpend(
      ctx,
      plain,
      10n * UNIT,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s, d),
    );
    await expect(
      adaptor.connect(ctx.relayer).executeSwitch(p.proof, p.publicInputs, s, d),
    ).to.be.revertedWithCustomError(adaptor, "SlippageExceeded");
    expect(await darkPool.isNullifierSpent(p.publicInputs[5])).to.equal(false);
  });

  it("curation gates entry only: a delisted vault still switches out", async function () {
    const ctx = await setup();
    const { vault, adaptor, deployer, token } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const shares = 20n * UNIT * 10n ** 6n;
    const note = await shieldIntoShares(ctx, shares);
    await adaptor.connect(deployer).delistVault(vaultAddr);

    const dummy = Array<string>(17).fill(ethers.ZeroHash);
    const d0 = await deadlineSoon();
    await expect(
      adaptor.executeSwitch(
        "0x",
        dummy,
        terms(vaultAddr, TO_YIELD, 1n, new Fr(7n), 1n),
        d0,
      ),
    )
      .to.be.revertedWithCustomError(adaptor, "VaultNotListed")
      .withArgs(vaultAddr);
    await expect(
      adaptor.depositToYield(
        vaultAddr,
        1n,
        1n,
        "0x",
        Array<string>(13).fill(ethers.ZeroHash),
      ),
    )
      .to.be.revertedWithCustomError(adaptor, "VaultNotListed")
      .withArgs(vaultAddr);

    const sk = new Fr(0x5505n);
    const s = terms(vaultAddr, TO_PLAIN, 1n, sk, 55n);
    const d = await deadlineSoon();
    const p = await proveSpend(
      ctx,
      note,
      shares,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s, d),
    );
    const r = await (
      await adaptor
        .connect(ctx.relayer)
        .executeSwitch(p.proof, p.publicInputs, s, d)
    ).wait();
    const memo = memoOf(ctx, r);
    expect(memo.asset).to.equal(await token.getAddress());
    expect(memo.value).to.be.greaterThan(0n);
  });

  it("refuses an entry whose deposit note differs from the minted shares", async function () {
    const ctx = await setup();
    const { vault, adaptor, alice } = ctx;
    const vaultAddr = await vault.getAddress();

    const spendScalar = await userSpendScalar(alice.address);
    const eph = nextEph();
    const built = await mintSelfNote(
      eph,
      5n * UNIT,
      spendScalar,
      addressToFr(vaultAddr),
    );
    const proof = await proveDeposit({
      compliancePk: COMPLIANCE_PK,
      note: built.note,
      eph,
    });
    const shares = 5n * UNIT + 1n;
    const maxAssets = await vault.previewMint(shares);
    await ctx.token
      .connect(alice)
      .approve(await adaptor.getAddress(), maxAssets);
    await expect(
      adaptor
        .connect(alice)
        .depositToYield(
          vaultAddr,
          shares,
          maxAssets,
          proof.proof,
          proof.publicInputs,
        ),
    )
      .to.be.revertedWithCustomError(adaptor, "DepositMismatch")
      .withArgs(vaultAddr, 5n * UNIT);
  });

  it("refuses a pull it did not start, so a switch proof sent straight to the pool spends nothing", async function () {
    const ctx = await setup();
    const { vault, adaptor, darkPool, token } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const plain = await shield(
      ctx,
      await token.getAddress(),
      10n * UNIT,
      "plain deposit",
    );
    const s = terms(vaultAddr, TO_YIELD, 1n, new Fr(0x5606n), 66n);
    const d = await deadlineSoon();
    const p = await proveSpend(
      ctx,
      plain,
      10n * UNIT,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s, d),
    );
    const noIntent = await proveSpend(ctx, plain, 10n * UNIT, adaptorAddr, 0n);
    for (const direct of [p, noIntent]) {
      await expect(
        darkPool
          .connect(ctx.relayer)
          .withdraw(direct.proof, direct.publicInputs),
      )
        .to.be.revertedWithCustomError(
          darkPool,
          "RecipientCannotAcceptWithdraw",
        )
        .withArgs(adaptorAddr);
      expect(await darkPool.isNullifierSpent(direct.publicInputs[5])).to.equal(
        false,
      );
    }

    const r = await (
      await adaptor
        .connect(ctx.relayer)
        .executeSwitch(p.proof, p.publicInputs, s, d)
    ).wait();
    gas("executeSwitch ToYield, vault idle only", r);
    expect(memoOf(ctx, r).asset).to.equal(vaultAddr);
    expect(await darkPool.isNullifierSpent(p.publicInputs[5])).to.equal(true);
  });

  it("a switch to plain is bounded by vault cash: above it reverts atomically, within it goes through", async function () {
    const ctx = await setup();
    const { vault, venue, adaptor, darkPool } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();

    const shares = 20n * SHARE_UNIT;
    const note = await shieldIntoShares(ctx, shares);
    await vault.rebalance();
    await venue.setLiquidity(0n);
    const cashShares = await vault.maxRedeem(await darkPool.getAddress());
    expect(cashShares < shares).to.equal(true);

    const s = terms(vaultAddr, TO_PLAIN, 1n, new Fr(0x5707n), 77n);
    const d = await deadlineSoon();
    const p = await proveSpend(
      ctx,
      note,
      shares,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s, d),
    );
    await expect(
      adaptor.connect(ctx.relayer).executeSwitch(p.proof, p.publicInputs, s, d),
    ).to.be.revertedWithCustomError(vault, "ERC4626ExceededMaxRedeem");
    expect(await darkPool.isNullifierSpent(p.publicInputs[5])).to.equal(false);

    const within = 2n * SHARE_UNIT;
    expect(within <= cashShares).to.equal(true);
    const s2 = terms(vaultAddr, TO_PLAIN, 1n, new Fr(0x5708n), 78n);
    const d2 = await deadlineSoon();
    const p2 = await proveSpend(
      ctx,
      note,
      within,
      adaptorAddr,
      switchIntent(ctx.chainId, adaptorAddr, s2, d2),
    );
    const expected = await vault.previewRedeem(within);
    const r = await (
      await adaptor
        .connect(ctx.relayer)
        .executeSwitch(p2.proof, p2.publicInputs, s2, d2)
    ).wait();
    gas("executeSwitch ToPlain from the buffer, venue frozen", r);
    expect(memoOf(ctx, r).value).to.equal(expected);
  });

  it("rejects malformed switch and entry requests before any pull", async function () {
    const ctx = await setup();
    const { vault, adaptor, token } = ctx;
    const vaultAddr = await vault.getAddress();
    const adaptorAddr = await adaptor.getAddress();
    const tokenAddr = await token.getAddress();
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    const soon = now + 600n;
    const lifetime = await adaptor.MAX_INTENT_LIFETIME();
    const withdrawInputs = (
      value: bigint,
      recipient: string,
      asset: string,
    ) => {
      const w = Array<string>(17).fill(ethers.ZeroHash);
      w[0] = ethers.toBeHex(value, 32);
      w[1] = ethers.zeroPadValue(recipient, 32);
      w[7] = ethers.zeroPadValue(asset, 32);
      return w;
    };
    const good = withdrawInputs(UNIT, adaptorAddr, tokenAddr);
    const toYield = terms(vaultAddr, TO_YIELD, 1n, new Fr(9n), 1n);
    const unknownVault = ethers.Wallet.createRandom().address;
    const outsider = ethers.Wallet.createRandom().address;

    await expect(adaptor.executeSwitch("0x", good, toYield, now - 1n))
      .to.be.revertedWithCustomError(adaptor, "IntentExpired")
      .withArgs(now - 1n);
    await expect(
      adaptor.executeSwitch("0x", good, toYield, now + lifetime + 100n),
    ).to.be.revertedWithCustomError(adaptor, "DeadlineTooFar");
    await expect(
      adaptor.executeSwitch(
        "0x",
        good,
        terms(vaultAddr, TO_YIELD, 0n, new Fr(9n), 1n),
        soon,
      ),
    ).to.be.revertedWithCustomError(adaptor, "ZeroSlippageBound");
    await expect(
      adaptor.executeSwitch(
        "0x",
        good,
        terms(unknownVault, TO_PLAIN, 1n, new Fr(9n), 1n),
        soon,
      ),
    )
      .to.be.revertedWithCustomError(adaptor, "VaultNeverListed")
      .withArgs(unknownVault);
    await expect(
      adaptor.executeSwitch(
        "0x",
        withdrawInputs(UNIT, outsider, tokenAddr),
        toYield,
        soon,
      ),
    )
      .to.be.revertedWithCustomError(adaptor, "InvalidProofRecipient")
      .withArgs(outsider);
    await expect(
      adaptor.executeSwitch(
        "0x",
        withdrawInputs(0n, adaptorAddr, tokenAddr),
        toYield,
        soon,
      ),
    ).to.be.revertedWithCustomError(adaptor, "ZeroAmount");
    await expect(
      adaptor.executeSwitch(
        "0x",
        withdrawInputs(UNIT, adaptorAddr, vaultAddr),
        toYield,
        soon,
      ),
    )
      .to.be.revertedWithCustomError(adaptor, "AssetMismatch")
      .withArgs(tokenAddr, vaultAddr);

    await expect(
      adaptor.depositToYield(
        vaultAddr,
        1n,
        1n,
        "0x",
        Array<string>(12).fill(ethers.ZeroHash),
      ),
    )
      .to.be.revertedWithCustomError(adaptor, "DepositLayoutMismatch")
      .withArgs(12n);
    const shares = 5n * SHARE_UNIT;
    const deposit = Array<string>(13).fill(ethers.ZeroHash);
    deposit[4] = ethers.toBeHex(shares, 32);
    deposit[5] = ethers.zeroPadValue(vaultAddr, 32);
    const cost = await vault.previewMint(shares);
    await expect(
      adaptor.depositToYield(vaultAddr, shares, cost - 1n, "0x", deposit),
    )
      .to.be.revertedWithCustomError(adaptor, "AssetsAboveMax")
      .withArgs(cost, cost - 1n);
  });

  it("intent hash: the TypeScript mirror equals the contract for both directions", async function () {
    const ctx = await setup();
    const { adaptor, vault } = ctx;
    const adaptorAddr = await adaptor.getAddress();
    const vaultAddr = await vault.getAddress();
    const vectors: [SwitchTerms, bigint][] = [
      [terms(vaultAddr, TO_YIELD, 1n, new Fr(3n), 0n), 1n],
      [
        terms(
          vaultAddr,
          TO_PLAIN,
          2n ** 128n - 1n,
          new Fr(0xabcdefn),
          BN254_P - 1n,
        ),
        2n ** 64n,
      ],
    ];
    for (const [s, d] of vectors) {
      expect(await adaptor.intentHashOf(s, d)).to.equal(
        switchIntent(ctx.chainId, adaptorAddr, s, d),
      );
    }
  });
});
