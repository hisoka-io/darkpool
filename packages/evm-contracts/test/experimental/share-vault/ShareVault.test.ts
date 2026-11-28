import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { ContractTransactionResponse } from "ethers";
import {
  deployShareVault,
  deployToken,
  UNIT,
  DEFAULT_FEE_BPS,
} from "./yieldFixtures";

const BPS = 10_000n;
// Share price is WAD-scaled over 24-decimal shares, so one price step is worth about supply / 1e18 wei of assets.
const PRICE_TOLERANCE = 10n ** 10n;

async function vaultFixture() {
  const [owner, alice, bob, attacker, treasury] = await ethers.getSigners();
  const token = await deployToken();
  const { vault, venue } = await deployShareVault({
    token,
    owner,
    feeRecipient: treasury.address,
    seed: UNIT,
  });
  for (const s of [alice, bob, attacker]) {
    await token.mint(s.address, 10_000n * UNIT);
    await token.connect(s).approve(await vault.getAddress(), ethers.MaxUint256);
  }
  return { owner, alice, bob, attacker, treasury, token, vault, venue };
}

async function feeValue(
  ctx: Awaited<ReturnType<typeof vaultFixture>>,
): Promise<bigint> {
  return ctx.vault.convertToAssets(
    await ctx.vault.balanceOf(ctx.treasury.address),
  );
}

async function gas(label: string, tx: Promise<ContractTransactionResponse>) {
  const receipt = await (await tx).wait();
  console.log(`      GAS|${label}|${receipt?.gasUsed}`);
}

function near(actual: bigint, expected: bigint, tolerance: bigint) {
  const diff = actual > expected ? actual - expected : expected - actual;
  expect(
    diff <= tolerance,
    `expected ${actual} within ${tolerance} of ${expected} (off by ${diff})`,
  ).to.equal(true);
}

describe("HowlShareVault", function () {
  it("takes no fee on principal, and charges a yield event once", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice, treasury } = ctx;

    await gas(
      "vault deposit, idle",
      vault.connect(alice).deposit(1_000n * UNIT, alice.address),
    );
    const before = await ctx.token.balanceOf(alice.address);
    await gas(
      "vault redeem from idle",
      vault
        .connect(alice)
        .redeem(
          await vault.balanceOf(alice.address),
          alice.address,
          alice.address,
        ),
    );
    expect((await ctx.token.balanceOf(alice.address)) - before).to.equal(
      1_000n * UNIT,
    );
    expect(await vault.balanceOf(treasury.address)).to.equal(0n);

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await gas("vault rebalance, push to venue", vault.rebalance());
    await venue.accrueInterest(10n * UNIT);
    await gas(
      "vault accrual mint (deposit 0)",
      vault.connect(alice).deposit(0n, alice.address),
    );
    const charged = await vault.balanceOf(treasury.address);
    expect(charged).to.be.greaterThan(0n);

    for (let i = 0; i < 3; i++) {
      await vault.connect(alice).deposit(500n * UNIT, alice.address);
      await vault
        .connect(alice)
        .redeem(
          await vault.balanceOf(alice.address),
          alice.address,
          alice.address,
        );
    }
    expect(await vault.balanceOf(treasury.address)).to.equal(charged);
  });

  it("charges feeBps of yield above the mark, as shares worth exactly that", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice } = ctx;

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await vault.rebalance();
    const assetsBefore = await vault.totalAssets();
    await venue.accrueInterest(90n * UNIT);
    const gain = (await vault.totalAssets()) - assetsBefore;

    await vault.connect(alice).deposit(0n, alice.address);
    near(
      await feeValue(ctx),
      (gain * BigInt(DEFAULT_FEE_BPS)) / BPS,
      PRICE_TOLERANCE,
    );
  });

  it("charges nothing for recovering a loss back up to the mark", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice, treasury } = ctx;

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await vault.rebalance();
    await venue.accrueInterest(100n * UNIT);
    await vault.connect(alice).deposit(0n, alice.address);
    const firstCharge = await vault.balanceOf(treasury.address);
    const mark = await vault.highWaterMark();

    await venue.realiseLoss(200n * UNIT);
    await vault.connect(alice).deposit(0n, alice.address);
    expect(await vault.highWaterMark()).to.equal(mark);

    await venue.accrueInterest(200n * UNIT);
    await vault.connect(alice).deposit(0n, alice.address);
    expect(await vault.balanceOf(treasury.address)).to.equal(firstCharge);

    const valueBefore = await feeValue(ctx);
    const assetsBefore = await vault.totalAssets();
    await venue.accrueInterest(50n * UNIT);
    const gain = (await vault.totalAssets()) - assetsBefore;
    await vault.connect(alice).deposit(0n, alice.address);
    const valueAfter = await feeValue(ctx);
    // The earlier fee shares also earn on the new gain, net of their own fee.
    const heldGain =
      (valueBefore * gain * (BPS - BigInt(DEFAULT_FEE_BPS))) /
      BPS /
      assetsBefore;
    near(
      valueAfter - valueBefore - heldGain,
      (gain * BigInt(DEFAULT_FEE_BPS)) / BPS,
      PRICE_TOLERANCE,
    );
  });

  it("refuses a fee above the code cap, at deployment and on change", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, owner, treasury, token } = ctx;
    const cap = await vault.MAX_FEE_BPS();
    expect(cap).to.equal(1_500n);

    await expect(vault.connect(owner).proposeFee(Number(cap) + 1))
      .to.be.revertedWithCustomError(vault, "FeeAboveCap")
      .withArgs(cap + 1n, cap);
    await expect(
      deployShareVault({
        token,
        owner,
        feeRecipient: treasury.address,
        seed: UNIT,
        feeBps: Number(cap) + 1,
      }),
    )
      .to.be.revertedWithCustomError(vault, "FeeAboveCap")
      .withArgs(cap + 1n, cap);

    await vault.connect(owner).proposeFee(500);
    expect(await vault.feeBps()).to.equal(500n);
    expect(await vault.pendingFeeEta()).to.equal(0n);
  });

  it("delays a fee increase and charges earlier yield at the old rate", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice, owner } = ctx;
    const oldBps = BigInt(DEFAULT_FEE_BPS);
    const newBps = 1_500n;

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await vault.rebalance();

    const a0 = await vault.totalAssets();
    await venue.accrueInterest(100n * UNIT);
    const g1 = (await vault.totalAssets()) - a0;
    await vault.connect(owner).proposeFee(Number(newBps));
    const eta = await vault.pendingFeeEta();
    await expect(
      vault.connect(owner).acceptFee(),
    ).to.be.revertedWithCustomError(vault, "FeeIncreaseNotReady");
    expect(await vault.feeBps()).to.equal(oldBps);
    const afterFirst = await feeValue(ctx);
    near(afterFirst, (g1 * oldBps) / BPS, PRICE_TOLERANCE);

    const a1 = await vault.totalAssets();
    await venue.accrueInterest(50n * UNIT);
    const g2 = (await vault.totalAssets()) - a1;
    await time.increaseTo(eta);
    await vault.connect(owner).acceptFee();
    expect(await vault.feeBps()).to.equal(newBps);
    const afterSecond = await feeValue(ctx);
    const heldGain2 = (afterFirst * g2 * (BPS - oldBps)) / BPS / a1;
    near(
      afterSecond - afterFirst - heldGain2,
      (g2 * oldBps) / BPS,
      PRICE_TOLERANCE,
    );
  });

  it("lets a scheduled fee increase lapse once its acceptance window passes", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, owner } = ctx;
    const window = await vault.FEE_ACCEPT_WINDOW();

    await vault.connect(owner).proposeFee(1_500);
    const eta = await vault.pendingFeeEta();
    await time.increaseTo(eta + window);
    await expect(vault.connect(owner).acceptFee())
      .to.be.revertedWithCustomError(vault, "FeeIncreaseLapsed")
      .withArgs(eta + window, eta + window + 1n);
    expect(await vault.feeBps()).to.equal(BigInt(DEFAULT_FEE_BPS));

    await vault.connect(owner).proposeFee(1_500);
    const freshEta = await vault.pendingFeeEta();
    expect(freshEta > eta + window).to.equal(true);
    await time.increaseTo(freshEta + window - 1n);
    await vault.connect(owner).acceptFee();
    expect(await vault.feeBps()).to.equal(1_500n);
  });

  it("keeps a victim's deposit whole against a first-depositor donation attack", async function () {
    const [owner, victim, attacker, treasury] = await ethers.getSigners();
    const token = await deployToken();
    const { vault } = await deployShareVault({
      token,
      owner,
      feeRecipient: treasury.address,
      seed: 1n,
    });
    const vaultAddr = await vault.getAddress();
    const donation = 1_000n * UNIT;
    const deposit = 100n * UNIT;
    await token.mint(attacker.address, donation + 1n);
    await token.mint(victim.address, deposit);
    await token.connect(attacker).approve(vaultAddr, ethers.MaxUint256);
    await token.connect(victim).approve(vaultAddr, ethers.MaxUint256);

    await vault.connect(attacker).deposit(1n, attacker.address);
    await token.connect(attacker).transfer(vaultAddr, donation);
    await vault.connect(victim).deposit(deposit, victim.address);

    await vault
      .connect(victim)
      .redeem(
        await vault.balanceOf(victim.address),
        victim.address,
        victim.address,
      );
    await vault
      .connect(attacker)
      .redeem(
        await vault.balanceOf(attacker.address),
        attacker.address,
        attacker.address,
      );

    const victimBack = await token.balanceOf(victim.address);
    const attackerBack = await token.balanceOf(attacker.address);
    console.log(
      `      MEASURE|donation attack|victim loss ${deposit - victimBack} wei, attacker loss ${donation + 1n - attackerBack} wei`,
    );
    expect(
      victimBack >= deposit - deposit / 100_000n,
      `victim got ${victimBack}`,
    ).to.equal(true);
    expect(await token.balanceOf(attacker.address)).to.be.lessThan(
      donation + 1n,
    );
  });

  it("bounds cash exits by liquidity at full utilisation and pays the rest in kind", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice, bob, token } = ctx;

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await vault.rebalance();
    await venue.setLiquidity(0n);

    const shares = await vault.balanceOf(alice.address);
    const maxCash = await vault.maxRedeem(alice.address);
    expect(maxCash).to.be.lessThan(shares);
    await expect(
      vault.connect(alice).redeem(shares, alice.address, alice.address),
    ).to.be.revertedWithCustomError(vault, "ERC4626ExceededMaxRedeem");
    await gas(
      "vault redeem from buffer, venue frozen",
      vault.connect(alice).redeem(maxCash / 2n, alice.address, alice.address),
    );

    const rest = await vault.balanceOf(alice.address);
    const worth = await vault.convertToAssets(rest);
    const cashBefore = await token.balanceOf(alice.address);
    await vault.connect(alice).redeemInKind(rest, alice.address, alice.address);
    const cash = (await token.balanceOf(alice.address)) - cashBefore;
    const venueShares = await venue.balanceOf(alice.address);
    expect(venueShares).to.be.greaterThan(0n);
    near(
      cash + (await venue.convertToAssets(venueShares)),
      worth,
      PRICE_TOLERANCE,
    );

    await venue.connect(alice).transfer(bob.address, venueShares);
    expect(await venue.balanceOf(bob.address)).to.equal(venueShares);
  });

  it("pausing deposits leaves every exit open and stops pushes into the venue", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice, bob, owner, token } = ctx;

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await vault.rebalance();
    await vault.connect(owner).setDepositsPaused(true);

    await expect(
      vault.connect(bob).deposit(UNIT, bob.address),
    ).to.be.revertedWithCustomError(vault, "ERC4626ExceededMaxDeposit");
    const shares = await vault.balanceOf(alice.address);
    await vault.connect(alice).transfer(bob.address, shares / 2n);
    await vault.connect(bob).redeem(shares / 4n, bob.address, bob.address);
    await vault
      .connect(bob)
      .redeemInKind(shares / 4n, bob.address, bob.address);
    await vault
      .connect(alice)
      .redeem(shares / 4n, alice.address, alice.address);

    await token.mint(await vault.getAddress(), 500n * UNIT);
    const venueBefore = await venue.balanceOf(await vault.getAddress());
    await vault.rebalance();
    expect(await venue.balanceOf(await vault.getAddress())).to.equal(
      venueBefore,
    );
  });

  it("rebalance stops at the venue supply cap and keeps the rest idle", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice, token } = ctx;
    const vaultAddr = await vault.getAddress();

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await venue.setSupplyCap(300n * UNIT);
    await vault.rebalance();
    expect(
      await venue.convertToAssets(await venue.balanceOf(vaultAddr)),
    ).to.equal(300n * UNIT);
    expect(await token.balanceOf(vaultAddr)).to.equal(701n * UNIT);
  });

  it("previews equal the call that follows while a fee is pending", async function () {
    const ctx = await loadFixture(vaultFixture);
    const { vault, venue, alice } = ctx;

    await vault.connect(alice).deposit(1_000n * UNIT, alice.address);
    await vault.rebalance();
    await venue.accrueInterest(40n * UNIT);
    expect(await vault.pendingFeeShares()).to.be.greaterThan(0n);

    const x = 123n * UNIT * 10n ** 6n;
    expect(
      await vault
        .connect(alice)
        .redeem.staticCall(x, alice.address, alice.address),
    ).to.equal(await vault.previewRedeem(x));
    expect(
      await vault
        .connect(alice)
        .withdraw.staticCall(7n * UNIT, alice.address, alice.address),
    ).to.equal(await vault.previewWithdraw(7n * UNIT));
    expect(
      await vault.connect(alice).deposit.staticCall(55n * UNIT, alice.address),
    ).to.equal(await vault.previewDeposit(55n * UNIT));
    expect(
      await vault.connect(alice).mint.staticCall(x, alice.address),
    ).to.equal(await vault.previewMint(x));
  });
});
