import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { BundleExecutor__factory } from "../../typechain-types";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Owned } from "../helpers/noteActions";
import { OPEN_CONTEXT, b32, withdrawActionParams } from "../helpers/statement";

const ZERO = "0x0000000000000000000000000000000000000000";
const C_SECRET = 0xb0dca11n;
const NULLIFIER = 8;

// A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
// leave it ahead of the chain.
async function deployExecutorFixture() {
  const [admin, pauser, upgrader, hardPauser, bob] = await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  const executor = await (
    (await ethers.getContractFactory(
      "BundleExecutor",
    )) as unknown as BundleExecutor__factory
  ).deploy(await rp.pool.getAddress());
  return {
    rp,
    darkPool: rp.pool,
    token: rp.token,
    executor,
    alice: admin,
    bob,
    owner: await keySpender(0xb0dcn, 0x0b0dcn),
  };
}

type Fixture = Awaited<ReturnType<typeof deployExecutorFixture>>;

/** A withdraw of `withdrawAmount` from `input` to `recipient`, bound to `intentHash`. */
async function proveWithdrawTo(
  ctx: Fixture,
  input: Owned,
  withdrawAmount: bigint,
  recipient: string,
  intentHash: bigint,
) {
  const { proof } = await ctx.rp.withdrawProof({
    input,
    value: withdrawAmount,
    recipient,
    actionParams: withdrawActionParams(recipient, b32(intentHash)),
  });
  return proof;
}

describe("BundleExecutor: permitted DarkPool calls inside a bundle", function () {
  it("allows a bound deposit that re-shields the withdrawn funds", async function () {
    const ctx = await deployExecutorFixture();
    const { darkPool, token, executor, alice } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const tokenAddr = await token.getAddress();
    const executorAddr = await executor.getAddress();
    const VALUE = 1000n;

    const dep = await ctx.rp.landDeposit("deposit", ctx.owner, VALUE);
    const { proof: reshield } = await ctx.rp.depositProof(ctx.owner, VALUE);

    const deadline = BigInt((await time.latest()) + 3600);
    const calls = [
      {
        target: darkPoolAddr,
        data: darkPool.interface.encodeFunctionData("deposit", [
          reshield.proof,
          reshield.publicInputs,
          OPEN_CONTEXT,
        ]),
        value: 0n,
        requireSuccess: true,
        approveToken: tokenAddr,
        approveAmount: VALUE,
        gasLimit: 3_000_000n,
        returnDataLimit: 0n,
      },
    ];
    const trackedAssets = [tokenAddr];
    const recipients: string[] = [];
    const intent = await executor.intentHashOf(
      calls,
      deadline,
      trackedAssets,
      recipients,
    );
    const withdrawProof = await proveWithdrawTo(
      ctx,
      dep,
      VALUE,
      executorAddr,
      intent,
    );

    await expect(
      executor
        .connect(alice)
        .execute(
          withdrawProof.proof,
          withdrawProof.publicInputs,
          OPEN_CONTEXT,
          calls,
          deadline,
          trackedAssets,
          recipients,
        ),
    ).to.emit(darkPool, "Deposited");

    expect(await token.balanceOf(executorAddr)).to.equal(0n);
    expect(
      await darkPool.isNullifierSpent(withdrawProof.publicInputs[NULLIFIER]),
    ).to.equal(true);
  });

  it("allows a bound withdraw naming a third-party recipient", async function () {
    const ctx = await deployExecutorFixture();
    const { darkPool, token, executor, alice, bob } = ctx;
    const darkPoolAddr = await darkPool.getAddress();
    const tokenAddr = await token.getAddress();
    const executorAddr = await executor.getAddress();
    const OUTER = 10n;
    const INNER = 500n;

    const depOuter = await ctx.rp.landDeposit("outer", ctx.owner, OUTER);
    const depInner = await ctx.rp.landDeposit("inner", ctx.owner, INNER);

    // recipient is an EOA and intentHash is 0: unbound by design, and safe because the pool pays bob directly.
    const innerProof = await proveWithdrawTo(
      ctx,
      depInner,
      INNER,
      bob.address,
      0n,
    );

    const deadline = BigInt((await time.latest()) + 3600);
    const calls = [
      {
        target: darkPoolAddr,
        data: darkPool.interface.encodeFunctionData("withdraw", [
          innerProof.proof,
          innerProof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ]),
        value: 0n,
        requireSuccess: true,
        approveToken: ZERO,
        approveAmount: 0n,
        gasLimit: 3_000_000n,
        returnDataLimit: 0n,
      },
      {
        target: tokenAddr,
        data: token.interface.encodeFunctionData("transfer", [
          alice.address,
          OUTER,
        ]),
        value: 0n,
        requireSuccess: true,
        approveToken: ZERO,
        approveAmount: 0n,
        gasLimit: 200_000n,
        returnDataLimit: 32n,
      },
    ];
    const trackedAssets = [tokenAddr];
    const recipients = [bob.address, alice.address];
    const intent = await executor.intentHashOf(
      calls,
      deadline,
      trackedAssets,
      recipients,
    );
    const outerProof = await proveWithdrawTo(
      ctx,
      depOuter,
      OUTER,
      executorAddr,
      intent,
    );

    const bobBefore = await token.balanceOf(bob.address);
    await executor
      .connect(alice)
      .execute(
        outerProof.proof,
        outerProof.publicInputs,
        OPEN_CONTEXT,
        calls,
        deadline,
        trackedAssets,
        recipients,
      );

    expect(await token.balanceOf(bob.address)).to.equal(bobBefore + INNER);
    expect(await token.balanceOf(executorAddr)).to.equal(0n);
  });
});
