import { expect } from "chai";
import { ethers } from "hardhat";
import type { TransactionReceipt } from "ethers";
import { wethUnwrapIntent } from "@hisoka/adaptors";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Owned } from "../helpers/noteActions";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  STATEMENT_LENGTH,
  assetId,
  b32,
  withdrawActionParams,
} from "../helpers/statement";

// Shared with the adaptors unit test, so the TS and Solidity intent hashes are pinned to one literal.
const PAYEE_GOLDEN = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const INTENT_GOLDEN =
  0x549b95ce16fa82688b9d2adbe2f327b2763f8652acea85ffe3c2d73b4b942729n;
const ONE_ETH = ethers.parseEther("1");
const C_SECRET = 0xe7e7n;
const NULLIFIER = 8;

function gasOf(receipt: TransactionReceipt | null): bigint {
  if (receipt === null) throw new Error("transaction was not mined");
  return receipt.gasUsed;
}

describe("WethRouter: native ether in and out of the pool", function () {
  this.timeout(600_000);

  // A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
  // leave it ahead of the chain.
  async function routerFixture() {
    const signers = await ethers.getSigners();
    const [admin, pauser, upgrader, hardPauser, alice, bob, relayer, attacker] =
      signers;
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const weth = await (await ethers.getContractFactory("MockWETH9")).deploy();
    const router = await (
      await ethers.getContractFactory("WethRouter")
    ).deploy(await rp.pool.getAddress(), await weth.getAddress());
    const owner = await keySpender(0xe7e1n, 0x0e7e1n);
    return {
      rp,
      darkPool: rp.pool,
      token: rp.token,
      weth,
      router,
      owner,
      alice,
      bob,
      relayer,
      attacker,
    };
  }

  type Fixture = Awaited<ReturnType<typeof routerFixture>>;

  async function depositProof(f: Fixture, asset: string, value: bigint) {
    return f.rp.depositProof(
      f.owner,
      value,
      OPEN_CONTEXT,
      undefined,
      assetId(asset, f.rp.chainId),
    );
  }

  /** Lands `dep` through the router and returns the note it minted. */
  async function depositThroughRouter(
    f: Fixture,
    dep: Awaited<ReturnType<typeof depositProof>>,
  ): Promise<{ owned: Owned; gas: bigint }> {
    const receipt = await (
      await f.router
        .connect(f.alice)
        .depositETH(dep.proof.proof, dep.proof.publicInputs, OPEN_CONTEXT, {
          value: dep.note.value,
        })
    ).wait();
    const [index] = await f.rp.mirror.follow(receipt);
    return {
      owned: { note: dep.note, index: BigInt(index), owner: f.owner },
      gas: gasOf(receipt),
    };
  }

  async function withdrawProof(
    f: Fixture,
    input: Owned,
    value: bigint,
    recipient: string,
    intentHash: bigint,
  ) {
    const { proof } = await f.rp.withdrawProof({
      input,
      value,
      recipient,
      actionParams: withdrawActionParams(recipient, b32(intentHash)),
    });
    return proof;
  }

  it("hashes the unwrap intent exactly as the wallet does", async function () {
    const { router } = await routerFixture();
    expect(await router.unwrapIntent(PAYEE_GOLDEN)).to.equal(INTENT_GOLDEN);
    expect((await wethUnwrapIntent(PAYEE_GOLDEN)).toBigInt()).to.equal(
      INTENT_GOLDEN,
    );
  });

  it("wraps on entry and unwraps on exit, holding nothing between calls", async function () {
    const f = await routerFixture();
    const { darkPool, weth, router, bob, relayer } = f;
    const pool = await darkPool.getAddress();
    const routerAddress = await router.getAddress();
    const wethAddress = await weth.getAddress();

    const dep = await depositProof(f, wethAddress, ONE_ETH);
    const { owned, gas: depositGas } = await depositThroughRouter(f, dep);
    expect(await weth.balanceOf(pool)).to.equal(ONE_ETH);
    expect(await weth.balanceOf(routerAddress)).to.equal(0n);
    expect(await weth.allowance(routerAddress, pool)).to.equal(0n);
    expect(await ethers.provider.getBalance(routerAddress)).to.equal(0n);

    const out = ethers.parseEther("0.4");
    const proof = await withdrawProof(
      f,
      owned,
      out,
      routerAddress,
      (await wethUnwrapIntent(bob.address)).toBigInt(),
    );
    const bobBefore = await ethers.provider.getBalance(bob.address);
    const withdrawGas = gasOf(
      await (
        await router
          .connect(relayer)
          .withdrawETH(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
            bob.address,
          )
      ).wait(),
    );
    expect(
      (await ethers.provider.getBalance(bob.address)) - bobBefore,
    ).to.equal(out);
    expect(await weth.balanceOf(pool)).to.equal(ONE_ETH - out);
    expect(await weth.balanceOf(routerAddress)).to.equal(0n);
    expect(await ethers.provider.getBalance(routerAddress)).to.equal(0n);
    console.log(
      `      gas: depositETH ${depositGas}, withdrawETH ${withdrawGas}`,
    );
  });

  it("measures the router against a direct WETH deposit and withdraw", async function () {
    const f = await routerFixture();
    const { darkPool, weth, alice, bob } = f;
    const pool = await darkPool.getAddress();
    const dep = await depositProof(f, await weth.getAddress(), ONE_ETH);
    await (await weth.connect(alice).deposit({ value: ONE_ETH })).wait();
    const approveGas = gasOf(
      await (await weth.connect(alice).approve(pool, ONE_ETH)).wait(),
    );
    const receipt = await (
      await darkPool
        .connect(alice)
        .deposit(dep.proof.proof, dep.proof.publicInputs, OPEN_CONTEXT)
    ).wait();
    const depositGas = gasOf(receipt);
    const [index] = await f.rp.mirror.follow(receipt);
    const proof = await withdrawProof(
      f,
      { note: dep.note, index: BigInt(index), owner: f.owner },
      ethers.parseEther("0.4"),
      bob.address,
      0n,
    );
    const withdrawGas = gasOf(
      await (
        await darkPool
          .connect(bob)
          .withdraw(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          )
      ).wait(),
    );
    console.log(
      `      gas: direct approve ${approveGas} + deposit ${depositGas}, direct withdraw ${withdrawGas}`,
    );
  });

  it("refuses to pay a copied proof to any other payee", async function () {
    const f = await routerFixture();
    const { darkPool, weth, router, bob, attacker } = f;
    const dep = await depositProof(f, await weth.getAddress(), ONE_ETH);
    const { owned } = await depositThroughRouter(f, dep);
    const routerAddress = await router.getAddress();
    const bobIntent = await wethUnwrapIntent(bob.address);
    const proof = await withdrawProof(
      f,
      owned,
      ONE_ETH,
      routerAddress,
      bobIntent.toBigInt(),
    );

    // The router passes the attacker's unwrap intent; the proof bound Bob's, so the pool refuses the statement.
    await expect(
      router
        .connect(attacker)
        .withdrawETH(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          attacker.address,
        ),
    ).to.be.revertedWithCustomError(darkPool, "BoundParamsMismatch");
    // Straight to the pool, the router is not pulling, so it refuses the withdraw it never asked for.
    await expect(
      darkPool
        .connect(attacker)
        .withdraw(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          b32(bobIntent.toBigInt()),
        ),
    ).to.be.revertedWithCustomError(darkPool, "RecipientCannotAcceptWithdraw");
    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(false);
  });

  it("rejects a deposit whose ether or asset does not match the proof", async function () {
    const f = await routerFixture();
    const { token, weth, router, alice } = f;
    const dep = await depositProof(f, await weth.getAddress(), ONE_ETH);
    await expect(
      router
        .connect(alice)
        .depositETH(dep.proof.proof, dep.proof.publicInputs, OPEN_CONTEXT, {
          value: ONE_ETH - 1n,
        }),
    ).to.be.revertedWithCustomError(router, "ValueMismatch");
    const notWeth = await depositProof(f, await token.getAddress(), ONE_ETH);
    await expect(
      router
        .connect(alice)
        .depositETH(
          notWeth.proof.proof,
          notWeth.proof.publicInputs,
          OPEN_CONTEXT,
          { value: ONE_ETH },
        ),
    ).to.be.revertedWithCustomError(router, "AssetNotWeth");
  });

  it("reverts the whole withdraw when the payee refuses ether, leaving the note spendable", async function () {
    const f = await routerFixture();
    const { darkPool, weth, router, alice } = f;
    const refuser = await (
      await ethers.getContractFactory("EtherRefuser")
    ).deploy();
    const refuserAddress = await refuser.getAddress();
    const dep = await depositProof(f, await weth.getAddress(), ONE_ETH);
    const { owned } = await depositThroughRouter(f, dep);
    const proof = await withdrawProof(
      f,
      owned,
      ONE_ETH,
      await router.getAddress(),
      (await wethUnwrapIntent(refuserAddress)).toBigInt(),
    );
    await expect(
      router
        .connect(alice)
        .withdrawETH(
          proof.proof,
          proof.publicInputs,
          OPEN_CONTEXT,
          refuserAddress,
        ),
    ).to.be.revertedWithCustomError(router, "EtherTransferFailed");
    expect(
      await darkPool.isNullifierSpent(proof.publicInputs[NULLIFIER]),
    ).to.equal(false);
  });

  it("refuses a withdraw whose layout, recipient or asset is not a WETH unwrap to the router", async function () {
    const f = await routerFixture();
    const { token, weth, router, bob } = f;
    const word = (value: bigint | string): string =>
      ethers.zeroPadValue(ethers.toBeHex(value), 32);
    // The router checks the public inputs before it calls the pool, so no proof is needed here.
    const inputs = (recipient: string, asset: string): string[] => {
      const out = Array.from(
        { length: STATEMENT_LENGTH[CIRCUIT.WITHDRAW] },
        () => word(0n),
      );
      out[6] = word(recipient);
      out[10] = word(assetId(asset, f.rp.chainId));
      return out;
    };
    const routerAddress = await router.getAddress();
    const wethAddress = await weth.getAddress();
    await expect(
      router.withdrawETH(
        "0x",
        inputs(routerAddress, await token.getAddress()),
        OPEN_CONTEXT,
        PAYEE_GOLDEN,
      ),
    ).to.be.revertedWithCustomError(router, "AssetNotWeth");
    await expect(
      router.withdrawETH(
        "0x",
        inputs(bob.address, wethAddress),
        OPEN_CONTEXT,
        PAYEE_GOLDEN,
      ),
    ).to.be.revertedWithCustomError(router, "InvalidProofRecipient");
    await expect(
      router.withdrawETH(
        "0x",
        inputs(routerAddress, wethAddress).slice(0, -1),
        OPEN_CONTEXT,
        PAYEE_GOLDEN,
      ),
    ).to.be.revertedWithCustomError(router, "InvalidInputsLength");
  });

  it("accepts ether only from WETH", async function () {
    const { router, alice } = await routerFixture();
    await expect(
      alice.sendTransaction({ to: await router.getAddress(), value: 1n }),
    ).to.be.revertedWithCustomError(router, "UnexpectedEther");
  });
});
