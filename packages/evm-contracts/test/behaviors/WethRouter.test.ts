import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { TransactionReceipt } from "ethers";
import { addressToFr, packParents, toFr, type Fr } from "@hisoka/wallets";
import { proveDeposit, proveWithdraw } from "@hisoka/prover";
import { wethUnwrapIntent } from "@hisoka/adaptors";
import {
  COMPLIANCE_PK,
  deployDarkPoolFixture,
  evenYEphemeral,
  mintSelfNote,
  newSeededTree,
  userSpendScalar,
  type AccountSigner,
} from "../helpers/fixtures";

// Shared with the adaptors unit test, so the TS and Solidity intent hashes are pinned to one literal.
const PAYEE_GOLDEN = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const INTENT_GOLDEN =
  0x20a4ca2985fd30455e2d212f86de38e182b37a527876f4753d7066c30b6213e5n;
const ONE_ETH = ethers.parseEther("1");

function gasOf(receipt: TransactionReceipt | null): bigint {
  if (receipt === null) throw new Error("transaction was not mined");
  return receipt.gasUsed;
}

describe("WethRouter: native ether in and out of the pool", function () {
  this.timeout(600_000);

  async function routerFixture() {
    const ctx = await deployDarkPoolFixture();
    const weth = await (await ethers.getContractFactory("MockWETH9")).deploy();
    const router = await (
      await ethers.getContractFactory("WethRouter")
    ).deploy(await ctx.darkPool.getAddress(), await weth.getAddress());
    return { ...ctx, weth, router };
  }

  async function depositProof(
    owner: AccountSigner,
    asset: string,
    value: bigint,
    seed: bigint,
  ) {
    const eph = evenYEphemeral(seed);
    const spendScalar = await userSpendScalar(owner);
    const built = await mintSelfNote(
      eph,
      value,
      spendScalar,
      addressToFr(asset),
    );
    const proof = await proveDeposit({
      compliancePk: COMPLIANCE_PK,
      note: built.note,
      eph,
    });
    return { built, proof, spendScalar };
  }

  async function withdrawProof(
    dep: Awaited<ReturnType<typeof depositProof>>,
    leafIndex: number,
    value: bigint,
    recipient: string,
    intentHash: Fr,
  ) {
    const tree = await newSeededTree();
    await tree.insert(dep.built.commitment);
    const changeEph = evenYEphemeral(0x5151n + BigInt(leafIndex));
    const change = await mintSelfNote(
      changeEph,
      dep.built.note.value.toBigInt() - value,
      dep.spendScalar,
      dep.built.note.assetId,
      packParents([{ leafIndex }, { leafIndex: 0 }]),
    );
    return proveWithdraw({
      withdrawValue: toFr(value),
      recipient: addressToFr(recipient),
      intentHash,
      compliancePk: COMPLIANCE_PK,
      oldNote: dep.built.note,
      spendScalar: dep.spendScalar,
      oldNoteIndex: leafIndex,
      oldNotePath: tree.getMerklePath(leafIndex),
      changeNote: change.note,
      changeEph,
    });
  }

  it("hashes the unwrap intent exactly as the wallet does", async function () {
    const { router } = await loadFixture(routerFixture);
    expect(await router.unwrapIntent(PAYEE_GOLDEN)).to.equal(INTENT_GOLDEN);
    expect((await wethUnwrapIntent(PAYEE_GOLDEN)).toBigInt()).to.equal(
      INTENT_GOLDEN,
    );
  });

  it("wraps on entry and unwraps on exit, holding nothing between calls", async function () {
    const { darkPool, weth, router, alice, bob, relayer } =
      await loadFixture(routerFixture);
    const pool = await darkPool.getAddress();
    const routerAddress = await router.getAddress();
    const wethAddress = await weth.getAddress();

    const dep = await depositProof(alice, wethAddress, ONE_ETH, 0x77n);
    const depositGas = gasOf(
      await (
        await router
          .connect(alice)
          .depositETH(dep.proof.proof, dep.proof.publicInputs, {
            value: ONE_ETH,
          })
      ).wait(),
    );
    expect(await weth.balanceOf(pool)).to.equal(ONE_ETH);
    expect(await weth.balanceOf(routerAddress)).to.equal(0n);
    expect(await weth.allowance(routerAddress, pool)).to.equal(0n);
    expect(await ethers.provider.getBalance(routerAddress)).to.equal(0n);

    const out = ethers.parseEther("0.4");
    await darkPool.checkpoint();
    const proof = await withdrawProof(
      dep,
      1,
      out,
      routerAddress,
      await wethUnwrapIntent(bob.address),
    );
    const bobBefore = await ethers.provider.getBalance(bob.address);
    const withdrawGas = gasOf(
      await (
        await router
          .connect(relayer)
          .withdrawETH(proof.proof, proof.publicInputs, bob.address)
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
    const { darkPool, weth, alice, bob } = await loadFixture(routerFixture);
    const pool = await darkPool.getAddress();
    const dep = await depositProof(
      alice,
      await weth.getAddress(),
      ONE_ETH,
      0x7cn,
    );
    await (await weth.connect(alice).deposit({ value: ONE_ETH })).wait();
    const approveGas = gasOf(
      await (await weth.connect(alice).approve(pool, ONE_ETH)).wait(),
    );
    const depositGas = gasOf(
      await (
        await darkPool
          .connect(alice)
          .deposit(dep.proof.proof, dep.proof.publicInputs)
      ).wait(),
    );
    await darkPool.checkpoint();
    const proof = await withdrawProof(
      dep,
      1,
      ethers.parseEther("0.4"),
      bob.address,
      toFr(0n),
    );
    const withdrawGas = gasOf(
      await (
        await darkPool.connect(bob).withdraw(proof.proof, proof.publicInputs)
      ).wait(),
    );
    console.log(
      `      gas: direct approve ${approveGas} + deposit ${depositGas}, direct withdraw ${withdrawGas}`,
    );
  });

  it("refuses to pay a copied proof to any other payee", async function () {
    const { darkPool, weth, router, alice, bob, attacker } =
      await loadFixture(routerFixture);
    const dep = await depositProof(
      alice,
      await weth.getAddress(),
      ONE_ETH,
      0x78n,
    );
    await router
      .connect(alice)
      .depositETH(dep.proof.proof, dep.proof.publicInputs, { value: ONE_ETH });
    const routerAddress = await router.getAddress();
    await darkPool.checkpoint();
    const proof = await withdrawProof(
      dep,
      1,
      ONE_ETH,
      routerAddress,
      await wethUnwrapIntent(bob.address),
    );

    await expect(
      router
        .connect(attacker)
        .withdrawETH(proof.proof, proof.publicInputs, attacker.address),
    ).to.be.revertedWithCustomError(router, "IntentMismatch");
    // Straight to the pool, the router is not pulling, so it refuses the withdraw it never asked for.
    await expect(
      darkPool.connect(attacker).withdraw(proof.proof, proof.publicInputs),
    ).to.be.revertedWithCustomError(darkPool, "RecipientCannotAcceptWithdraw");
  });

  it("rejects a deposit whose ether or asset does not match the proof", async function () {
    const { token, weth, router, alice } = await loadFixture(routerFixture);
    const dep = await depositProof(
      alice,
      await weth.getAddress(),
      ONE_ETH,
      0x79n,
    );
    await expect(
      router
        .connect(alice)
        .depositETH(dep.proof.proof, dep.proof.publicInputs, {
          value: ONE_ETH - 1n,
        }),
    ).to.be.revertedWithCustomError(router, "ValueMismatch");
    const notWeth = await depositProof(
      alice,
      await token.getAddress(),
      ONE_ETH,
      0x7an,
    );
    await expect(
      router
        .connect(alice)
        .depositETH(notWeth.proof.proof, notWeth.proof.publicInputs, {
          value: ONE_ETH,
        }),
    ).to.be.revertedWithCustomError(router, "AssetNotWeth");
  });

  it("reverts the whole withdraw when the payee refuses ether, leaving the note spendable", async function () {
    const { darkPool, weth, router, alice } = await loadFixture(routerFixture);
    const refuser = await (
      await ethers.getContractFactory("EtherRefuser")
    ).deploy();
    const refuserAddress = await refuser.getAddress();
    const dep = await depositProof(
      alice,
      await weth.getAddress(),
      ONE_ETH,
      0x7bn,
    );
    await router
      .connect(alice)
      .depositETH(dep.proof.proof, dep.proof.publicInputs, { value: ONE_ETH });
    await darkPool.checkpoint();
    const proof = await withdrawProof(
      dep,
      1,
      ONE_ETH,
      await router.getAddress(),
      await wethUnwrapIntent(refuserAddress),
    );
    await expect(
      router
        .connect(alice)
        .withdrawETH(proof.proof, proof.publicInputs, refuserAddress),
    ).to.be.revertedWithCustomError(router, "EtherTransferFailed");
    expect(await darkPool.isNullifierSpent(proof.publicInputs[5])).to.equal(
      false,
    );
  });

  it("refuses a withdraw whose layout, recipient or asset is not a WETH unwrap to the router", async function () {
    const { token, weth, router, bob } = await loadFixture(routerFixture);
    const word = (value: bigint | string): string =>
      ethers.zeroPadValue(ethers.toBeHex(value), 32);
    // The router checks the public inputs before it calls the pool, so no proof is needed here.
    const inputs = (recipient: string, asset: string): string[] => {
      const out = Array.from({ length: 17 }, () => word(0n));
      out[1] = word(recipient);
      out[2] = word(INTENT_GOLDEN);
      out[7] = word(asset);
      return out;
    };
    const routerAddress = await router.getAddress();
    const wethAddress = await weth.getAddress();
    await expect(
      router.withdrawETH(
        "0x",
        inputs(routerAddress, await token.getAddress()),
        PAYEE_GOLDEN,
      ),
    ).to.be.revertedWithCustomError(router, "AssetNotWeth");
    await expect(
      router.withdrawETH("0x", inputs(bob.address, wethAddress), PAYEE_GOLDEN),
    ).to.be.revertedWithCustomError(router, "InvalidProofRecipient");
    await expect(
      router.withdrawETH(
        "0x",
        inputs(routerAddress, wethAddress).slice(0, 16),
        PAYEE_GOLDEN,
      ),
    ).to.be.revertedWithCustomError(router, "InvalidInputsLength");
  });

  it("accepts ether only from WETH", async function () {
    const { router, alice } = await loadFixture(routerFixture);
    await expect(
      alice.sendTransaction({ to: await router.getAddress(), value: 1n }),
    ).to.be.revertedWithCustomError(router, "UnexpectedEther");
  });
});
