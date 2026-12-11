import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import type { HDNodeWallet, TransactionReceipt } from "ethers";
import { noteLeaf } from "@hisoka/wallets/note";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Owned } from "../helpers/noteActions";
import { OPEN_CONTEXT, assetId } from "../helpers/statement";

const C_SECRET = 0x0be11a7en;

async function freshAccount(): Promise<HDNodeWallet> {
  const account = ethers.Wallet.createRandom().connect(ethers.provider);
  await ethers.provider.send("hardhat_setBalance", [
    account.address,
    ethers.toQuantity(ethers.parseEther("10")),
  ]);
  return account;
}

function senderOf(receipt: TransactionReceipt | null): string {
  if (receipt === null) throw new Error("transaction was not mined");
  return receipt.from;
}

// No entrypoint a user spends through checks who sends it: spend authority is the proof. Each call below
// comes from an account the pool has never seen and that holds no note, so a sender allowlist anywhere on
// these paths would fail it.
describe("DarkPool Behavior: open submission", function () {
  this.timeout(1_200_000);

  async function fixture() {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    return { rp, alice: admin };
  }

  it("accepts every user entrypoint from a stranger account", async function () {
    const { rp, alice } = await loadFixture(fixture);
    const { pool, token } = rp;
    const asset = await token.getAddress();
    const relayer = await freshAccount();
    const funder = await freshAccount();
    await (await token.mint(relayer.address, ethers.parseEther("100"))).wait();
    await (await token.mint(funder.address, ethers.parseEther("50"))).wait();
    await (
      await token
        .connect(relayer)
        .approve(await pool.getAddress(), ethers.parseEther("100"))
    ).wait();
    const viaRelayer = pool.connect(relayer);

    const aliceKey = await keySpender(0xa11ce5n, 0x0a11ce5n);
    const bobKey = await keySpender(0xb0b5n, 0x0b0b5n);

    const dep = await rp.depositProof(aliceKey, ethers.parseEther("100"));
    const depositTx = await viaRelayer.deposit(
      dep.proof.proof,
      dep.proof.publicInputs,
      OPEN_CONTEXT,
    );
    expect(senderOf(await depositTx.wait())).to.equal(relayer.address);
    const [depIndex] = await rp.mirror.follow(await depositTx.wait());
    const deposited: Owned = {
      note: dep.note,
      index: BigInt(depIndex),
      owner: aliceKey,
    };

    const sp = await rp.splitProof(deposited, [
      ethers.parseEther("30"),
      ethers.parseEther("70"),
    ]);
    const splitAt = await rp.land(
      "split",
      viaRelayer.split(sp.proof.proof, sp.proof.publicInputs, OPEN_CONTEXT),
    );
    const [a, b] = sp.outputs.map(
      (o, i): Owned => ({
        note: o.note,
        index: BigInt(splitAt[i]),
        owner: aliceKey,
      }),
    );

    const jn = await rp.joinProof(a, b);
    const [joinAt] = await rp.land(
      "join",
      viaRelayer.join(jn.proof.proof, jn.proof.publicInputs, OPEN_CONTEXT),
    );
    const joined: Owned = {
      note: jn.output.note,
      index: BigInt(joinAt),
      owner: aliceKey,
    };

    const tr = await rp.transferProof(joined, bobKey, ethers.parseEther("20"));
    const transferAt = await rp.land(
      "transfer",
      viaRelayer.privateTransfer(
        tr.proof.proof,
        tr.proof.publicInputs,
        OPEN_CONTEXT,
      ),
    );
    const afterTransfer: Owned = {
      note: tr.change.note,
      index: BigInt(transferAt[1]),
      owner: aliceKey,
    };

    const withdrawFrom = await ethers.provider.getBlockNumber();
    const wd = await rp.withdrawProof({
      input: afterTransfer,
      value: ethers.parseEther("10"),
      recipient: alice.address,
    });
    const withdrawAt = await rp.land(
      "withdraw",
      viaRelayer.withdraw(
        wd.proof.proof,
        wd.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      ),
    );
    const withdrawals = await pool.queryFilter(
      pool.filters.Withdrawal(),
      withdrawFrom + 1,
    );
    expect(withdrawals).to.have.length(1);
    expect(withdrawals[0]!.args.recipient).to.equal(alice.address);
    expect(withdrawals[0]!.args.relayer).to.equal(relayer.address);

    const amount = ethers.parseEther("5");
    await (
      await token.connect(funder).approve(await pool.getAddress(), amount)
    ).wait();
    const escrow = await (
      await pool.connect(funder).payPosting(
        {
          core: 777n,
          assetId: assetId(asset, rp.chainId),
          minValue: 0n,
          refundTo: funder.address,
          expiry: BigInt(await time.latest()) + 86_400n,
        },
        amount,
      )
    ).wait();
    expect(senderOf(escrow)).to.equal(funder.address);

    // Bob's payment and Alice's last change sit in the tree at the indexes their events named, with the values the
    // stranger-submitted actions moved: 20 to Bob, 100 - 20 - 10 = 70 back to Alice.
    const payLeaf = rp.mirror.getLeaf(transferAt[0]);
    expect(payLeaf?.leaf).to.equal(await noteLeaf(tr.payNote));
    expect(tr.payNote.value).to.equal(ethers.parseEther("20"));
    const changeLeaf = rp.mirror.getLeaf(withdrawAt[0]);
    expect(changeLeaf?.leaf).to.equal(await noteLeaf(wd.change.note));
    expect(wd.change.note.value).to.equal(ethers.parseEther("70"));
  });
});
