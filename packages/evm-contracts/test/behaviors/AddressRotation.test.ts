import { expect } from "chai";
import { ethers } from "hardhat";
import { fixedBase } from "@hisoka/wallets/note";
import { RealProofPool } from "../helpers/realProofPool";
import {
  diversified,
  keySpender,
  type Owned,
  type Spender,
} from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0xadd7e5n;

// A payment's tag is the payee address's view point x, so every payment to one address repeats it on chain and two
// addresses of one payee never share it.
describe("Payment tags: a reused address repeats its tag, a per-counterparty address does not", function () {
  this.timeout(600_000);

  it("a reused address repeats its tag on chain, a per-counterparty address does not", async function () {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    const alice = await keySpender(0xa11ceen, 0x0a11ceen);
    const charlie = await keySpender(0xc4a1een, 0x0c4a1een);
    const bob = await keySpender(0xb0been, 0x0b0been);
    const forAlice = await diversified(bob, 1n);
    const forCharlie = await diversified(bob, 2n);
    // The view point the test prover derives for a payee (realProofPool.transferProof).
    const tagOf = async (s: Spender) => (await fixedBase(0x71e3n + s.nk)).x;
    expect(await tagOf(forCharlie)).to.not.equal(await tagOf(forAlice));

    const notes = new Map<Spender, Owned>([
      [alice, await rp.landDeposit("aliceDeposit", alice, 100n)],
      [charlie, await rp.landDeposit("charlieDeposit", charlie, 100n)],
    ]);

    let received = 0n;
    for (const [payer, address] of [
      [alice, forAlice],
      [alice, forAlice],
      [charlie, forCharlie],
    ] as const) {
      const input = notes.get(payer);
      if (input === undefined) throw new Error("payer has no note");
      const paid = await rp.transferProof(input, address, 10n);
      const [, changeAt] = await rp.land(
        "transfer",
        rp.pool.privateTransfer(
          paid.proof.proof,
          paid.proof.publicInputs,
          OPEN_CONTEXT,
        ),
      );
      notes.set(payer, {
        note: paid.change.note,
        index: BigInt(changeAt),
        owner: payer,
      });
      expect(paid.payNote.owner).to.equal(address.owner);
      received += paid.payNote.value;
    }

    const tags = (
      await rp.pool.queryFilter(rp.pool.filters.NewPrivateMemo())
    ).map((e) => BigInt(e.args.tag));
    expect(tags).to.deep.equal([
      await tagOf(forAlice),
      await tagOf(forAlice),
      await tagOf(forCharlie),
    ]);
    expect(received).to.equal(30n);
  });
});
