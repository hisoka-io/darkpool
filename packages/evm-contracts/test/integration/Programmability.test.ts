import { expect } from "chai";
import { ethers } from "hardhat";
import { proveDeposit } from "@hisoka/prover";
import type { Note } from "@hisoka/wallets/note";
import { RealProofPool } from "../helpers/realProofPool";
import { stoppedAt } from "../helpers/witnessStop";
import {
  freshEph,
  keySpender,
  outputNote,
  type Owned,
  type Spender,
} from "../helpers/noteActions";
import { CIRCUIT, OPEN_CONTEXT } from "../helpers/statement";

const C_SECRET = 0x9a06n;

// A minted note MUST have note_type in {SINGLE, GROUP} and conditions_hash == 0; the mint circuit rejects anything else.
describe("Integration: Note-type invariants (STANDARD notes)", function () {
  this.timeout(600_000);

  // A fresh pool per test, never a fixture snapshot: the mirror follows chain events, and a snapshot restore would
  // leave it ahead of the chain.
  async function deploy() {
    const [admin, pauser, upgrader, hardPauser] = await ethers.getSigners();
    const rp = await RealProofPool.deploy({
      admin,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    return {
      rp,
      darkPool: rp.pool,
      token: rp.token,
      alice: admin,
      owner: await keySpender(0x9a06n, 0x09a06n),
    };
  }

  /** Proves and submits a deposit of a 100-unit note to `owner`, with `overrides` applied to the minted note. */
  async function depositWith(
    ctx: Awaited<ReturnType<typeof deploy>>,
    owner: Spender,
    overrides: Partial<Note>,
  ) {
    const { rp } = ctx;
    const eph = freshEph();
    const note: Note = {
      ...(await outputNote({
        c: rp.c,
        eph,
        owner: owner.owner,
        assetId: rp.asset,
        value: 100n,
        parents: 0n,
      })),
      ...overrides,
    };
    const proof = await proveDeposit({
      boundParamsHash: rp.bound(CIRCUIT.DEPOSIT),
      compliancePk: rp.c,
      note,
      isAccount: false,
      ak: owner.ak,
      handle: 0n,
      nkPub: owner.nkPub,
      ownerTag: owner.ownerTag,
      eph,
    });
    return ctx.darkPool
      .connect(ctx.alice)
      .deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT);
  }

  async function stop(
    run: () => Promise<unknown>,
    caller = 0,
  ): Promise<string> {
    try {
      await run();
    } catch (e) {
      return stoppedAt(e, caller);
    }
    return "proved";
  }

  it("rejects a deposit note with a non-zero conditions_hash", async function () {
    const ctx = await deploy();
    const failed = await stop(() =>
      depositWith(ctx, ctx.owner, { conditionsHash: 123n }),
    );
    expect(failed, "mint must reject a non-zero conditions_hash").to.equal(
      "MintChecks: note[3] === rule;",
    );
  });

  it("rejects a deposit note with a non-standard note_type", async function () {
    const ctx = await deploy();
    const failed = await stop(
      () => depositWith(ctx, ctx.owner, { noteType: 2n }),
      1,
    );
    expect(failed, "mint must reject a non-standard note_type").to.equal(
      "MintChecks: kind.in <== note[2];",
    );
    await expect(await depositWith(ctx, ctx.owner, {})).to.emit(
      ctx.darkPool,
      "Deposited",
    );
  });

  it("re-notes a deposited note to a fresh self note and re-spends it", async function () {
    const ctx = await deploy();
    const { rp, darkPool, token, alice, owner } = ctx;
    const initial = await token.balanceOf(alice.address);

    const dep = await rp.landDeposit("deposit", owner, 100n);
    const lock = await rp.withdrawProof({
      input: dep,
      value: 0n,
      recipient: alice.address,
    });
    expect(lock.change.note.value).to.equal(100n);
    const [reNoteAt] = await rp.land(
      "re-note",
      darkPool
        .connect(alice)
        .withdraw(
          lock.proof.proof,
          lock.proof.publicInputs,
          OPEN_CONTEXT,
          ethers.ZeroHash,
        ),
    );
    const reNote: Owned = {
      note: lock.change.note,
      index: BigInt(reNoteAt),
      owner,
    };
    await darkPool.checkpoint();

    const spend = await rp.withdrawProof({
      input: reNote,
      value: 100n,
      recipient: alice.address,
    });
    await darkPool
      .connect(alice)
      .withdraw(
        spend.proof.proof,
        spend.proof.publicInputs,
        OPEN_CONTEXT,
        ethers.ZeroHash,
      );

    expect(await token.balanceOf(alice.address)).to.equal(initial);
  });
});
