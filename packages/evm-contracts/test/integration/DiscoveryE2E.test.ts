import { expect } from "chai";
import { ethers } from "hardhat";
import {
  NoteDecryptError,
  fixedBase,
  openNote,
  unwrapCek,
  type AffinePoint,
} from "@hisoka/wallets/note";
import { RealProofPool } from "../helpers/realProofPool";
import { keySpender, type Spender } from "../helpers/noteActions";
import { OPEN_CONTEXT } from "../helpers/statement";
import type { DarkPool } from "../../typechain-types";

/**
 * Proves the property the pure-crypto suite cannot: the note a wallet discovers by its tag is the note the CIRCUIT
 * minted and the CHAIN accepted. Every note here is created by a real proof against the deployed verifier; the
 * proof's own output note is the oracle, and discovery reads only the chain's events.
 */

const C_SECRET = 0xd15c0n;

/** One payment row as an indexer stores it from the pool's NewPrivateMemo event. */
interface PaymentRow {
  leafIndex: number;
  leaf: bigint;
  tag: bigint;
  ephX: bigint;
  cekWrap: bigint;
  ciphertext: bigint[];
}

/** The chain's events as a discovery table: every row the pool emitted, payments indexed by tag. */
async function harvest(darkPool: DarkPool, fromBlock: number) {
  const rows = await darkPool.queryFilter(
    darkPool.filters.NewNote(),
    fromBlock,
  );
  const byTag = new Map<bigint, PaymentRow[]>();
  const memos = await darkPool.queryFilter(
    darkPool.filters.NewPrivateMemo(),
    fromBlock,
  );
  for (const log of memos) {
    const row: PaymentRow = {
      leafIndex: Number(log.args.leafIndex),
      leaf: BigInt(log.args.commitment),
      tag: BigInt(log.args.tag),
      ephX: BigInt(log.args.ephemeralPK_x),
      cekWrap: BigInt(log.args.cekWrap),
      ciphertext: log.args.packedCiphertext.map((w: string) => BigInt(w)),
    };
    byTag.set(row.tag, [...(byTag.get(row.tag) ?? []), row]);
  }
  return { byTag, noteCount: rows.length + memos.length };
}

/** A payee's discovery keys as the test prover derives them (realProofPool.transferProof). */
async function viewOf(s: Spender): Promise<{ key: bigint; pub: AffinePoint }> {
  const key = 0x71e3n + s.nk;
  return { key, pub: await fixedBase(key) };
}

/** Opens every row under `tag` with `viewKey`, as `payee`; rows that do not open are counted, never returned. */
async function discover(
  rp: RealProofPool,
  rows: readonly PaymentRow[],
  viewKey: bigint,
  payee: Spender,
) {
  const notes = [];
  let rejected = 0;
  for (const row of rows) {
    try {
      const cek = await unwrapCek(row.cekWrap, viewKey, row.ephX);
      const opened = await openNote(
        cek,
        rp.c.x,
        { ciphertext: row.ciphertext, leaf: row.leaf },
        payee.nkPub.x,
      );
      if (opened.note.owner !== payee.owner) {
        rejected += 1;
        continue;
      }
      notes.push({ ...opened, leafIndex: row.leafIndex });
    } catch (e) {
      if (!(e instanceof NoteDecryptError)) throw e;
      rejected += 1;
    }
  }
  return { notes, rejected };
}

describe("Integration: discovery against a real chain and real proofs", function () {
  this.timeout(1_200_000);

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
      alice: await keySpender(0xa11ced15n, 0x0a11ced1n),
      bob: await keySpender(0xb0bd15n, 0x0b0bd1n),
      charlie: await keySpender(0xc4ad15n, 0x0c4ad1n),
    };
  }

  async function pay(
    rp: RealProofPool,
    from: Awaited<ReturnType<RealProofPool["landDeposit"]>>,
    to: Spender,
    value: bigint,
  ) {
    const t = await rp.transferProof(from, to, value);
    await rp.land(
      "transfer",
      rp.pool.privateTransfer(
        t.proof.proof,
        t.proof.publicInputs,
        OPEN_CONTEXT,
      ),
    );
    return t;
  }

  it("discovers exactly the notes the circuit minted, through a bounded tag lookup", async function () {
    const { rp, alice, bob } = await deploy();
    const fromBlock = await ethers.provider.getBlockNumber();

    // Real proof, real verifier, real chain. Two self notes for Alice.
    const d1 = await rp.landDeposit("d1", alice, ethers.parseEther("100"));
    await rp.landDeposit("d2", alice, ethers.parseEther("40"));

    // A transfer gives Bob an INCOMING note and Alice a CHANGE note, so both families are covered.
    const trf = await pay(rp, d1, bob, ethers.parseEther("30"));
    const oracleBob = trf.payNote.value;
    expect(oracleBob).to.equal(ethers.parseEther("30"));

    // UNDER TEST: index the chain's own events, then discover by tag.
    const table = await harvest(rp.pool, fromBlock);
    const view = await viewOf(bob);
    const slice = table.byTag.get(view.pub.x) ?? [];
    const found = await discover(rp, slice, view.key, bob);

    // The value Bob discovers by tag equals the value the circuit minted and the chain accepted.
    const discovered = found.notes.reduce((sum, n) => sum + n.note.value, 0n);
    expect(discovered).to.equal(oracleBob);

    // And the leaf index it carries points at the commitment the pool actually stored.
    const memoLog = (
      await rp.pool.queryFilter(rp.pool.filters.NewPrivateMemo(), fromBlock)
    )[0];
    expect(found.notes[0].leafIndex).to.equal(Number(memoLog.args.leafIndex));

    // Bounded: one tag, one row, never a scan of the pool. The table holds every note in the pool; Bob read a
    // slice of it.
    expect(slice.length).to.equal(1);
    expect(table.noteCount).to.be.greaterThan(slice.length);
  });

  it("denies a third party the notes, even holding the whole table", async function () {
    const { rp, alice, bob, charlie } = await deploy();
    const fromBlock = await ethers.provider.getBlockNumber();

    const dep = await rp.landDeposit(
      "deposit",
      alice,
      ethers.parseEther("100"),
    );
    await pay(rp, dep, bob, ethers.parseEther("30"));

    const table = await harvest(rp.pool, fromBlock);

    // ADVERSARY: Charlie holds every row in the table and his own keys. He is entitled to nothing here.
    const charlieView = await viewOf(charlie);
    const stolen = await discover(
      rp,
      table.byTag.get(charlieView.pub.x) ?? [],
      charlieView.key,
      charlie,
    );
    expect(stolen.notes.length).to.equal(0);
    expect(table.noteCount).to.be.greaterThan(0);

    // ADVERSARY: Charlie probes BOB's tag directly. The row comes back; it is useless without Bob's key.
    const bobView = await viewOf(bob);
    const probed = table.byTag.get(bobView.pub.x) ?? [];
    expect(probed.length).to.equal(1);
    const forged = await discover(rp, probed, charlieView.key, charlie);
    expect(forged.notes.length).to.equal(0);
    expect(forged.rejected).to.be.greaterThan(0);

    // And Bob, with his own key, opens the very same row.
    const honest = await discover(rp, probed, bobView.key, bob);
    expect(honest.notes.length).to.equal(1);
    expect(honest.notes[0].note.value).to.equal(ethers.parseEther("30"));
  });
});
