import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import type { ActionBatcher } from "../../typechain-types";
import {
  OPEN_CONTEXT,
  feeActionParams,
  feeIntentHash,
} from "../helpers/statement";
import { keySpender, type Owned, type Spender } from "../helpers/noteActions";
import { RealProofPool } from "../helpers/realProofPool";

// Standalone and env-gated (its dir is outside the fast globs): GAS_BENCH=1 npx hardhat test test/benchmark/Gas.bench.ts
const run = process.env.GAS_BENCH ? describe : describe.skip;

// Ceilings, not targets: real proofs on a fixed tree shape (a fresh pool, so every action inserts at the same leaf
// indexes on every run), measured plus 1%, rounded up to the next thousand. Proof bytes differ per run and calldata
// prices zero and nonzero bytes differently, so a figure moves by a few hundred gas; the headroom covers that and
// little more. A breach is a regression to explain and re-pin deliberately, never a budget to widen.
const GAS_CEILING: Record<string, number> = {
  deposit: 1_001_000,
  withdraw: 986_000,
  transfer: 1_009_000,
  split: 1_004_000,
  join: 1_016_000,
  "transfer + withdrawFee": 2_033_000,
  "withdrawFee over its transfer": 1_022_000,
};

const C_SECRET = 0x9a5be4c4n;
const results: { op: string; gas: bigint }[] = [];

function record(op: string, gas: bigint) {
  results.push({ op, gas });
  const ceiling = GAS_CEILING[op];
  if (ceiling === undefined)
    throw new Error(`no gas ceiling pinned for "${op}"`);
  expect(Number(gas)).to.be.at.most(
    ceiling,
    `${op} gas regressed past its pinned ceiling`,
  );
}

interface Bench {
  rp: RealProofPool;
  relayer: HardhatEthersSigner;
  alice: Spender;
  bob: Spender;
  batcher: ActionBatcher;
  notes: Owned[];
}

async function freshPool(): Promise<Bench> {
  const [admin, pauser, upgrader, relayer, hardPauser] =
    await ethers.getSigners();
  const rp = await RealProofPool.deploy({
    admin,
    pauser,
    upgrader,
    hardPauser,
    complianceSecret: C_SECRET,
  });
  const batcher = (await (
    await ethers.getContractFactory("ActionBatcher")
  ).deploy()) as unknown as ActionBatcher;
  return {
    rp,
    relayer,
    alice: await keySpender(0xa11cen, 0x8a11cen),
    bob: await keySpender(0xb0bn, 0x8b0bn),
    batcher,
    notes: [],
  };
}

/** A fresh pool holding alice's note of 100 at leaf 1. */
async function oneNote(): Promise<Bench> {
  const b = await freshPool();
  b.notes.push(await b.rp.landDeposit("seed", b.alice, 100n));
  await b.rp.syncCheckpoint();
  return b;
}

/** A fresh pool holding alice's notes of 100 at leaf 1 and 50 at leaf 2. */
async function twoNotes(): Promise<Bench> {
  const b = await oneNote();
  b.notes.push(await b.rp.landDeposit("seed", b.alice, 50n));
  await b.rp.syncCheckpoint();
  return b;
}

async function gasOf(tx: Promise<{ wait(): Promise<unknown> }>) {
  const receipt = (await (await tx).wait()) as { gasUsed: bigint } | null;
  if (receipt === null) throw new Error("no receipt");
  return receipt.gasUsed;
}

run("Benchmark: per-entrypoint gas with real proofs", function () {
  this.timeout(1_800_000);

  after(function () {
    const rows = results
      .map((r) => `| ${r.op.padEnd(29)} | ${r.gas.toString().padStart(9)} |`)
      .join("\n");
    console.log(
      `\n## Per-entrypoint gas (gasUsed of the submit receipt)\n` +
        `| entrypoint                    |   gasUsed |\n` +
        `|-------------------------------|-----------|\n${rows}\n`,
    );
  });

  it("deposit: the first note, at leaf 1", async function () {
    const { rp, alice } = await loadFixture(freshPool);
    const { proof } = await rp.depositProof(alice, 100n);
    record(
      "deposit",
      await gasOf(
        rp.pool.deposit(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      ),
    );
  });

  it("withdraw: leaf 1 out, change at leaf 2, to a holder of the token", async function () {
    const { rp, relayer, notes } = await loadFixture(oneNote);
    // A recipient that already holds the token, so the figure does not carry a first balance write.
    const [holder] = await ethers.getSigners();
    const { proof } = await rp.withdrawProof({
      input: notes[0],
      value: 40n,
      recipient: holder.address,
    });
    record(
      "withdraw",
      await gasOf(
        rp.pool
          .connect(relayer)
          .withdraw(
            proof.proof,
            proof.publicInputs,
            OPEN_CONTEXT,
            ethers.ZeroHash,
          ),
      ),
    );
  });

  it("transfer: leaf 1 in, payment and change at leaves 2 and 3", async function () {
    const { rp, relayer, bob, notes } = await loadFixture(oneNote);
    const { proof } = await rp.transferProof(notes[0], bob, 30n);
    record(
      "transfer",
      await gasOf(
        rp.pool
          .connect(relayer)
          .privateTransfer(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      ),
    );
  });

  it("split: leaf 1 in, outputs at leaves 2 and 3", async function () {
    const { rp, relayer, notes } = await loadFixture(oneNote);
    const { proof } = await rp.splitProof(notes[0], [60n, 40n]);
    record(
      "split",
      await gasOf(
        rp.pool
          .connect(relayer)
          .split(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      ),
    );
  });

  it("join: leaves 1 and 2 in, output at leaf 3", async function () {
    const { rp, relayer, notes } = await loadFixture(twoNotes);
    const { proof } = await rp.joinProof(notes[0], notes[1]);
    record(
      "join",
      await gasOf(
        rp.pool
          .connect(relayer)
          .join(proof.proof, proof.publicInputs, OPEN_CONTEXT),
      ),
    );
  });

  it("withdrawFee: a transfer and the fee that pays for it in one transaction, and the fee's share", async function () {
    const alone = await loadFixture(twoNotes);
    const t = await alone.rp.transferProof(alone.notes[0], alone.bob, 30n);
    const transferOnly = await gasOf(
      alone.batcher
        .connect(alone.relayer)
        .run(
          [alone.rp.addresses.pool],
          [
            alone.rp.pool.interface.encodeFunctionData("privateTransfer", [
              t.proof.proof,
              t.proof.publicInputs,
              OPEN_CONTEXT,
            ]),
          ],
        ),
    );

    const { rp, relayer, bob, batcher, notes } = await loadFixture(twoNotes);
    const action = await rp.transferProof(notes[0], bob, 30n);
    const paymentId = ethers.id("bench execution");
    const recipient = await (
      await (await ethers.getContractFactory("AcceptingRecipient")).deploy()
    ).getAddress();
    const intent = feeIntentHash(
      BigInt(action.proof.publicInputs[0]),
      BigInt(action.proof.publicInputs[6]),
      paymentId,
    );
    const fee = await rp.withdrawProof({
      input: notes[1],
      value: 5n,
      recipient,
      actionParams: feeActionParams(recipient, intent),
    });
    const pool = rp.addresses.pool;
    const both = await gasOf(
      batcher
        .connect(relayer)
        .run(
          [pool, pool],
          [
            rp.pool.interface.encodeFunctionData("privateTransfer", [
              action.proof.proof,
              action.proof.publicInputs,
              OPEN_CONTEXT,
            ]),
            rp.pool.interface.encodeFunctionData("withdrawFee", [
              fee.proof.proof,
              fee.proof.publicInputs,
              OPEN_CONTEXT,
              paymentId,
            ]),
          ],
        ),
    );
    record("transfer + withdrawFee", both);
    record("withdrawFee over its transfer", both - transferOnly);
  });
});
