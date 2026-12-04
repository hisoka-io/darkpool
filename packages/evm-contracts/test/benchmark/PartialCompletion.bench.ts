import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { addressToFr } from "@hisoka/wallets";
import { proveDeposit } from "@hisoka/prover";
import {
  COMPLIANCE_PK,
  deployDarkPoolFixture,
  evenYEphemeral,
  mintSelfNote,
  userSpendScalar,
} from "../helpers/fixtures";
import {
  type Fixture,
  type Prepared,
  type Step,
  CEK,
  MEMO,
  NK_X,
  complete,
  deployPartialPool,
  depositNote,
  output,
  pay,
  prepareNote,
  spend,
} from "../helpers/partialPool";
import { coreOf, encrypt, leafOf, plaintextOf } from "../helpers/partialNote";
import type { PartialNoteHashProbe } from "../../typechain-types";

// Standalone and env-gated: GAS_BENCH=1 npx hardhat test --network hardhat test/benchmark/PartialCompletion.bench.ts
const run = process.env.GAS_BENCH ? describe : describe.skip;

const rows: { op: string; gas: bigint }[] = [];

async function secondNote(token: string, value: bigint): Promise<Prepared> {
  const p = await prepareNote(token, value);
  const note = { ...p.note, psi: 0x05e2n };
  const core = await coreOf(note);
  return {
    note,
    core,
    leaf: await leafOf(core, note.assetId, value),
    ctFull: await encrypt(CEK, core, plaintextOf(note, NK_X, MEMO)),
    ctPartial: await encrypt(
      CEK,
      core,
      plaintextOf({ ...note, assetId: 0n, value: 0n }, NK_X, MEMO),
    ),
  };
}

async function measureSpend(
  op: string,
  steps: (f: Fixture, a: Prepared, b: Prepared) => Step[],
  outputs: number,
  selfComplete: boolean,
): Promise<void> {
  const f = await loadFixture(deployPartialPool);
  const out = await f.tokenOut.getAddress();
  const other = await f.tokenOther.getAddress();
  const a = await prepareNote(out, 750n);
  const b = await secondNote(other, 600n);
  const outs = [output(a, out, 1n), output(b, other, 1n)].slice(0, outputs);
  const receipt = await spend(f, steps(f, a, b), outs, selfComplete);
  rows.push({ op, gas: receipt.gasUsed });
}

run("Benchmark: partial-note completion gas", function () {
  this.timeout(1_200_000);

  after(function () {
    const table = rows
      .map((r) => `| ${r.op.padEnd(44)} | ${r.gas.toString().padStart(9)} |`)
      .join("\n");
    console.log(
      `\n## Partial-note completion gas (gasUsed from the receipt)\n` +
        `| action                                       |   gasUsed |\n` +
        `|----------------------------------------------|-----------|\n${table}\n`,
    );
  });

  it("deposit with a real proof on DarkPool", async function () {
    const { darkPool, token, alice } = await loadFixture(deployDarkPoolFixture);
    const assetFr = addressToFr(await token.getAddress());
    const built = await mintSelfNote(
      evenYEphemeral(101n),
      750n,
      await userSpendScalar(alice),
      assetFr,
    );
    const proof = await proveDeposit({
      compliancePk: COMPLIANCE_PK,
      note: built.note,
      eph: evenYEphemeral(101n),
    });
    await token.connect(alice).approve(await darkPool.getAddress(), 750n);
    const receipt = await (
      await darkPool.connect(alice).deposit(proof.proof, proof.publicInputs)
    ).wait();
    rows.push({ op: "deposit, real proof", gas: receipt?.gasUsed ?? 0n });
  });

  it("deposit with an accept-all verifier on the completion pool", async function () {
    const f = await loadFixture(deployPartialPool);
    const out = await f.tokenOut.getAddress();
    const p = await prepareNote(out, 750n);
    const receipt = await depositNote(f, p, out, 750n);
    rows.push({
      op: "deposit, verifier stubbed",
      gas: receipt.gasUsed,
    });
  });

  it("spend into an adaptor, no partial output", async function () {
    const swapOne = (f: Fixture) => [pay(f.tokenOutAddr, 750n)];
    await measureSpend("callback path, 0 outputs, 1 swap", swapOne, 0, false);
    await measureSpend("self path, 0 outputs, 1 swap", swapOne, 0, true);
    const swapTwo = (f: Fixture) => [
      pay(f.tokenOutAddr, 750n),
      pay(f.tokenOtherAddr, 600n),
    ];
    await measureSpend("callback path, 0 outputs, 2 swaps", swapTwo, 0, false);
    await measureSpend("self path, 0 outputs, 2 swaps", swapTwo, 0, true);
  });

  it("spend into an adaptor with one completed output", async function () {
    await measureSpend(
      "callback path, 1 output",
      (f, a) => [pay(f.tokenOutAddr, 750n), complete(f.tokenOutAddr, a.core)],
      1,
      false,
    );
    await measureSpend(
      "self path, 1 output",
      (f) => [pay(f.tokenOutAddr, 750n)],
      1,
      true,
    );
  });

  it("spend into an adaptor with two completed outputs in two assets", async function () {
    await measureSpend(
      "callback path, 2 outputs",
      (f, a, b) => [
        pay(f.tokenOutAddr, 750n),
        complete(f.tokenOutAddr, a.core),
        pay(f.tokenOtherAddr, 600n),
        complete(f.tokenOtherAddr, b.core),
      ],
      2,
      false,
    );
    await measureSpend(
      "self path, 2 outputs",
      (f) => [pay(f.tokenOutAddr, 750n), pay(f.tokenOtherAddr, 600n)],
      2,
      true,
    );
  });

  it("one linked leaf hash, cold then warm", async function () {
    const f = await loadFixture(deployPartialPool);
    const probe = (await (
      await ethers.getContractFactory("PartialNoteHashProbe", {
        libraries: { PartialNoteHash: await f.noteHash.getAddress() },
      })
    ).deploy()) as unknown as PartialNoteHashProbe;
    const receipt = await (await probe.measure(1n, 2n, 3n)).wait();
    const log = receipt?.logs
      .map((l) => probe.interface.parseLog(l))
      .find((e) => e?.name === "HashGas");
    if (log === undefined || log === null)
      throw new Error("probe emitted no HashGas");
    rows.push({ op: "leaf hash alone, cold library", gas: log.args.cold });
    rows.push({ op: "leaf hash alone, warm library", gas: log.args.warm });
    expect(log.args.cold).to.be.greaterThan(log.args.warm);
  });
});
