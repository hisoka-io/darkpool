import { expect } from "chai";
import { bitLength, leafAt, deployMerkleHarness } from "../helpers/merkleTree";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  currentSpendWords,
  depositStatement,
  spendStatement,
} from "../helpers/statement";

// MERKLE_GAS=1 npx hardhat test test/benchmark/MerkleDeadWrite.bench.ts
const run = process.env.MERKLE_GAS ? describe : describe.skip;

async function deployStubbedDarkPool() {
  const pool = await deployStubbedPool();
  const deployTx = pool.darkPool.deploymentTransaction();
  if (deployTx === null) throw new Error("pool proxy has no deployment");
  const receipt = await deployTx.wait();
  if (receipt === null) throw new Error("pool proxy deployment not mined");
  const asset = await pool.token.getAddress();
  return { ...pool, asset, alice: pool.admin, initGas: receipt.gasUsed };
}

type Pool = Awaited<ReturnType<typeof deployStubbedDarkPool>>;

/** deposit = 1 insert of `leaf`. */
async function deposit(p: Pool, leaf: string) {
  return (
    await p.darkPool
      .connect(p.alice)
      .deposit(
        "0x",
        await depositStatement(p.darkPool, p.asset, 1n, leaf),
        OPEN_CONTEXT,
      )
  ).wait();
}

/** split = 2 inserts. Layout: spend prefix [0..5]; [6] nullifier; [7] root; [8] out1; [15] out2. */
async function split(p: Pool, nullifier: string, out1: string, out2: string) {
  const pi = spendStatement(
    CIRCUIT.SPLIT,
    await currentSpendWords(p.darkPool, p.keystore),
  );
  pi[6] = nullifier;
  pi[8] = out1;
  pi[15] = out2;
  return (
    await p.darkPool.connect(p.alice).split("0x", pi, OPEN_CONTEXT)
  ).wait();
}

const rows: string[] = [];
function report(label: string, gas: bigint) {
  rows.push(`| ${label.padEnd(42)} | ${gas.toString().padStart(10)} |`);
}

run("MerkleTreeLib: dead-write gas", function () {
  this.timeout(1_800_000);

  after(function () {
    console.log(
      `\n## Frontier walk gas\n| case                                       |    gasUsed |\n` +
        `|--------------------------------------------|------------|\n${rows.join("\n")}\n`,
    );
  });

  it("library: per-insert gas at depth 32 (leafIndex 0..40)", async function () {
    const h = await deployMerkleHarness("MerkleTreeLibHarness", 32);
    const perInsert: bigint[] = [];
    for (let i = 0; i < 41; i++) {
      const rc = await (await h.insert(leafAt(i + 1))).wait();
      perInsert.push(rc!.gasUsed);
    }
    report("lib genesis insert (leafIndex 0)", perInsert[0]);
    report("lib insert leafIndex 1", perInsert[1]);
    report("lib insert leafIndex 2", perInsert[2]);
    report("lib insert leafIndex 3", perInsert[3]);
    report("lib insert leafIndex 15", perInsert[15]);
    report("lib insert leafIndex 16", perInsert[16]);
    report("lib insert leafIndex 40", perInsert[40]);
    console.log(
      `\nper-insert (depth 32), leafIndex -> gas:\n` +
        perInsert
          .map(
            (g, i) =>
              `  ${String(i).padStart(3)} (bitLen ${String(bitLength(i)).padStart(2)}): ${g}`,
          )
          .join("\n"),
    );
  });

  it("reference sanity: the full walk pays the dead writes the index==0 stop skips", async function () {
    const full = await deployMerkleHarness("FullWalkMerkleTreeHarness", 32);
    const stop = await deployMerkleHarness("MerkleTreeLibHarness", 32);

    const fg = (await (await full.insert(leafAt(1))).wait())!.gasUsed;
    const sg = (await (await stop.insert(leafAt(1))).wait())!.gasUsed;
    report("full-walk genesis insert", fg);
    report("index==0 stop genesis insert", sg);

    // 31 dead cold writes at 22,100 = 685,100; anything near that proves the skipped writes were real.
    expect(fg - sg).to.be.greaterThan(600_000n);
  });

  it("library: mature-tree inserts (warped storage shape)", async function () {
    // Warped to the frontier shape each variant's own history would leave: only that zero/non-zero pattern drives SSTORE pricing.
    const cases: [string, number][] = [
      ["2^20 (first-touch of level 21)", 2 ** 20],
      ["2^20 + 12345 (typical)", 2 ** 20 + 12345],
      ["2^20 - 1 (typical)", 2 ** 20 - 1],
      ["2^24 + 999 (typical)", 2 ** 24 + 999],
    ];

    for (const [label, L] of cases) {
      const patched = await deployMerkleHarness("MerkleTreeLibHarness", 32);
      await patched.warpTo(L, bitLength(L - 1) + 1);
      const pg = (await (await patched.insert(leafAt(7777))).wait())!.gasUsed;

      const full = await deployMerkleHarness("FullWalkMerkleTreeHarness", 32);
      await full.warpTo(L, 32);
      const fg = (await (await full.insert(leafAt(7777))).wait())!.gasUsed;

      report(`lib insert @ ${label} [full walk]`, fg);
      report(`lib insert @ ${label} [index==0 stop]`, pg);
      report(`lib insert @ ${label} SAVING`, fg - pg);
    }
  });

  it("DarkPool: initialize (genesis insert), deposit, split - empty and pre-filled", async function () {
    const p = await deployStubbedDarkPool();
    const { darkPool, initGas } = p;
    report("DarkPool proxy deploy + initialize", initGas);

    const dep1 = await deposit(p, leafAt(1_000_001));
    report("deposit @ empty tree (leafIndex 1)", dep1!.gasUsed);

    const split1 = await split(
      p,
      leafAt(2_000_001),
      leafAt(1_000_002),
      leafAt(1_000_003),
    );
    report("split @ empty tree (leafIndex 2,3)", split1!.gasUsed);

    const PREFILL = 500;
    for (let i = 0; i < PREFILL; i++) {
      await deposit(p, leafAt(3_000_000 + i));
    }
    const nextIdx = Number(await darkPool.getNextLeafIndex());

    const dep2 = await deposit(p, leafAt(4_000_001));
    report(
      `deposit @ pre-filled (leafIndex ${nextIdx}, bitLen ${bitLength(nextIdx)})`,
      dep2!.gasUsed,
    );

    const nextIdx2 = Number(await darkPool.getNextLeafIndex());
    const split2 = await split(
      p,
      leafAt(2_000_002),
      leafAt(4_000_002),
      leafAt(4_000_003),
    );
    report(
      `split @ pre-filled (leafIndex ${nextIdx2},${nextIdx2 + 1})`,
      split2!.gasUsed,
    );
  });
});
