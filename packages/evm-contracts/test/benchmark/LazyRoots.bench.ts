import { expect } from "chai";
import { ethers } from "hardhat";
import type { ContractTransactionResponse } from "ethers";
import {
  BN254_FR,
  NO_BOUND,
  deployController,
  deployStubbedPool,
} from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  OPEN_CONTEXT,
  assetId,
  depositStatement,
  moduleStatement,
  spendStatement,
  timeWord,
  type ModuleLayout,
  type SpendWords,
} from "../helpers/statement";

// LAZY_GAS=1 npx hardhat test test/benchmark/LazyRoots.bench.ts
// Action gas on a stub-verified pool at small trees and at 2^20-shaped frontiers. Each start count is drawn at random
// from [2^k, 2^(k+1)) with a random non-zero frontier (Poseidon2 gas does not depend on the data). Regimes: `count`
// lets no time pass, so the count trigger fires once per 16 leaves; `every` warps past the time trigger before each
// action, so every action pays its own checkpoint.
const run = process.env.LAZY_GAS ? describe : describe.skip;

const STARTS = Number(process.env.LAZY_GAS_STARTS ?? "32");
const SEED = BigInt(process.env.LAZY_GAS_SEED ?? "20261129");
const INTRINSIC = 21_000n;
// ERC-7201 roots of the tree and checkpoint namespaces. Tree members: +0 TREE_DEPTH, +1 sideNodes, +2 nextLeafIndex,
// +3 latestRoot, +4 root stamps (savedAt << 2 | 1 for a known root, MerkleTreeLib.stampOf). The checkpoint namespace
// is one word: leafCount (bits 0..63), savedAt (64..127).
const TREE_LOCATION =
  0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n;
const CHECKPOINTS_LOCATION =
  0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900n;
const TIME_TRIGGER_SECONDS = 11 * 60;
const KAGE: ModuleLayout = { k: 2, m: 4, e: 2 };
const FUNDING = 10n ** 21n;

type Action = "deposit" | "withdraw" | "transfer" | "split" | "join" | "settle";
const OUTPUTS: Record<Action, number> = {
  deposit: 1,
  withdraw: 1,
  transfer: 2,
  split: 2,
  join: 1,
  settle: KAGE.m,
};
const ACTIONS = Object.keys(OUTPUTS) as Action[];

const mappingSlot = (key: bigint, base: bigint): string =>
  ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint256", "uint256"],
      [key, base],
    ),
  );

function makeRng(seed: bigint) {
  let s = seed;
  return (): bigint => {
    s = BigInt(ethers.keccak256(ethers.toBeHex(s, 32)));
    return s;
  };
}

function calldataGas(data: string): bigint {
  let gas = 0n;
  for (const b of ethers.getBytes(data)) gas += b === 0 ? 4n : 16n;
  return gas;
}

async function setWord(addr: string, slot: string | bigint, value: bigint) {
  await ethers.provider.send("hardhat_setStorageAt", [
    addr,
    typeof slot === "bigint" ? ethers.toBeHex(slot, 32) : slot,
    ethers.toBeHex(value, 32),
  ]);
}

async function latestTime(): Promise<bigint> {
  const block = await ethers.provider.getBlock("latest");
  if (block === null) throw new Error("no latest block on the test chain");
  return BigInt(block.timestamp);
}

/** The stubbed pool with a Kage-shaped settlement module and one deposit, so withdraws have a balance to pay. */
async function deployStubPool() {
  const f = await deployStubbedPool();
  const poolAddr = await f.darkPool.getAddress();
  const tokenAddr = await f.token.getAddress();
  const controller = await deployController(f.darkPool);
  await f.darkPool
    .connect(f.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      await f.stub.getAddress(),
      KAGE.k,
      KAGE.m,
      KAGE.e,
      Number(NO_BOUND),
      Number(NO_BOUND),
    );
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, tokenAddr, FUNDING),
    OPEN_CONTEXT,
  );
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const [cx, cy] = await f.darkPool.complianceKey();
  const [, hookRoot] = await f.darkPool.spendContext();
  return {
    ...f,
    poolAddr,
    tokenAddr,
    controller,
    chainId,
    asset: assetId(tokenAddr, chainId),
    compliance: [cx, cy] as const,
    hookRoot,
    ksRoot: await f.keystore.currentRoot(),
  };
}

type Pool = Awaited<ReturnType<typeof deployStubPool>>;

interface Warped {
  root: bigint;
  savedAt: bigint;
}

/** Steady state at `n` leaves: a random frontier in every slot, one known root stamped now, nothing pending. */
async function warpTree(
  p: Pool,
  n: bigint,
  rng: () => bigint,
): Promise<Warped> {
  await setWord(p.poolAddr, TREE_LOCATION + 2n, n);
  for (let level = 0n; level <= 32n; level++) {
    await setWord(
      p.poolAddr,
      mappingSlot(level, TREE_LOCATION + 1n),
      (rng() % (BN254_FR - 1n)) + 1n,
    );
  }
  const root = (rng() % (BN254_FR - 1n)) + 1n;
  const savedAt = await latestTime();
  await setWord(p.poolAddr, TREE_LOCATION + 3n, root);
  await setWord(
    p.poolAddr,
    mappingSlot(root, TREE_LOCATION + 4n),
    (savedAt << 2n) | 1n,
  );
  await setWord(p.poolAddr, CHECKPOINTS_LOCATION, (savedAt << 64n) | n);
  return { root, savedAt };
}

/** A spend statement's shared words over the warped root, proven at `proofNow`. */
function spendWords(p: Pool, warped: Warped, proofNow: bigint): SpendWords {
  return {
    chainId: p.chainId,
    pool: p.poolAddr,
    ctx: OPEN_CONTEXT,
    timeWord: timeWord(proofNow, warped.savedAt),
    ksRoot: p.ksRoot,
    hookRoot: p.hookRoot,
    compliance: p.compliance,
    root: ethers.toBeHex(warped.root, 32),
  };
}

async function send(
  p: Pool,
  action: Action,
  w: SpendWords,
): Promise<ContractTransactionResponse> {
  const pool = p.darkPool.connect(p.admin);
  switch (action) {
    case "deposit":
      return pool.deposit(
        "0x",
        await depositStatement(p.darkPool, p.tokenAddr, 1n),
        OPEN_CONTEXT,
      );
    case "withdraw":
      return pool.withdraw(
        "0x",
        spendStatement(CIRCUIT.WITHDRAW, w, {
          recipient: p.user.address,
          value: 1n,
          asset: p.asset,
          intent: ethers.ZeroHash,
        }),
        OPEN_CONTEXT,
        ethers.ZeroHash,
      );
    case "transfer":
      return pool.privateTransfer(
        "0x",
        spendStatement(CIRCUIT.TRANSFER, w),
        OPEN_CONTEXT,
      );
    case "split":
      return pool.split("0x", spendStatement(CIRCUIT.SPLIT, w), OPEN_CONTEXT);
    case "join":
      return pool.join("0x", spendStatement(CIRCUIT.JOIN, w), OPEN_CONTEXT);
    case "settle":
      return p.controller
        .connect(p.admin)
        .settle("0x", moduleStatement(KAGE, w));
  }
}

interface Sample {
  total: bigint;
  execution: bigint;
}

/** Mines the action `advance` seconds after the latest block, with its proof time at that block's time. */
async function measure(
  p: Pool,
  action: Action,
  warped: Warped,
  advance: number,
): Promise<Sample> {
  const ts = (await latestTime()) + 1n + BigInt(advance);
  await ethers.provider.send("evm_setNextBlockTimestamp", [Number(ts)]);
  const tx = await send(p, action, spendWords(p, warped, ts));
  const receipt = await tx.wait();
  if (receipt === null) throw new Error(`${action}: no receipt`);
  const total = receipt.gasUsed;
  return { total, execution: total - INTRINSIC - calldataGas(tx.data) };
}

const mean = (xs: bigint[]): bigint =>
  xs.reduce((a, b) => a + b, 0n) / BigInt(xs.length);
const maxOf = (xs: bigint[]): bigint => xs.reduce((a, b) => (a > b ? a : b));

run("Benchmark: lazy checkpoint roots, action gas", function () {
  this.timeout(3_600_000);
  const rows: string[] = [];

  after(function () {
    console.log(
      `\n## Action gas, stub verifier (execution = gasUsed - 21000 - calldata), ${STARTS} starts per cell\n` +
        `| action | tree | regime | mean execution | max execution | mean gasUsed |\n` +
        `|---|---|---|---|---|---|\n${rows.join("\n")}\n`,
    );
  });

  for (const k of [4, 10, 16, 20]) {
    it(`every action at random counts in [2^${k}, 2^${k + 1})`, async function () {
      const p = await deployStubPool();
      const regimes = ["count", "every"];
      for (const [a, action] of ACTIONS.entries()) {
        for (const [r, regime] of regimes.entries()) {
          // One stream per cell; the two regimes of an action draw their own start counts and frontiers.
          const rng = makeRng(
            SEED + BigInt(k) * 1000n + BigInt(a) * 10n + BigInt(r),
          );
          const perStart = Math.ceil(16 / OUTPUTS[action]);
          const samples: Sample[] = [];
          for (let s = 0; s < STARTS; s++) {
            const n = (1n << BigInt(k)) + (rng() % (1n << BigInt(k)));
            const warped = await warpTree(p, n, rng);
            for (let i = 0; i < perStart; i++) {
              const advance = regime === "every" ? TIME_TRIGGER_SECONDS : 0;
              samples.push(await measure(p, action, warped, advance));
            }
          }
          const exec = samples.map((x) => x.execution);
          rows.push(
            `| ${action} | 2^${k} | ${regime} | ${mean(exec)} | ${maxOf(exec)} | ${mean(samples.map((x) => x.total))} |`,
          );
          expect(samples.length).to.equal(STARTS * perStart);
        }
      }
    });
  }

  it("checkpoint() by popcount of the leaf count, one leaf pending", async function () {
    const p = await deployStubPool();
    const rng = makeRng(SEED);
    const byBits: string[] = [];
    for (const bits of [1, 2, 5, 10, 11, 16, 20, 21, 32]) {
      // 2^20 plus the low bits - 1 set bits (popcount `bits`), or 2^32 - 1 for the depth-32 worst case.
      const n =
        bits === 32
          ? (1n << 32n) - 1n
          : (1n << 20n) | ((1n << BigInt(bits - 1)) - 1n);
      const pop = n
        .toString(2)
        .split("")
        .filter((c) => c === "1").length;
      expect(pop).to.equal(bits);
      await warpTree(p, n, rng);
      const now = await latestTime();
      await setWord(p.poolAddr, CHECKPOINTS_LOCATION, (now << 64n) | (n - 1n));
      const receipt = await (
        await p.darkPool.connect(p.user).checkpoint()
      ).wait();
      if (receipt === null) throw new Error("checkpoint: no receipt");
      const used = receipt.gasUsed;
      byBits.push(`| ${n} | ${pop} | ${used} | ${used - INTRINSIC} |`);
    }
    const noopReceipt = await (
      await p.darkPool.connect(p.user).checkpoint()
    ).wait();
    if (noopReceipt === null) throw new Error("checkpoint: no receipt");
    const noop = noopReceipt.gasUsed;
    console.log(
      `\n## Public checkpoint() gas by popcount\n| leaf count | popcount | gasUsed | execution |\n|---|---|---|---|\n${byBits.join("\n")}\n` +
        `no-op checkpoint gasUsed ${noop}\n`,
    );
    expect(noop < 40_000n).to.equal(true);
  });
});
