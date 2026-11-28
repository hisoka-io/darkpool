import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import type { ContractTransactionResponse } from "ethers";
import type { DarkPool, MockERC20 } from "../../typechain-types";
import { COMPLIANCE_PK } from "../helpers/fixtures";

// LAZY_GAS=1 npx hardhat test test/benchmark/LazyRoots.bench.ts
// Action gas on a stub-verified pool at small trees and at 2^20-shaped frontiers. Each start count is drawn at random
// from [2^k, 2^(k+1)) with a random non-zero frontier (Poseidon2 gas does not depend on the data). Regimes: `count`
// lets no time pass, so the count trigger fires once per 16 leaves; `every` warps past the time trigger before each
// action, so every action pays its own checkpoint. A pool without `latestCheckpoint` is measured once (`eager`).
const run = process.env.LAZY_GAS ? describe : describe.skip;

const STARTS = Number(process.env.LAZY_GAS_STARTS ?? "32");
const SEED = BigInt(process.env.LAZY_GAS_SEED ?? "20261129");
const INTRINSIC = 21_000n;
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// ERC-7201 roots of the tree and checkpoint namespaces. Tree members: +0 TREE_DEPTH, +1 sideNodes, +2 nextLeafIndex,
// +3 latestRoot, +4 root stamps. The checkpoint namespace is one word: leafCount (bits 0..63), savedAt (64..127).
const TREE_LOCATION =
  0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e200n;
const CHECKPOINTS_LOCATION =
  0x567c86e44c5f6ec2ea48aa9ce1a1104ff6b89037fe32404c4305b9cb240e7900n;
const NO_BOUND = 2n ** 32n - 1n;
const TIME_TRIGGER_SECONDS = 11 * 60;

type Action =
  | "deposit"
  | "withdraw"
  | "transfer"
  | "split"
  | "join"
  | "publicClaim"
  | "settle";
const OUTPUTS: Record<Action, number> = {
  deposit: 1,
  withdraw: 1,
  transfer: 2,
  split: 2,
  join: 1,
  publicClaim: 1,
  settle: 4,
};
const ACTIONS = Object.keys(OUTPUTS) as Action[];

const b32 = (v: bigint): string => ethers.toBeHex(v, 32);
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

async function deployStubPool() {
  const [deployer, alice] = await ethers.getSigners();
  const poseidon2 = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  const stub = await (await ethers.getContractFactory("StubVerifier")).deploy();
  const stubAddr = await stub.getAddress();
  const token = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Mock", "MCK", 18)) as unknown as MockERC20;
  await token.mint(alice.address, ethers.parseEther("1000000"));
  const factory = await ethers.getContractFactory("DarkPool", {
    libraries: { Poseidon2: await poseidon2.getAddress() },
  });
  const pool = (await upgrades.deployProxy(
    factory,
    [
      [
        ...Array<string>(10).fill(stubAddr),
        COMPLIANCE_PK[0],
        COMPLIANCE_PK[1],
        0,
        deployer.address,
        deployer.address,
        deployer.address,
      ],
    ],
    { kind: "uups", unsafeAllow: ["external-library-linking"] },
  )) as unknown as DarkPool;
  await pool.waitForDeployment();
  const poolAddr = await pool.getAddress();
  await token.connect(alice).approve(poolAddr, ethers.MaxUint256);
  const controller = await (
    await ethers.getContractFactory("SettlementControllerHarness")
  ).deploy(poolAddr);
  await pool
    .connect(deployer)
    .registerSettlementModule(
      await controller.getAddress(),
      stubAddr,
      2,
      4,
      0,
      Number(NO_BOUND),
      Number(NO_BOUND),
    );
  const lazy = pool.interface.getFunction("latestCheckpoint") !== null;
  return { pool, poolAddr, token, alice, controller, lazy };
}

type Pool = Awaited<ReturnType<typeof deployStubPool>>;

/** Steady state at `n` leaves: a random frontier in every slot, one known root, nothing pending. */
async function warpTree(p: Pool, n: bigint, rng: () => bigint) {
  await setWord(p.poolAddr, TREE_LOCATION + 2n, n);
  for (let level = 0n; level <= 32n; level++) {
    await setWord(
      p.poolAddr,
      mappingSlot(level, TREE_LOCATION + 1n),
      (rng() % (BN254_FR - 1n)) + 1n,
    );
  }
  const root = (rng() % (BN254_FR - 1n)) + 1n;
  await setWord(p.poolAddr, TREE_LOCATION + 3n, root);
  await setWord(p.poolAddr, mappingSlot(root, TREE_LOCATION + 4n), 1n);
  if (p.lazy) {
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    await setWord(p.poolAddr, CHECKPOINTS_LOCATION, (now << 64n) | n);
  }
  return root;
}

const fieldWord = (rng: () => bigint): string =>
  b32((rng() % (BN254_FR - 1n)) + 1n);

function inputsFor(
  action: Action,
  root: bigint,
  rng: () => bigint,
  asset: string,
  recipient: string,
  memoId: bigint,
  timestamp: bigint,
): string[] {
  const cx = b32(COMPLIANCE_PK[0]);
  const cy = b32(COMPLIANCE_PK[1]);
  const fill = (n: number) => Array.from({ length: n }, () => fieldWord(rng));
  switch (action) {
    case "deposit": {
      const pi = fill(13);
      [pi[0], pi[1], pi[4], pi[5]] = [cx, cy, b32(1n), b32(BigInt(asset))];
      return pi;
    }
    case "withdraw": {
      const pi = fill(17);
      [pi[0], pi[1], pi[2], pi[3], pi[4], pi[6], pi[7]] = [
        b32(0n),
        b32(BigInt(recipient)),
        b32(0n),
        cx,
        cy,
        b32(root),
        b32(BigInt(asset)),
      ];
      return pi;
    }
    case "transfer": {
      const pi = fill(24);
      [pi[0], pi[1], pi[3]] = [cx, cy, b32(root)];
      return pi;
    }
    case "split": {
      const pi = fill(22);
      [pi[0], pi[1], pi[3]] = [cx, cy, b32(root)];
      return pi;
    }
    case "join": {
      const pi = fill(14);
      [pi[0], pi[1], pi[4]] = [cx, cy, b32(root)];
      return pi;
    }
    case "publicClaim": {
      const pi = fill(13);
      [pi[0], pi[1], pi[2], pi[3]] = [b32(memoId), cx, cy, b32(timestamp)];
      return pi;
    }
    case "settle": {
      const pi = fill(3 + 2 + 1 + 4 * 9);
      [pi[0], pi[1], pi[2], pi[5]] = [cx, cy, b32(timestamp), b32(root)];
      return pi;
    }
  }
}

const MEMOS_LOCATION =
  0x79ab9646d487c514cf680928de0290895c9ad6720afd1f87136f293781b7ea00n;

async function send(
  p: Pool,
  action: Action,
  pi: string[],
): Promise<ContractTransactionResponse> {
  const pool = p.pool.connect(p.alice);
  switch (action) {
    case "deposit":
      return pool.deposit("0x", pi);
    case "withdraw":
      return pool.withdraw("0x", pi);
    case "transfer":
      return pool.privateTransfer("0x", pi);
    case "split":
      return pool.split("0x", pi);
    case "join":
      return pool.join("0x", pi);
    case "publicClaim":
      return pool.publicClaim("0x", pi);
    case "settle":
      return p.controller.connect(p.alice).settle("0x", pi);
  }
}

interface Sample {
  total: bigint;
  execution: bigint;
}

/** Mines the action `advance` seconds after the latest block, with its proof timestamp at that block's time. */
async function measure(
  p: Pool,
  action: Action,
  root: bigint,
  rng: () => bigint,
  advance: number,
): Promise<Sample> {
  const block = (await ethers.provider.getBlock("latest"))!;
  const ts = BigInt(block.timestamp + 1 + advance);
  await ethers.provider.send("evm_setNextBlockTimestamp", [Number(ts)]);
  let memoId = 0n;
  if (action === "publicClaim") {
    memoId = (rng() % (BN254_FR - 1n)) + 1n;
    await setWord(p.poolAddr, mappingSlot(memoId, MEMOS_LOCATION), 1n);
  }
  const pi = inputsFor(
    action,
    root,
    rng,
    await p.token.getAddress(),
    p.alice.address,
    memoId,
    ts,
  );
  const tx = await send(p, action, pi);
  const receipt = (await tx.wait())!;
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
      const regimes = p.lazy ? ["count", "every"] : ["eager"];
      for (const [a, action] of ACTIONS.entries()) {
        for (const [r, regime] of regimes.entries()) {
          // One stream per cell, so no nullifier or memo id repeats on the pool; the eager cell and the lazy `count`
          // cell draw the same start counts and frontiers.
          const rng = makeRng(
            SEED + BigInt(k) * 1000n + BigInt(a) * 10n + BigInt(r),
          );
          const perStart = Math.ceil(16 / OUTPUTS[action]);
          const samples: Sample[] = [];
          for (let s = 0; s < STARTS; s++) {
            const n = (1n << BigInt(k)) + (rng() % (1n << BigInt(k)));
            const root = await warpTree(p, n, rng);
            for (let i = 0; i < perStart; i++) {
              const advance = regime === "every" ? TIME_TRIGGER_SECONDS : 0;
              samples.push(await measure(p, action, root, rng, advance));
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

  it("checkpoint() by popcount of the leaf count, one leaf pending (lazy pools only)", async function () {
    const p = await deployStubPool();
    if (!p.lazy) this.skip();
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
      const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
      await setWord(p.poolAddr, CHECKPOINTS_LOCATION, (now << 64n) | (n - 1n));
      const tx = await p.pool.connect(p.alice).checkpoint();
      const used = (await tx.wait())!.gasUsed;
      byBits.push(`| ${n} | ${pop} | ${used} | ${used - INTRINSIC} |`);
    }
    const noop = (await (await p.pool.connect(p.alice).checkpoint()).wait())!
      .gasUsed;
    console.log(
      `\n## Public checkpoint() gas by popcount\n| leaf count | popcount | gasUsed | execution |\n|---|---|---|---|\n${byBits.join("\n")}\n` +
        `no-op checkpoint gasUsed ${noop}\n`,
    );
    expect(noop < 40_000n).to.equal(true);
  });
});
