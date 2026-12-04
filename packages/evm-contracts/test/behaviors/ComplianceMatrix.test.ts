import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { EventLog, FunctionFragment, Interface, InterfaceAbi } from "ethers";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import {
  b32,
  deployController,
  deployStubbedPool,
  NO_BOUND,
} from "../helpers/settlementFixtures";

// Every entry and exit against the compliance-key check, behind an accept-all verifier so the matrix isolates
// what the contract enforces. A proof binds the compliance key it minted its outputs to; the pool accepts the
// current key and, until its overlap ends, the previous one, so a rotation retires the old key at EVERY path at
// once when the overlap ends, and none can be skipped.

type Point = readonly [bigint, bigint];

// Grumpkin multiples of its generator G; the fixture key is 7*G.
const ROTATED: Point = [
  3078034153852398078128400807926804309327113743808504829582559963737223069694n,
  12696890884641142049456609402511852099066095483298083855939691685001536962732n,
];
const NEVER_REGISTERED: Point = [
  12229279139087521908560794489267966517139449915173592433539394009359081620359n,
  12096995292699515952722386974733884667125946823386040531322131902193094989869n,
];
const MEMO_OWNER: Point = [
  18660890509582237958343981571981920822503400000196279471655180441138020044621n,
  8902249110305491597038405103722863701255802573786510474664632793109847672620n,
];
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// Each twin shares one coordinate with the current key: -C (on the curve) and two points off the curve.
const KEY_TWINS: [string, Point][] = [
  ["(-x, y)", [BN254_FR - COMPLIANCE_PK[0], COMPLIANCE_PK[1]]],
  ["(x, -y)", [COMPLIANCE_PK[0], BN254_FR - COMPLIANCE_PK[1]]],
  ["(x, y + 1)", [COMPLIANCE_PK[0], COMPLIANCE_PK[1] + 1n]],
];

type Pool = Awaited<ReturnType<typeof matrixFixture>>;

interface Path {
  name: string;
  /** Index of the compliance x word; y sits right after it. */
  ck: number;
  build: (ctx: Pool, key: Point, seed: number) => Promise<string[]>;
  submit: (ctx: Pool, pi: string[]) => Promise<unknown>;
}

async function matrixFixture() {
  const pool = await deployStubbedPool();
  const funding = base(13, 999);
  withKey(funding, 0, COMPLIANCE_PK);
  funding[4] = b32(10n ** 18n);
  funding[5] = ethers.zeroPadValue(await pool.token.getAddress(), 32);
  await pool.darkPool.deposit("0x", funding);
  const controller = await deployController(pool.darkPool);
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      await pool.stub.getAddress(),
      2,
      4,
      0,
      300,
      NO_BOUND,
    );
  return { ...pool, controller };
}

const leafWord = (seed: number, k: number) =>
  b32(
    (BigInt(ethers.keccak256(ethers.toBeHex(seed * 64 + k, 32))) % 2n ** 248n) +
      1n,
  );

function base(length: number, seed: number): string[] {
  return Array.from({ length }, (_, i) => leafWord(seed, i));
}

function withKey(pi: string[], at: number, key: Point): string[] {
  pi[at] = b32(key[0]);
  pi[at + 1] = b32(key[1]);
  return pi;
}

const nullifier = (seed: number, k = 0) => b32(BigInt(seed * 8 + k + 1));

async function root(ctx: Pool): Promise<string> {
  return ctx.darkPool.getCurrentRoot();
}

const SPEND_PATHS = (): Path[] => {
  const withdrawLike = (name: string, fn: "withdraw"): Path => ({
    name,
    ck: 3,
    build: async (ctx, key, seed) => {
      const pi = withKey(base(17, seed), 3, key);
      pi[0] = b32(1n);
      pi[1] = ethers.zeroPadValue(ctx.user.address, 32);
      // The recipient is an EOA, so the pool requires a zero intent hash.
      pi[2] = b32(0n);
      pi[5] = nullifier(seed);
      pi[6] = await root(ctx);
      pi[7] = ethers.zeroPadValue(await ctx.token.getAddress(), 32);
      return pi;
    },
    submit: (ctx, pi) => ctx.darkPool[fn]("0x", pi),
  });
  const twoOut = (
    name: string,
    fn: "privateTransfer" | "split",
    length: number,
  ): Path => ({
    name,
    ck: 0,
    build: async (ctx, key, seed) => {
      const pi = withKey(base(length, seed), 0, key);
      pi[2] = nullifier(seed);
      pi[3] = await root(ctx);
      return pi;
    },
    submit: (ctx, pi) => ctx.darkPool[fn]("0x", pi),
  });
  const joinLike = (name: string, fn: "join"): Path => ({
    name,
    ck: 0,
    build: async (ctx, key, seed) => {
      const pi = withKey(base(14, seed), 0, key);
      pi[2] = nullifier(seed, 0);
      pi[3] = nullifier(seed, 1);
      pi[4] = await root(ctx);
      return pi;
    },
    submit: (ctx, pi) => ctx.darkPool[fn]("0x", pi),
  });
  return [
    {
      name: "deposit",
      ck: 0,
      build: async (ctx, key, seed) => {
        const pi = withKey(base(13, seed), 0, key);
        pi[4] = b32(1n);
        pi[5] = ethers.zeroPadValue(await ctx.token.getAddress(), 32);
        return pi;
      },
      submit: (ctx, pi) => ctx.darkPool.deposit("0x", pi),
    },
    withdrawLike("withdraw", "withdraw"),
    twoOut("privateTransfer", "privateTransfer", 24),
    twoOut("split", "split", 22),
    joinLike("join", "join"),
    {
      name: "publicClaim",
      ck: 1,
      build: async (ctx, key, seed) => {
        const receipt = await (
          await ctx.darkPool.publicTransfer(
            MEMO_OWNER[0],
            MEMO_OWNER[1],
            await ctx.token.getAddress(),
            1n,
            0,
            BigInt(seed),
          )
        ).wait();
        const memoId = (
          receipt!.logs.find(
            (l) => (l as EventLog).fragment?.name === "NewPublicMemo",
          ) as EventLog
        ).args.memoId as string;
        const pi = withKey(base(13, seed), 1, key);
        pi[0] = memoId;
        pi[3] = b32(BigInt(await time.latest()));
        return pi;
      },
      submit: (ctx, pi) => ctx.darkPool.publicClaim("0x", pi),
    },
    {
      name: "settle",
      ck: 0,
      build: async (ctx, key, seed) => {
        const pi = withKey(base(42, seed), 0, key);
        pi[2] = b32(BigInt(await time.latest()));
        pi[3] = nullifier(seed, 0);
        pi[4] = nullifier(seed, 1);
        pi[5] = await root(ctx);
        return pi;
      },
      submit: (ctx, pi) => ctx.controller.settle("0x", pi),
    },
  ];
};

describe("Entry and exit vs the compliance key: every path, every key state", function () {
  const paths = SPEND_PATHS();

  it("covers every DarkPool entry and exit that carries a proof", function () {
    const proofEntrypoints = [
      "deposit",
      "withdraw",
      "privateTransfer",
      "split",
      "join",
      "publicClaim",
      "settle",
    ];
    expect(paths.map((p) => p.name)).to.deep.equal(proofEntrypoints);
    const artifact = JSON.parse(
      readFileSync(
        join(__dirname, "../../artifacts/contracts/DarkPool.sol/DarkPool.json"),
        "utf8",
      ),
    ) as { abi: InterfaceAbi };
    const abi = new Interface(artifact.abi);
    const takesProof = abi.fragments
      .filter(
        (f): f is FunctionFragment =>
          f.type === "function" &&
          (f as FunctionFragment).inputs.length === 2 &&
          (f as FunctionFragment).inputs[0].type === "bytes" &&
          (f as FunctionFragment).inputs[1].type === "bytes32[]",
      )
      .map((f) => f.name)
      .sort();
    expect(takesProof).to.deep.equal([...proofEntrypoints].sort());
  });

  for (const path of paths) {
    describe(path.name, function () {
      it("accepts the current key", async function () {
        const ctx = await loadFixture(matrixFixture);
        await path.submit(ctx, await path.build(ctx, COMPLIANCE_PK, 1));
      });

      it("rejects a key that was never registered with the exact stale-key error", async function () {
        const ctx = await loadFixture(matrixFixture);
        const [, , version] = await ctx.darkPool.complianceKey();
        await expect(
          path.submit(ctx, await path.build(ctx, NEVER_REGISTERED, 2)),
        )
          .to.be.revertedWithCustomError(ctx.darkPool, "ComplianceKeyStale")
          .withArgs(version, COMPLIANCE_PK[0], COMPLIANCE_PK[1]);
      });

      it("rejects every one-coordinate twin of the current key with the exact stale-key error", async function () {
        const ctx = await loadFixture(matrixFixture);
        const [, , version] = await ctx.darkPool.complianceKey();
        let seed = 10;
        for (const [twin, key] of KEY_TWINS) {
          await expect(
            path.submit(ctx, await path.build(ctx, key, seed++)),
            twin,
          )
            .to.be.revertedWithCustomError(ctx.darkPool, "ComplianceKeyStale")
            .withArgs(version, COMPLIANCE_PK[0], COMPLIANCE_PK[1]);
        }
      });

      it("after a rotation takes the old key until the overlap ends, then rejects it, and accepts the new one", async function () {
        const ctx = await loadFixture(matrixFixture);
        await ctx.darkPool
          .connect(ctx.upgrader)
          .rotateComplianceKey(ROTATED[0], ROTATED[1]);
        const [, , version] = await ctx.darkPool.complianceKey();
        await path.submit(ctx, await path.build(ctx, COMPLIANCE_PK, 5));
        await time.increase(await ctx.darkPool.COMPLIANCE_KEY_OVERLAP());
        await expect(path.submit(ctx, await path.build(ctx, COMPLIANCE_PK, 3)))
          .to.be.revertedWithCustomError(ctx.darkPool, "ComplianceKeyStale")
          .withArgs(version, ROTATED[0], ROTATED[1]);
        await path.submit(ctx, await path.build(ctx, ROTATED, 4));
      });
    });
  }

  it("publicTransfer carries no key: it stays open across a rotation and the claim enforces the key", async function () {
    const ctx = await loadFixture(matrixFixture);
    await ctx.darkPool
      .connect(ctx.upgrader)
      .rotateComplianceKey(ROTATED[0], ROTATED[1]);
    await expect(
      ctx.darkPool.publicTransfer(
        MEMO_OWNER[0],
        MEMO_OWNER[1],
        await ctx.token.getAddress(),
        1n,
        0,
        99n,
      ),
    ).to.emit(ctx.darkPool, "NewPublicMemo");
  });

  it("settle also requires a registered, active module", async function () {
    const ctx = await loadFixture(matrixFixture);
    const settle = paths.find((p) => p.name === "settle")!;
    const stranger = await deployController(ctx.darkPool);
    const pi = await settle.build(ctx, COMPLIANCE_PK, 5);
    await expect(stranger.settle("0x", pi))
      .to.be.revertedWithCustomError(ctx.darkPool, "UnknownModule")
      .withArgs(await stranger.getAddress());
    await ctx.darkPool
      .connect(ctx.pauser)
      .disableModule(await ctx.controller.getAddress());
    await expect(ctx.controller.settle("0x", pi))
      .to.be.revertedWithCustomError(ctx.darkPool, "ModuleNotActive")
      .withArgs(await ctx.controller.getAddress());
  });
});
