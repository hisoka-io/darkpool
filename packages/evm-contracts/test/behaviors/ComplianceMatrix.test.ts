import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import { FunctionFragment, Interface, InterfaceAbi } from "ethers";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { COMPLIANCE_PK } from "../helpers/fixtures";
import {
  completionActionParams,
  postingActionParams,
} from "@hisoka/wallets/note";
import {
  deployController,
  deployStubbedPool,
  NO_BOUND,
} from "../helpers/settlementFixtures";
import {
  CIRCUIT,
  CIRCUIT_POSTING,
  OPEN_CONTEXT,
  boundParamsHash,
  freshWord,
  assetId,
  b32,
  currentSpendWords,
  depositStatement,
  feeActionParams,
  feeIntentHash,
  moduleStatement,
  spendStatement,
  type ModuleLayout,
  type SpendWords,
} from "../helpers/statement";
import type { ActionBatcher } from "../../typechain-types";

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
  /** Builds a statement whose compliance words are `key`, ready for `submit`. */
  build: (ctx: Pool, key: Point) => Promise<string[]>;
  submit: (ctx: Pool, pi: string[]) => Promise<unknown>;
}

const MODULE: ModuleLayout = { k: 2, m: 4, e: 0 };
const PAYMENT_ID = ethers.id("compliance matrix fee");

async function matrixFixture() {
  const pool = await deployStubbedPool();
  const token = await pool.token.getAddress();
  await pool.darkPool.deposit(
    "0x",
    await depositStatement(pool.darkPool, token, 10n ** 18n),
    OPEN_CONTEXT,
  );
  await pool.darkPool.checkpoint();
  const controller = await deployController(pool.darkPool);
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await controller.getAddress(),
      await pool.stub.getAddress(),
      MODULE.k,
      MODULE.m,
      MODULE.e,
      NO_BOUND,
      NO_BOUND,
    );
  const batcher = (await (
    await ethers.getContractFactory("ActionBatcher")
  ).deploy()) as unknown as ActionBatcher;
  const recipient = await (
    await ethers.getContractFactory("AcceptingRecipient")
  ).deploy();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const adaptor = await (
    await ethers.getContractFactory("ScriptedAdaptor")
  ).deploy();
  return {
    ...pool,
    adaptor: await adaptor.getAddress(),
    chainId,
    controller,
    batcher,
    recipient: await recipient.getAddress(),
    tokenAddress: token,
    asset: assetId(token, chainId),
  };
}

async function words(ctx: Pool, key: Point): Promise<SpendWords> {
  const w = await currentSpendWords(ctx.darkPool, ctx.keystore);
  w.compliance = key;
  return w;
}

/** The adaptor sends the one token it was paid straight back, completing the spend's single core. */
function adaptorReturn(ctx: Pool): string {
  return ethers.AbiCoder.defaultAbiCoder().encode(
    ["address[]", "uint256[]", "bytes", "bytes4"],
    [
      [ctx.tokenAddress],
      [1n],
      "0x",
      ethers.id("onAdaptorSpend(address,uint256,bytes)").slice(0, 10),
    ],
  );
}

function withdrawWords(ctx: Pool, intent: string = ethers.ZeroHash) {
  return {
    recipient: ctx.user.address,
    value: 1n,
    asset: ctx.asset,
    intent,
  };
}

const SPEND_PATHS = (): Path[] => [
  {
    name: "deposit",
    build: async (ctx, key) => {
      const pi = await depositStatement(
        ctx.darkPool,
        await ctx.token.getAddress(),
        1n,
      );
      pi[1] = b32(key[0]);
      pi[2] = b32(key[1]);
      return pi;
    },
    submit: (ctx, pi) => ctx.darkPool.deposit("0x", pi, OPEN_CONTEXT),
  },
  {
    name: "withdraw",
    build: async (ctx, key) =>
      spendStatement(
        CIRCUIT.WITHDRAW,
        await words(ctx, key),
        withdrawWords(ctx),
      ),
    submit: (ctx, pi) =>
      ctx.darkPool.withdraw("0x", pi, OPEN_CONTEXT, ethers.ZeroHash),
  },
  {
    // A fee withdraw paired with a split under the pool's current key, both in one transaction, so the key under test
    // is the fee's own.
    name: "withdrawFee",
    build: async (ctx, key) => {
      const split = spendStatement(
        CIRCUIT.SPLIT,
        await currentSpendWords(ctx.darkPool, ctx.keystore),
      );
      const intent = feeIntentHash(
        BigInt(split[0]),
        BigInt(split[6]),
        PAYMENT_ID,
      );
      const w = await words(ctx, key);
      w.actionParams = feeActionParams(ctx.recipient, intent);
      const fee = spendStatement(CIRCUIT.WITHDRAW, w, {
        recipient: ctx.recipient,
        value: 1n,
        asset: ctx.asset,
        intent,
      });
      return [...split, ...fee];
    },
    submit: async (ctx, both) => {
      const poolAddr = await ctx.darkPool.getAddress();
      const pool = ctx.darkPool.interface;
      return ctx.batcher.run(
        [poolAddr, poolAddr],
        [
          pool.encodeFunctionData("split", [
            "0x",
            both.slice(0, 22),
            OPEN_CONTEXT,
          ]),
          pool.encodeFunctionData("withdrawFee", [
            "0x",
            both.slice(22),
            OPEN_CONTEXT,
            PAYMENT_ID,
          ]),
        ],
      );
    },
  },
  {
    name: "privateTransfer",
    build: async (ctx, key) =>
      spendStatement(CIRCUIT.TRANSFER, await words(ctx, key)),
    submit: (ctx, pi) => ctx.darkPool.privateTransfer("0x", pi, OPEN_CONTEXT),
  },
  {
    name: "split",
    build: async (ctx, key) =>
      spendStatement(CIRCUIT.SPLIT, await words(ctx, key)),
    submit: (ctx, pi) => ctx.darkPool.split("0x", pi, OPEN_CONTEXT),
  },
  {
    name: "join",
    build: async (ctx, key) =>
      spendStatement(CIRCUIT.JOIN, await words(ctx, key)),
    submit: (ctx, pi) => ctx.darkPool.join("0x", pi, OPEN_CONTEXT),
  },
  {
    // The withdraw statement and its one posting both carry `key`; the posting is checked first.
    name: "withdrawToAdaptor",
    build: async (ctx, key) => {
      const core = freshWord();
      const w = await words(ctx, key);
      w.actionParams = completionActionParams(
        ctx.adaptor,
        ethers.keccak256(adaptorReturn(ctx)),
        [{ core, assetId: ctx.asset, minValue: 1n }],
        ethers.ZeroAddress,
        0n,
      );
      const spend = spendStatement(CIRCUIT.WITHDRAW, w, {
        recipient: ctx.adaptor,
        value: 1n,
        asset: ctx.asset,
        intent: ethers.ZeroHash,
      });
      const posting = Array.from({ length: 10 }, () => b32(freshWord()));
      posting[0] = b32(
        boundParamsHash({
          chainId: ctx.chainId,
          pool: await ctx.darkPool.getAddress(),
          circuitId: CIRCUIT_POSTING,
          ctx: OPEN_CONTEXT,
          actionParams: postingActionParams(
            core,
            ctx.asset,
            1n,
            ethers.ZeroAddress,
            0n,
          ),
        }),
      );
      posting[1] = b32(key[0]);
      posting[2] = b32(key[1]);
      posting[3] = b32(core);
      return [...spend, ...posting];
    },
    submit: (ctx, both) =>
      ctx.darkPool.withdrawToAdaptor(
        "0x",
        both.slice(0, 18),
        OPEN_CONTEXT,
        {
          data: adaptorReturn(ctx),
          cores: [{ core: BigInt(both[21]), assetId: ctx.asset, minValue: 1n }],
          refund: ethers.ZeroAddress,
          expiry: 0n,
        },
        [{ proof: "0x", publicInputs: both.slice(18), ctx: OPEN_CONTEXT }],
      ),
  },
  {
    name: "settle",
    build: async (ctx, key) => moduleStatement(MODULE, await words(ctx, key)),
    submit: (ctx, pi) => ctx.controller.settle("0x", pi),
  },
];

describe("Entry and exit vs the compliance key: every path, every key state", function () {
  const paths = SPEND_PATHS();

  it("covers every DarkPool entry and exit that carries a proof", function () {
    const proofEntrypoints = [
      "deposit",
      "withdraw",
      "withdrawFee",
      "privateTransfer",
      "split",
      "join",
      "withdrawToAdaptor",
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
          (f as FunctionFragment).inputs.length >= 2 &&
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
        await path.submit(ctx, await path.build(ctx, COMPLIANCE_PK));
      });

      it("rejects a key that was never registered with the exact stale-key error", async function () {
        const ctx = await loadFixture(matrixFixture);
        const [, , version] = await ctx.darkPool.complianceKey();
        await expect(path.submit(ctx, await path.build(ctx, NEVER_REGISTERED)))
          .to.be.revertedWithCustomError(ctx.darkPool, "ComplianceKeyStale")
          .withArgs(version, COMPLIANCE_PK[0], COMPLIANCE_PK[1]);
      });

      it("rejects every one-coordinate twin of the current key with the exact stale-key error", async function () {
        const ctx = await loadFixture(matrixFixture);
        const [, , version] = await ctx.darkPool.complianceKey();
        for (const [twin, key] of KEY_TWINS) {
          await expect(path.submit(ctx, await path.build(ctx, key)), twin)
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
        await path.submit(ctx, await path.build(ctx, COMPLIANCE_PK));
        await time.increase(await ctx.darkPool.COMPLIANCE_KEY_OVERLAP());
        await expect(path.submit(ctx, await path.build(ctx, COMPLIANCE_PK)))
          .to.be.revertedWithCustomError(ctx.darkPool, "ComplianceKeyStale")
          .withArgs(version, ROTATED[0], ROTATED[1]);
        await path.submit(ctx, await path.build(ctx, ROTATED));
      });
    });
  }

  it("settle also requires a registered, active module", async function () {
    const ctx = await loadFixture(matrixFixture);
    const settle = paths.find((p) => p.name === "settle")!;
    const stranger = await deployController(ctx.darkPool);
    const pi = await settle.build(ctx, COMPLIANCE_PK);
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
