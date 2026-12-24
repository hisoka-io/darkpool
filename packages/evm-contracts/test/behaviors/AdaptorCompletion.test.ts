import { expect } from "chai";
import { ethers } from "hardhat";
import type { InterfaceAbi } from "ethers";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import {
  NoteDecryptError,
  completionActionParams,
  ecdhX,
  fixedBase,
  leafOf,
  openNote,
  pointFromX,
  postingActionParams,
  type CoreBound,
} from "@hisoka/wallets/note";
import type {
  DarkPool,
  MockERC20,
  MockTwoAddressERC20,
  ScriptedAdaptor,
} from "../../typechain-types";
import { readPoolHistory } from "@hisoka/wallets/state";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import {
  COMPLIANCE_SECRET,
  completions,
  partialNote,
  type Partial,
} from "../helpers/partialNotes";
import { SwapType, encodePath, encodeUniswapCall } from "@hisoka/adaptors";
import UniswapV3Factory from "@uniswap/v3-core/artifacts/contracts/UniswapV3Factory.sol/UniswapV3Factory.json";
import UniswapV3Pool from "@uniswap/v3-core/artifacts/contracts/UniswapV3Pool.sol/UniswapV3Pool.json";
import NonfungiblePositionManager from "@uniswap/v3-periphery/artifacts/contracts/NonfungiblePositionManager.sol/NonfungiblePositionManager.json";
import SwapRouter from "@uniswap/v3-periphery/artifacts/contracts/SwapRouter.sol/SwapRouter.json";
import {
  CIRCUIT,
  CIRCUIT_POSTING,
  OPEN_CONTEXT,
  assetId,
  b32,
  boundParamsHash,
  currentSpendWords,
  depositStatement,
  freshWord,
  spendStatement,
} from "../helpers/statement";
import {
  ENTRY_MODE,
  installEntryPolicy,
  poolGuards,
  unlimitedOutflow,
} from "../helpers/poolGuards";

const ANSWER = ethers.id("onAdaptorSpend(address,uint256,bytes)").slice(0, 10);
const abi = ethers.AbiCoder.defaultAbiCoder();
const TWO_POW_128 = 1n << 128n;
// CircuitIds.sol CIRCUIT_RULE_WITHDRAW: the withdraw family's rule id.
const RULE_WITHDRAW = 9;

function adaptorData(
  tokens: string[],
  amounts: bigint[],
  reentry = "0x",
  answer = ANSWER,
): string {
  return abi.encode(
    ["address[]", "uint256[]", "bytes", "bytes4"],
    [tokens, amounts, reentry, answer],
  );
}

interface Spend {
  pi: string[];
  completion: {
    data: string;
    cores: CoreBound[];
    refund: string;
    expiry: bigint;
  };
  postings: {
    proof: string;
    publicInputs: string[];
    ctx: typeof OPEN_CONTEXT;
  }[];
}

async function fixture() {
  const f = await deployStubbedPool();
  const pool = await f.darkPool.getAddress();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  await f.darkPool.deposit(
    "0x",
    await depositStatement(f.darkPool, await f.token.getAddress(), 10_000n),
    OPEN_CONTEXT,
  );
  const tokenOut = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Out", "OUT", 18)) as unknown as MockERC20;
  const adaptor = (await (
    await ethers.getContractFactory("ScriptedAdaptor")
  ).deploy()) as unknown as ScriptedAdaptor;
  const adaptorAddr = await adaptor.getAddress();
  await tokenOut.mint(adaptorAddr, 10n ** 40n);
  await f.token.mint(adaptorAddr, 10n ** 24n);

  /** A withdraw of `value` to `target` completing `cores`, with one posting per core (or `postings` as given). */
  async function spend(args: {
    value: bigint;
    data: string;
    cores: { partial: Partial; asset: string; minValue: bigint }[];
    target?: string;
    refund?: string;
    expiry?: bigint;
    proven?: CoreBound[];
  }): Promise<Spend> {
    const target = args.target ?? adaptorAddr;
    const refund = args.refund ?? ethers.ZeroAddress;
    const expiry = args.expiry ?? 0n;
    const cores: CoreBound[] = args.cores.map((c) => ({
      core: c.partial.core,
      assetId: assetId(c.asset, chainId),
      minValue: c.minValue,
    }));
    const w = await currentSpendWords(f.darkPool, f.keystore);
    w.actionParams = completionActionParams(
      target,
      ethers.keccak256(args.data),
      args.proven ?? cores,
      refund,
      expiry,
    );
    const pi = spendStatement(CIRCUIT.WITHDRAW, w, {
      recipient: target,
      value: args.value,
      asset: assetId(await f.token.getAddress(), chainId),
      intent: ethers.ZeroHash,
    });
    const postings = args.cores.map((c, k) => ({
      proof: "0x",
      publicInputs: [
        b32(
          boundParamsHash({
            chainId,
            pool,
            circuitId: CIRCUIT_POSTING,
            ctx: OPEN_CONTEXT,
            actionParams: postingActionParams(
              cores[k].core,
              cores[k].assetId,
              cores[k].minValue,
              refund,
              expiry,
            ),
          }),
        ),
        b32(w.compliance[0]),
        b32(w.compliance[1]),
        b32(c.partial.core),
        b32(c.partial.ephX),
        ...c.partial.ciphertext.map(b32),
      ],
      ctx: OPEN_CONTEXT,
    }));
    return {
      pi,
      completion: { data: args.data, cores, refund, expiry },
      postings,
    };
  }

  const send = (s: Spend, pool_: DarkPool = f.darkPool) =>
    pool_.withdrawToAdaptor("0x", s.pi, OPEN_CONTEXT, s.completion, s.postings);

  const router = await (
    await ethers.getContractFactory("MockSwapRouter")
  ).deploy();
  await tokenOut.mint(await router.getAddress(), 10n ** 24n);
  const uniswap = await (
    await ethers.getContractFactory("UniswapAdaptor")
  ).deploy(pool, await router.getAddress());

  return {
    ...f,
    pool,
    chainId,
    tokenOut,
    adaptor,
    adaptorAddr,
    uniswap,
    uniswapAddr: await uniswap.getAddress(),
    spend,
    send,
  };
}

/** The fixture's pool under an allowlist of its two tokens, which a spend of more than one core needs. */
async function listedFixture() {
  const f = await fixture();
  await installEntryPolicy(f.darkPool, f.upgrader, [
    await f.token.getAddress(),
    await f.tokenOut.getAddress(),
  ]);
  return f;
}

describe("DarkPool: adaptor spend with same-transaction completion", function () {
  it("completes a core with the adaptor's return, and the note opens from event data plus c alone", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const partial = await partialNote(freshWord());
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [777n]),
      cores: [{ partial, asset: outAddr, minValue: 700n }],
    });
    const poolOutBefore = await f.tokenOut.balanceOf(f.pool);
    const receipt = (await (await f.send(s)).wait())!;

    expect(await f.adaptor.lastValue()).to.equal(300n);
    expect(await f.tokenOut.balanceOf(f.pool)).to.equal(poolOutBefore + 777n);
    const [done] = completions(f.darkPool, receipt);
    expect(done.core).to.equal(partial.core);
    const outId = assetId(outAddr, f.chainId);
    expect(done.leaf).to.equal(await leafOf(partial.core, outId, 777n));

    const c = await fixedBase(COMPLIANCE_SECRET);
    const cek = await ecdhX(COMPLIANCE_SECRET, await pointFromX(done.ephX));
    const opened = await openNote(cek, c.x, {
      ciphertext: done.ct,
      leaf: done.leaf,
      core: done.core,
    });
    expect(opened.seed).to.equal("core");
    expect(opened.note.value).to.equal(777n);
    expect(opened.note.assetId).to.equal(outId);
    expect(opened.note.owner).to.equal(partial.note.owner);

    // Without the core the event carries, the note does not open: the core is what the completion must publish.
    const withoutCore = await openNote(cek, c.x, {
      ciphertext: done.ct,
      leaf: done.leaf,
    }).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(withoutCore).to.be.instanceOf(NoteDecryptError);
  });

  it("completes two cores of two assets: the swap output and the unspent input", async function () {
    const f = await loadFixture(listedFixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    const a = await partialNote(freshWord());
    const b = await partialNote(freshWord());
    const s = await f.spend({
      value: 500n,
      data: adaptorData([outAddr, inAddr], [400n, 120n]),
      cores: [
        { partial: a, asset: outAddr, minValue: 1n },
        { partial: b, asset: inAddr, minValue: 0n },
      ],
    });
    const done = completions(f.darkPool, (await (await f.send(s)).wait())!);
    expect(done.map((d) => d.core)).to.deep.equal([a.core, b.core]);
    expect(done[1].leaf).to.equal(
      await leafOf(b.core, assetId(inAddr, f.chainId), 120n),
    );
  });

  it("counts only what the pool's balance gained: pool balance moves by return minus payout", async function () {
    const f = await loadFixture(fixture);
    const inAddr = await f.token.getAddress();
    const partial = await partialNote(freshWord());
    const s = await f.spend({
      value: 1_000n,
      data: adaptorData([inAddr], [990n]),
      cores: [{ partial, asset: inAddr, minValue: 990n }],
    });
    const before = await f.token.balanceOf(f.pool);
    const [done] = completions(f.darkPool, (await (await f.send(s)).wait())!);
    expect(await f.token.balanceOf(f.pool)).to.equal(before - 10n);
    expect(done.leaf).to.equal(
      await leafOf(partial.core, assetId(inAddr, f.chainId), 990n),
    );
  });

  it("a core whose least value is zero and whose asset gained nothing completes no leaf", async function () {
    const f = await loadFixture(listedFixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    const s = await f.spend({
      value: 50n,
      data: adaptorData([outAddr], [50n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 50n,
        },
        {
          partial: await partialNote(freshWord()),
          asset: inAddr,
          minValue: 0n,
        },
      ],
    });
    const done = completions(f.darkPool, (await (await f.send(s)).wait())!);
    expect(done.length).to.equal(1);
  });

  it("refuses a return below a core's minimum", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const partial = await partialNote(freshWord());
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [699n]),
      cores: [{ partial, asset: outAddr, minValue: 700n }],
    });
    await expect(f.send(s))
      .to.be.revertedWithCustomError(f.darkPool, "CompletionBelowMinimum")
      .withArgs(b32(partial.core), 699n, 700n);
  });

  it("refuses a return in an asset the core is not bound to", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    const s = await f.spend({
      value: 300n,
      data: adaptorData([inAddr], [300n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    await expect(f.send(s)).to.be.revertedWithCustomError(
      f.darkPool,
      "CompletionBelowMinimum",
    );
  });

  it("refuses a completion whose core terms differ from what the proof bound", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    const partial = await partialNote(freshWord());
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [300n]),
      cores: [{ partial, asset: outAddr, minValue: 1n }],
      proven: [
        {
          core: partial.core,
          assetId: assetId(inAddr, f.chainId),
          minValue: 1n,
        },
      ],
    });
    await expect(f.send(s)).to.be.revertedWithCustomError(
      f.darkPool,
      "BoundParamsMismatch",
    );
  });

  it("refuses call data other than what the proof bound", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [300n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    s.completion.data = adaptorData([outAddr], [301n]);
    await expect(f.send(s)).to.be.revertedWithCustomError(
      f.darkPool,
      "BoundParamsMismatch",
    );
  });

  it("refuses an unproven core: a posting for another core, or a posting the verifier rejects", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [300n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    const other = { ...s, postings: [{ ...s.postings[0] }] };
    other.postings[0].publicInputs = [...s.postings[0].publicInputs];
    other.postings[0].publicInputs[3] = b32(freshWord());
    await expect(f.send(other)).to.be.revertedWithCustomError(
      f.darkPool,
      "PostingCoreMismatch",
    );

    const falseVerifier = await (
      await ethers.getContractFactory("FalseVerifier")
    ).deploy();
    await f.darkPool
      .connect(f.upgrader)
      .setVerifier(CIRCUIT_POSTING, await falseVerifier.getAddress());
    await expect(f.send(s)).to.be.revertedWithCustomError(
      f.darkPool,
      "InvalidProof",
    );
  });

  it("refuses a posting count other than one per core", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [300n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    s.postings = [];
    await expect(f.send(s))
      .to.be.revertedWithCustomError(f.darkPool, "PostingCountMismatch")
      .withArgs(1n, 0n);
  });

  it("refuses two cores of one asset, whose gain would count twice", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const s = await f.spend({
      value: 300n,
      data: adaptorData([outAddr], [600n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 300n,
        },
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 300n,
        },
      ],
    });
    await expect(f.send(s)).to.be.revertedWithCustomError(
      f.darkPool,
      "CompletionAssetRepeated",
    );
  });

  it("refuses a value of 2^128 or more", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const s = await f.spend({
      value: 1n,
      data: adaptorData([outAddr], [TWO_POW_128]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    const noteLib = await ethers.getContractFactory("NoteLibHarness");
    await expect(f.send(s)).to.be.revertedWithCustomError(
      noteLib,
      "NoteValueOutOfRange",
    );
  });

  it("refuses a refund address, a lapsed expiry, a target without code and a wrong answer", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const core = () => [
      { partial: null as unknown as Partial, asset: outAddr, minValue: 1n },
    ];
    const one = async () => {
      const c = core();
      c[0].partial = await partialNote(freshWord());
      return c;
    };
    const data = adaptorData([outAddr], [300n]);
    await expect(
      f.send(
        await f.spend({
          value: 1n,
          data,
          cores: await one(),
          refund: f.admin.address,
        }),
      ),
    ).to.be.revertedWithCustomError(f.darkPool, "CompletionRefundSet");

    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    const noteLib = await ethers.getContractFactory("NoteLibHarness");
    await expect(
      f.send(
        await f.spend({ value: 1n, data, cores: await one(), expiry: now }),
      ),
    ).to.be.revertedWithCustomError(noteLib, "BoundParamsExpired");

    await expect(
      f.send(
        await f.spend({
          value: 1n,
          data,
          cores: await one(),
          target: f.admin.address,
        }),
      ),
    ).to.be.revertedWithCustomError(f.darkPool, "AdaptorHasNoCode");

    const wrong = adaptorData([outAddr], [300n], "0x", "0x12345678");
    await expect(
      f.send(await f.spend({ value: 1n, data: wrong, cores: await one() })),
    ).to.be.revertedWithCustomError(f.darkPool, "AdaptorRejectedSpend");
  });

  it("holds the reentrancy lock across the window: no deposit, nested spend or checkpoint from the adaptor", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const depositCall = f.darkPool.interface.encodeFunctionData("deposit", [
      "0x",
      await depositStatement(f.darkPool, await f.token.getAddress(), 1n),
      OPEN_CONTEXT,
    ]);
    const inner = await f.spend({
      value: 1n,
      data: adaptorData([outAddr], [1n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    const nestedCall = f.darkPool.interface.encodeFunctionData(
      "withdrawToAdaptor",
      ["0x", inner.pi, OPEN_CONTEXT, inner.completion, inner.postings],
    );
    const checkpointCall =
      f.darkPool.interface.encodeFunctionData("checkpoint");
    for (const reentry of [depositCall, nestedCall, checkpointCall]) {
      const s = await f.spend({
        value: 1n,
        data: adaptorData([outAddr], [1n], reentry),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
        ],
      });
      await expect(f.send(s)).to.be.revertedWithCustomError(
        f.darkPool,
        "ReentrancyGuardReentrantCall",
      );
    }
  });

  it("opens no second window from the adaptor: no public payment, posting completion or refund inside it", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const partial = await partialNote(freshWord());
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    const terms = {
      core: partial.core,
      assetId: assetId(await f.token.getAddress(), f.chainId),
      minValue: 1n,
      refundTo: f.admin.address,
      expiry: now + 3600n,
    };
    const posting = { proof: "0x", publicInputs: [], ctx: OPEN_CONTEXT };
    const calls = [
      f.darkPool.interface.encodeFunctionData("payPosting", [terms, 5n]),
      f.darkPool.interface.encodeFunctionData("completePosting", [
        terms,
        5n,
        posting,
      ]),
      f.darkPool.interface.encodeFunctionData("refundPosting", [terms, 5n]),
    ];
    for (const reentry of calls) {
      const s = await f.spend({
        value: 1n,
        data: adaptorData([outAddr], [1n], reentry),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
        ],
      });
      await expect(f.send(s)).to.be.revertedWithCustomError(
        f.darkPool,
        "ReentrancyGuardReentrantCall",
      );
    }
  });

  it("stays solvent across adaptor spends, a re-entrant adaptor and public escrows: balance = live notes + open escrows", async function () {
    const f = await loadFixture(listedFixture);
    const inAddr = await f.token.getAddress();
    const outAddr = await f.tokenOut.getAddress();
    const live = new Map<string, bigint>([
      [inAddr, 10_000n],
      [outAddr, 0n],
    ]);
    let escrowed = 0n;
    const holds = async () => {
      expect(await f.token.balanceOf(f.pool)).to.equal(
        live.get(inAddr)! + escrowed,
      );
      expect(await f.tokenOut.balanceOf(f.pool)).to.equal(live.get(outAddr)!);
    };
    await holds();

    const payee = await partialNote(freshWord());
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    const terms = {
      core: payee.core,
      assetId: assetId(inAddr, f.chainId),
      minValue: 1n,
      refundTo: f.admin.address,
      expiry: now + 3600n,
    };
    await f.darkPool.payPosting(terms, 500n);
    escrowed += 500n;
    await holds();

    const refundCall = f.darkPool.interface.encodeFunctionData(
      "refundPosting",
      [terms, 500n],
    );
    const reentrant = await f.spend({
      value: 100n,
      data: adaptorData([outAddr], [90n], refundCall),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    await expect(f.send(reentrant)).to.be.revertedWithCustomError(
      f.darkPool,
      "ReentrancyGuardReentrantCall",
    );
    await holds();

    await f.send(
      await f.spend({
        value: 100n,
        data: adaptorData([outAddr, inAddr], [90n, 40n]),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
          {
            partial: await partialNote(freshWord()),
            asset: inAddr,
            minValue: 0n,
          },
        ],
      }),
    );
    live.set(inAddr, live.get(inAddr)! - 100n + 40n);
    live.set(outAddr, live.get(outAddr)! + 90n);
    await holds();

    const [cx, cy] = await f.darkPool.complianceKey();
    await f.darkPool.completePosting(terms, 500n, {
      proof: "0x",
      publicInputs: [
        b32(
          boundParamsHash({
            chainId: f.chainId,
            pool: f.pool,
            circuitId: CIRCUIT_POSTING,
            ctx: OPEN_CONTEXT,
            actionParams: postingActionParams(
              terms.core,
              terms.assetId,
              terms.minValue,
              terms.refundTo,
              terms.expiry,
            ),
          }),
        ),
        b32(cx),
        b32(cy),
        b32(payee.core),
        b32(payee.ephX),
        ...payee.ciphertext.map(b32),
      ],
      ctx: OPEN_CONTEXT,
    });
    escrowed -= 500n;
    live.set(inAddr, live.get(inAddr)! + 500n);
    await holds();
  });

  it("a wallet reads the pool's history through adaptor spends and public payments from its logs", async function () {
    const f = await loadFixture(listedFixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    await f.send(
      await f.spend({
        value: 100n,
        data: adaptorData([outAddr, inAddr], [90n, 40n]),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
          {
            partial: await partialNote(freshWord()),
            asset: inAddr,
            minValue: 0n,
          },
        ],
      }),
    );
    const payee = await partialNote(freshWord());
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    const terms = {
      core: payee.core,
      assetId: assetId(inAddr, f.chainId),
      minValue: 1n,
      refundTo: f.admin.address,
      expiry: now + 3600n,
    };
    await f.darkPool.payPosting(terms, 500n);
    const [cx, cy] = await f.darkPool.complianceKey();
    await f.darkPool.completePosting(terms, 500n, {
      proof: "0x",
      publicInputs: [
        b32(
          boundParamsHash({
            chainId: f.chainId,
            pool: f.pool,
            circuitId: CIRCUIT_POSTING,
            ctx: OPEN_CONTEXT,
            actionParams: postingActionParams(
              terms.core,
              terms.assetId,
              terms.minValue,
              terms.refundTo,
              terms.expiry,
            ),
          }),
        ),
        b32(cx),
        b32(cy),
        b32(payee.core),
        b32(payee.ephX),
        ...payee.ciphertext.map(b32),
      ],
      ctx: OPEN_CONTEXT,
    });
    const toBlock = await ethers.provider.getBlockNumber();
    const history = await readPoolHistory(ethers.provider, {
      chainId: f.chainId,
      pool: f.pool,
      keystore: await f.keystore.getAddress(),
      fromBlock: 0,
      keystoreFromBlock: 0,
      toBlock,
      keystoreRoot: BigInt(await f.keystore.currentRoot()),
      maxBlockSpan: 1_000,
    });
    expect(history.actions.map((a) => a.circuit)).to.deep.equal([
      "deposit",
      "posting",
      "posting",
      "adaptor",
      "publicPayment",
    ]);
    const paid = history.actions[history.actions.length - 1].outputs[0];
    expect(paid.kind).to.equal("completed");
    expect(paid.kind === "completed" && paid.core).to.equal(payee.core);
    expect(paid.leaf).to.equal(await leafOf(payee.core, terms.assetId, 500n));
  });

  it("completes a fee-on-transfer return at what arrived: below the minimum the whole spend reverts and the note stays unspent", async function () {
    const f = await loadFixture(fixture);
    const fot = await (
      await ethers.getContractFactory("MockFeeOnTransferERC20")
    ).deploy("FeeToken", "FEE", 18, 100);
    const fotAddr = await fot.getAddress();
    await fot.mint(f.adaptorAddr, 10_000n);
    const short = await partialNote(freshWord());
    const refused = await f.spend({
      value: 100n,
      data: adaptorData([fotAddr], [1_000n]),
      cores: [{ partial: short, asset: fotAddr, minValue: 1_000n }],
    });
    await expect(f.send(refused))
      .to.be.revertedWithCustomError(f.darkPool, "CompletionBelowMinimum")
      .withArgs(b32(short.core), 990n, 1_000n);
    expect(await f.darkPool.isNullifierSpent(refused.pi[8])).to.equal(false);
    expect(await fot.balanceOf(f.pool)).to.equal(0n);

    const partial = await partialNote(freshWord());
    const s = await f.spend({
      value: 100n,
      data: adaptorData([fotAddr], [1_000n]),
      cores: [{ partial, asset: fotAddr, minValue: 990n }],
    });
    const [done] = completions(f.darkPool, (await (await f.send(s)).wait())!);
    expect(done.leaf).to.equal(
      await leafOf(partial.core, assetId(fotAddr, f.chainId), 990n),
    );
    expect(await fot.balanceOf(f.pool)).to.equal(990n);
  });

  it("refuses a token that reports 2^128 more than it sent", async function () {
    const f = await loadFixture(fixture);
    const inflating = await (
      await ethers.getContractFactory("MockInflatingERC20")
    ).deploy();
    const infAddr = await inflating.getAddress();
    await inflating.mint(f.adaptorAddr, 1000n);
    await inflating.arm(f.pool, TWO_POW_128);
    const s = await f.spend({
      value: 1n,
      data: adaptorData([infAddr], [5n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: infAddr,
          minValue: 1n,
        },
      ],
    });
    const noteLib = await ethers.getContractFactory("NoteLibHarness");
    await expect(f.send(s))
      .to.be.revertedWithCustomError(noteLib, "NoteValueOutOfRange")
      .withArgs(TWO_POW_128 + 5n);
  });

  it("runs under a soft pause, metered as an exit, and stops under a hard pause", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const mk = async () =>
      f.spend({
        value: 10n,
        data: adaptorData([outAddr], [10n]),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
        ],
      });
    await f.darkPool.connect(f.pauser).pause();
    const inAddr = await f.token.getAddress();
    const room = await poolGuards(f.darkPool).hatchRemaining(inAddr);
    await f.send(await mk());
    expect(await poolGuards(f.darkPool).hatchRemaining(inAddr)).to.equal(
      room - 10n,
    );
    await f.darkPool.connect(f.hardPauser).hardPause();
    await expect(f.send(await mk())).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
  });

  it("runs a rule withdraw on its own slot, which its own suspension shuts while the plain withdraw stays open", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const data = adaptorData([outAddr], [10n]);
    const mk = async (circuitId: number) => {
      const s = await f.spend({
        value: 10n,
        data,
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
        ],
      });
      s.pi[0] = b32(
        boundParamsHash({
          chainId: f.chainId,
          pool: f.pool,
          circuitId,
          ctx: OPEN_CONTEXT,
          actionParams: completionActionParams(
            f.adaptorAddr,
            ethers.keccak256(data),
            s.completion.cores,
            s.completion.refund,
            s.completion.expiry,
          ),
        }),
      );
      return s;
    };
    const standIn = await (
      await ethers.getContractFactory("RegistryStandIn")
    ).deploy();
    await f.darkPool
      .connect(f.upgrader)
      .grantRole(
        ethers.id("VERIFIER_REGISTRY_ROLE"),
        await standIn.getAddress(),
      );
    await expect(f.send(await mk(RULE_WITHDRAW)))
      .to.be.revertedWithCustomError(f.darkPool, "VerifierUnset")
      .withArgs(RULE_WITHDRAW);
    await standIn.writeSlot(f.pool, RULE_WITHDRAW, await f.stub.getAddress());
    await f.send(await mk(RULE_WITHDRAW));

    await standIn.writeSlot(f.pool, RULE_WITHDRAW, ethers.ZeroAddress);
    const [, , , , , closureEndsAt, suspended] = await poolGuards(
      f.darkPool,
    ).exitState();
    expect(suspended).to.equal(1n << BigInt(RULE_WITHDRAW));
    await expect(f.send(await mk(RULE_WITHDRAW)))
      .to.be.revertedWithCustomError(f.darkPool, "ExitSuspended")
      .withArgs(RULE_WITHDRAW, closureEndsAt);
    await f.send(await mk(CIRCUIT.WITHDRAW));
  });

  it("puts a completion through the asset policy, which can refuse it", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const policy = await (
      await ethers.getContractFactory("RevertingAssetPolicy")
    ).deploy();
    await f.darkPool
      .connect(f.upgrader)
      .setAssetPolicy(await policy.getAddress());
    const s = await f.spend({
      value: 1n,
      data: adaptorData([outAddr], [5n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    await expect(f.send(s)).to.be.reverted;
  });

  it("caps a completion at the balance the pool ends at, counting the return once", async function () {
    const f = await loadFixture(fixture);
    const inAddr = await f.token.getAddress();
    expect(await f.token.balanceOf(f.pool)).to.equal(10_000n);
    const policy = await (
      await ethers.getContractFactory("AssetEntryPolicy")
    ).deploy(0, f.admin.address, f.user.address, 1);
    await policy.setCaps(inAddr, 10_000n, 10_000n);
    await unlimitedOutflow(f.darkPool, inAddr, f.upgrader.address);
    await f.darkPool
      .connect(f.upgrader)
      .setAssetPolicy(await policy.getAddress());
    const roundTrip = async (out: bigint, back: bigint) =>
      f.send(
        await f.spend({
          value: out,
          data: adaptorData([inAddr], [back]),
          cores: [
            {
              partial: await partialNote(freshWord()),
              asset: inAddr,
              minValue: 1n,
            },
          ],
        }),
      );

    await roundTrip(4_000n, 3_000n);
    expect(await f.token.balanceOf(f.pool)).to.equal(9_000n);
    await roundTrip(4_000n, 5_000n);
    expect(await f.token.balanceOf(f.pool)).to.equal(10_000n);
    await expect(roundTrip(4_000n, 4_001n))
      .to.be.revertedWithCustomError(policy, "EntryCapExceeded")
      .withArgs(inAddr, 10_000n, 10_001n, 4_001n);
    expect(await f.token.balanceOf(f.pool)).to.equal(10_000n);
  });

  it("may complete one core again in a later spend: a second leaf at its own index", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const partial = await partialNote(freshWord());
    const mk = () =>
      f.spend({
        value: 1n,
        data: adaptorData([outAddr], [9n]),
        cores: [{ partial, asset: outAddr, minValue: 1n }],
      });
    const [first] = completions(
      f.darkPool,
      (await (await f.send(await mk())).wait())!,
    );
    const [second] = completions(
      f.darkPool,
      (await (await f.send(await mk())).wait())!,
    );
    expect(second.core).to.equal(first.core);
    expect(second.leafIndex).to.not.equal(first.leafIndex);
  });
});

describe("DarkPool: an adaptor spend that completes more than one core", function () {
  async function twoCores(
    f: Awaited<ReturnType<typeof fixture>>,
    answer = ANSWER,
  ) {
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    return f.spend({
      value: 500n,
      data: adaptorData([outAddr, inAddr], [400n, 120n], "0x", answer),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
        {
          partial: await partialNote(freshWord()),
          asset: inAddr,
          minValue: 0n,
        },
      ],
    });
  }

  async function twoAddressToken(f: Awaited<ReturnType<typeof fixture>>) {
    const two = (await (
      await ethers.getContractFactory("MockTwoAddressERC20")
    ).deploy()) as unknown as MockTwoAddressERC20;
    const main = await two.getAddress();
    const second = await two.secondEntry();
    await two.mint(f.admin.address, 1_000n);
    await two.approve(f.pool, 1_000n);
    await f.darkPool.deposit(
      "0x",
      await depositStatement(f.darkPool, main, 1_000n),
      OPEN_CONTEXT,
    );
    await two.mint(f.adaptorAddr, 10_000n);
    const bothAddresses = async () =>
      f.spend({
        value: 1n,
        data: adaptorData([main], [400n]),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: main,
            minValue: 400n,
          },
          {
            partial: await partialNote(freshWord()),
            asset: second,
            minValue: 400n,
          },
        ],
      });
    return { two, main, second, bothAddresses };
  }

  it("is refused while the pool has no asset policy, before the adaptor runs", async function () {
    const f = await loadFixture(fixture);
    await expect(f.send(await twoCores(f)))
      .to.be.revertedWithCustomError(f.darkPool, "CompletionNeedsAssetPolicy")
      .withArgs(2n);
    await expect(f.send(await twoCores(f, "0xdeadbeef")))
      .to.be.revertedWithCustomError(f.darkPool, "CompletionNeedsAssetPolicy")
      .withArgs(2n);
    await installEntryPolicy(f.darkPool, f.upgrader, [
      await f.token.getAddress(),
      await f.tokenOut.getAddress(),
    ]);
    await expect(f.send(await twoCores(f, "0xdeadbeef")))
      .to.be.revertedWithCustomError(f.darkPool, "AdaptorRejectedSpend")
      .withArgs(f.adaptorAddr);
  });

  it("is refused under a denylist policy, also when only one core gains; with no gain it makes no leaf", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    const policy = await installEntryPolicy(
      f.darkPool,
      f.upgrader,
      [outAddr, inAddr],
      ENTRY_MODE.denylist,
    );
    await expect(f.send(await twoCores(f)))
      .to.be.revertedWithCustomError(policy, "CompletionNeedsAllowlist")
      .withArgs(2n);
    const oneGain = await f.spend({
      value: 50n,
      data: adaptorData([outAddr], [50n]),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 50n,
        },
        {
          partial: await partialNote(freshWord()),
          asset: inAddr,
          minValue: 0n,
        },
      ],
    });
    await expect(f.send(oneGain))
      .to.be.revertedWithCustomError(policy, "CompletionNeedsAllowlist")
      .withArgs(2n);
    const noGain = await f.spend({
      value: 5n,
      data: adaptorData([], []),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 0n,
        },
        {
          partial: await partialNote(freshWord()),
          asset: inAddr,
          minValue: 0n,
        },
      ],
    });
    expect(
      completions(f.darkPool, (await (await f.send(noGain)).wait())!),
    ).to.deep.equal([]);
  });

  it("completes under an allowlist that lists every returned asset, and is refused for one that is not listed", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const inAddr = await f.token.getAddress();
    const policy = await installEntryPolicy(f.darkPool, f.upgrader, [inAddr]);
    await expect(f.send(await twoCores(f)))
      .to.be.revertedWithCustomError(policy, "EntryNotAllowlisted")
      .withArgs(outAddr);
    await policy.allowAsset(outAddr);
    const done = completions(
      f.darkPool,
      (await (await f.send(await twoCores(f))).wait())!,
    );
    expect(done.length).to.equal(2);
  });

  it("one core still completes with no policy and under a denylist", async function () {
    const f = await loadFixture(fixture);
    const outAddr = await f.tokenOut.getAddress();
    const one = async () =>
      f.spend({
        value: 10n,
        data: adaptorData([outAddr], [9n]),
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 9n,
          },
        ],
      });
    await f.send(await one());
    await installEntryPolicy(f.darkPool, f.upgrader, [], ENTRY_MODE.denylist);
    await f.send(await one());
  });

  it("a token that answers at two addresses is never counted for both: no policy, denylist, one address listed", async function () {
    const f = await loadFixture(fixture);
    const t = await twoAddressToken(f);
    expect(
      await (
        await ethers.getContractAt("MockSecondEntryPoint", t.second)
      ).balanceOf(f.pool),
    ).to.equal(1_000n);

    await expect(f.send(await t.bothAddresses()))
      .to.be.revertedWithCustomError(f.darkPool, "CompletionNeedsAssetPolicy")
      .withArgs(2n);

    const denylist = await installEntryPolicy(
      f.darkPool,
      f.upgrader,
      [],
      ENTRY_MODE.denylist,
    );
    await expect(f.send(await t.bothAddresses()))
      .to.be.revertedWithCustomError(denylist, "CompletionNeedsAllowlist")
      .withArgs(2n);

    const allowlist = await installEntryPolicy(f.darkPool, f.upgrader, [
      await f.token.getAddress(),
      t.main,
    ]);
    await expect(f.send(await t.bothAddresses()))
      .to.be.revertedWithCustomError(allowlist, "EntryNotAllowlisted")
      .withArgs(t.second);
    expect(await t.two.balanceOf(f.pool)).to.equal(1_000n);
  });

  it("a token that answers at two addresses completes one core for one return", async function () {
    const f = await loadFixture(fixture);
    const t = await twoAddressToken(f);
    for (const [asset, held] of [
      [t.main, 1_400n],
      [t.second, 1_800n],
    ] as const) {
      const partial = await partialNote(freshWord());
      const s = await f.spend({
        value: 1n,
        data: adaptorData([t.main], [400n]),
        cores: [{ partial, asset, minValue: 400n }],
      });
      const done = completions(f.darkPool, (await (await f.send(s)).wait())!);
      expect(done.map((d) => d.leaf)).to.deep.equal([
        await leafOf(partial.core, assetId(asset, f.chainId), 400n),
      ]);
      expect(await t.two.balanceOf(f.pool)).to.equal(held);
    }
  });

  it("holds the reentrancy lock for a deposit at the other address of the returned token", async function () {
    const f = await loadFixture(fixture);
    const t = await twoAddressToken(f);
    const depositCall = f.darkPool.interface.encodeFunctionData("deposit", [
      "0x",
      await depositStatement(f.darkPool, t.main, 400n),
      OPEN_CONTEXT,
    ]);
    const s = await f.spend({
      value: 1n,
      data: adaptorData([], [], depositCall),
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: t.second,
          minValue: 400n,
        },
      ],
    });
    await expect(f.send(s)).to.be.revertedWithCustomError(
      f.darkPool,
      "ReentrancyGuardReentrantCall",
    );
  });
});

describe("UniswapAdaptor as an adaptor spend target (mock router)", function () {
  const deadline = async () =>
    BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 600n;

  it("exact input: the swap output completes the bound core", async function () {
    const f = await loadFixture(fixture);
    const inAddr = await f.token.getAddress();
    const outAddr = await f.tokenOut.getAddress();
    const partial = await partialNote(freshWord());
    const data = encodeUniswapCall(
      {
        type: SwapType.ExactInputSingle,
        assetIn: inAddr,
        assetOut: outAddr,
        fee: 3000,
        amountOutMin: 400n,
      },
      await deadline(),
    );
    const s = await f.spend({
      value: 400n,
      data,
      target: f.uniswapAddr,
      cores: [{ partial, asset: outAddr, minValue: 400n }],
    });
    const [done] = completions(f.darkPool, (await (await f.send(s)).wait())!);
    expect(done.leaf).to.equal(
      await leafOf(partial.core, assetId(outAddr, f.chainId), 400n),
    );
    expect(await f.token.balanceOf(f.uniswapAddr)).to.equal(0n);
    expect(await f.tokenOut.balanceOf(f.uniswapAddr)).to.equal(0n);
  });

  it("exact output: the output and the unspent input each complete their core", async function () {
    const f = await loadFixture(listedFixture);
    const inAddr = await f.token.getAddress();
    const outAddr = await f.tokenOut.getAddress();
    const out = await partialNote(freshWord());
    const change = await partialNote(freshWord());
    const data = encodeUniswapCall(
      {
        type: SwapType.ExactOutputSingle,
        assetIn: inAddr,
        assetOut: outAddr,
        fee: 3000,
        amountOut: 300n,
        amountInMaximum: 500n,
      },
      await deadline(),
    );
    const s = await f.spend({
      value: 500n,
      data,
      target: f.uniswapAddr,
      cores: [
        { partial: out, asset: outAddr, minValue: 300n },
        { partial: change, asset: inAddr, minValue: 0n },
      ],
    });
    const done = completions(f.darkPool, (await (await f.send(s)).wait())!);
    expect(done.map((d) => d.leaf)).to.deep.equal([
      await leafOf(out.core, assetId(outAddr, f.chainId), 300n),
      await leafOf(change.core, assetId(inAddr, f.chainId), 200n),
    ]);
  });

  it("refuses a lapsed or too distant deadline, and any caller but the pool", async function () {
    const f = await loadFixture(fixture);
    const inAddr = await f.token.getAddress();
    const outAddr = await f.tokenOut.getAddress();
    const params = {
      type: SwapType.ExactInputSingle as const,
      assetIn: inAddr,
      assetOut: outAddr,
      fee: 3000,
      amountOutMin: 1n,
    };
    const now = (await deadline()) - 600n;
    for (const [when, error] of [
      [now, "IntentExpired"],
      [now + 3600n + 600n, "DeadlineTooFar"],
    ] as const) {
      const s = await f.spend({
        value: 10n,
        data: encodeUniswapCall(params, when),
        target: f.uniswapAddr,
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
        ],
      });
      await expect(f.send(s)).to.be.revertedWithCustomError(f.uniswap, error);
    }
    await expect(
      f.uniswap.onAdaptorSpend(
        inAddr,
        1n,
        encodeUniswapCall(params, await deadline()),
      ),
    ).to.be.revertedWithCustomError(f.uniswap, "NotTheDarkPool");
  });

  it("refuses an exact-input swap with no slippage bound, single hop or path", async function () {
    const f = await loadFixture(fixture);
    const inAddr = await f.token.getAddress();
    const outAddr = await f.tokenOut.getAddress();
    const when = await deadline();
    for (const data of [
      encodeUniswapCall(
        {
          type: SwapType.ExactInputSingle,
          assetIn: inAddr,
          assetOut: outAddr,
          fee: 3000,
          amountOutMin: 0n,
        },
        when,
      ),
      encodeUniswapCall(
        {
          type: SwapType.ExactInput,
          path: ethers.solidityPacked(
            ["address", "uint24", "address"],
            [inAddr, 3000, outAddr],
          ),
          amountOutMin: 0n,
        },
        when,
      ),
    ]) {
      const s = await f.spend({
        value: 10n,
        data,
        target: f.uniswapAddr,
        cores: [
          {
            partial: await partialNote(freshWord()),
            asset: outAddr,
            minValue: 1n,
          },
        ],
      });
      await expect(f.send(s)).to.be.revertedWithCustomError(
        f.uniswap,
        "ZeroSlippageBound",
      );
    }
  });
});

// Uniswap v3 as published: the factory, pool, router and position manager bytecode of the @uniswap npm artifacts,
// deployed on the local chain with three pools at price 1, so the adaptor's four swap kinds run against the router
// they are written for.
const FEE_TIER = 3000;
const FULL_RANGE_TICK = 887_220;
const PRICE_ONE_X96 = 1n << 96n;
const LIQUIDITY = 10n ** 24n;
/** PoolAddress.POOL_INIT_CODE_HASH of v3-periphery: the router finds pools by this hash of the pool's creation code. */
const POOL_INIT_CODE_HASH =
  "0xe34f199b19b2b4f47f68442619d555527d244f78a3297ea89325f843f87b8b54";

async function uniswapFixture() {
  const f = await listedFixture();
  const [deployer] = await ethers.getSigners();
  await unlimitedOutflow(
    f.darkPool,
    await f.token.getAddress(),
    f.upgrader.address,
  );
  const deploy = async (
    artifact: { abi: unknown[]; bytecode: string },
    ...args: unknown[]
  ) => {
    const contract = await new ethers.ContractFactory(
      artifact.abi as InterfaceAbi,
      artifact.bytecode,
      deployer,
    ).deploy(...args);
    await contract.waitForDeployment();
    return contract;
  };
  expect(ethers.keccak256(UniswapV3Pool.bytecode)).to.equal(
    POOL_INIT_CODE_HASH,
  );
  const weth = await (await ethers.getContractFactory("MockWETH9")).deploy();
  const factory = await deploy(UniswapV3Factory);
  const router = await deploy(
    SwapRouter,
    await factory.getAddress(),
    await weth.getAddress(),
  );
  const positions = await deploy(
    NonfungiblePositionManager,
    await factory.getAddress(),
    await weth.getAddress(),
    ethers.ZeroAddress,
  );
  const mid = (await (
    await ethers.getContractFactory("MockERC20")
  ).deploy("Mid", "MID", 18)) as unknown as MockERC20;
  const positionsAddr = await positions.getAddress();
  const when =
    BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 3_600n;
  for (const [a, b] of [
    [f.token, f.tokenOut],
    [f.token, mid],
    [mid, f.tokenOut],
  ]) {
    const pair = [await a.getAddress(), await b.getAddress()].sort((x, y) =>
      BigInt(x) < BigInt(y) ? -1 : 1,
    );
    for (const t of [a, b]) {
      await t.mint(deployer.address, LIQUIDITY);
      await t.connect(deployer).approve(positionsAddr, LIQUIDITY);
    }
    await (
      await positions.getFunction("createAndInitializePoolIfNecessary")(
        pair[0],
        pair[1],
        FEE_TIER,
        PRICE_ONE_X96,
      )
    ).wait();
    await (
      await positions.getFunction("mint")({
        token0: pair[0],
        token1: pair[1],
        fee: FEE_TIER,
        tickLower: -FULL_RANGE_TICK,
        tickUpper: FULL_RANGE_TICK,
        amount0Desired: LIQUIDITY,
        amount1Desired: LIQUIDITY,
        amount0Min: 0n,
        amount1Min: 0n,
        recipient: deployer.address,
        deadline: when,
      })
    ).wait();
  }
  const uniswap = await (
    await ethers.getContractFactory("UniswapAdaptor")
  ).deploy(f.pool, await router.getAddress());
  return {
    ...f,
    uniswap,
    uniswapAddr: await uniswap.getAddress(),
    router,
    mid,
  };
}

describe("UniswapAdaptor against the published Uniswap v3 router", function () {
  const deadline = async () =>
    BigInt((await ethers.provider.getBlock("latest"))!.timestamp) + 600n;
  const IN = 4_000n;
  /** At price 1 with deep liquidity a swap loses the 0.3% fee per hop and a rounding unit or two. */
  const afterFee = (amount: bigint, hops: bigint) =>
    amount - (amount * 3n * hops) / 1_000n - 2n * hops;

  type F = Awaited<ReturnType<typeof uniswapFixture>>;

  async function swapIn(
    f: F,
    data: string,
    minOut: bigint,
  ): Promise<{ out: bigint; leaf: bigint; expected: bigint }> {
    const outAddr = await f.tokenOut.getAddress();
    const partial = await partialNote(freshWord());
    const s = await f.spend({
      value: IN,
      data,
      target: f.uniswapAddr,
      cores: [{ partial, asset: outAddr, minValue: minOut }],
    });
    const before = await f.tokenOut.balanceOf(f.pool);
    const [done] = completions(f.darkPool, (await (await f.send(s)).wait())!);
    const out = (await f.tokenOut.balanceOf(f.pool)) - before;
    expect(await f.token.balanceOf(f.uniswapAddr)).to.equal(0n);
    expect(await f.tokenOut.balanceOf(f.uniswapAddr)).to.equal(0n);
    expect(
      await f.token.allowance(f.uniswapAddr, await f.router.getAddress()),
    ).to.equal(0n);
    return {
      out,
      leaf: done.leaf,
      expected: await leafOf(partial.core, assetId(outAddr, f.chainId), out),
    };
  }

  it("exact input, one hop: the router's output completes the bound core", async function () {
    const f = await loadFixture(uniswapFixture);
    const min = afterFee(IN, 1n);
    const { out, leaf, expected } = await swapIn(
      f,
      encodeUniswapCall(
        {
          type: SwapType.ExactInputSingle,
          assetIn: await f.token.getAddress(),
          assetOut: await f.tokenOut.getAddress(),
          fee: FEE_TIER,
          amountOutMin: min,
        },
        await deadline(),
      ),
      min,
    );
    expect(out).to.be.greaterThanOrEqual(min);
    expect(out).to.be.lessThan(IN);
    expect(leaf).to.equal(expected);
  });

  it("exact input over a two-hop path", async function () {
    const f = await loadFixture(uniswapFixture);
    const min = afterFee(IN, 2n);
    const { out, leaf, expected } = await swapIn(
      f,
      encodeUniswapCall(
        {
          type: SwapType.ExactInput,
          path: encodePath(
            [
              await f.token.getAddress(),
              await f.mid.getAddress(),
              await f.tokenOut.getAddress(),
            ],
            [FEE_TIER, FEE_TIER],
          ),
          amountOutMin: min,
        },
        await deadline(),
      ),
      min,
    );
    expect(out).to.be.greaterThanOrEqual(min);
    expect(out).to.be.lessThan(afterFee(IN, 1n) + 2n);
    expect(leaf).to.equal(expected);
  });

  for (const hops of [1n, 2n]) {
    it(`exact output over ${hops} hop(s): the output and the unspent input each complete their core`, async function () {
      const f = await loadFixture(uniswapFixture);
      const inAddr = await f.token.getAddress();
      const outAddr = await f.tokenOut.getAddress();
      const OUT = 3_000n;
      const out = await partialNote(freshWord());
      const change = await partialNote(freshWord());
      const data = encodeUniswapCall(
        hops === 1n
          ? {
              type: SwapType.ExactOutputSingle,
              assetIn: inAddr,
              assetOut: outAddr,
              fee: FEE_TIER,
              amountOut: OUT,
              amountInMaximum: IN,
            }
          : {
              type: SwapType.ExactOutput,
              path: encodePath(
                [outAddr, await f.mid.getAddress(), inAddr],
                [FEE_TIER, FEE_TIER],
              ),
              amountOut: OUT,
              amountInMaximum: IN,
            },
        await deadline(),
      );
      const s = await f.spend({
        value: IN,
        data,
        target: f.uniswapAddr,
        cores: [
          { partial: out, asset: outAddr, minValue: OUT },
          { partial: change, asset: inAddr, minValue: 0n },
        ],
      });
      const inBefore = await f.token.balanceOf(f.pool);
      const done = completions(f.darkPool, (await (await f.send(s)).wait())!);
      const spent = inBefore - (await f.token.balanceOf(f.pool));
      expect(spent).to.be.greaterThan(OUT);
      expect(afterFee(spent, hops)).to.be.lessThanOrEqual(OUT);
      expect(done.map((d) => d.leaf)).to.deep.equal([
        await leafOf(out.core, assetId(outAddr, f.chainId), OUT),
        await leafOf(change.core, assetId(inAddr, f.chainId), IN - spent),
      ]);
      expect(await f.token.balanceOf(f.uniswapAddr)).to.equal(0n);
      expect(
        await f.token.allowance(f.uniswapAddr, await f.router.getAddress()),
      ).to.equal(0n);
    });
  }

  it("the router's own slippage refusal reverts the whole spend, and the note stays unspent", async function () {
    const f = await loadFixture(uniswapFixture);
    const outAddr = await f.tokenOut.getAddress();
    const s = await f.spend({
      value: IN,
      data: encodeUniswapCall(
        {
          type: SwapType.ExactInputSingle,
          assetIn: await f.token.getAddress(),
          assetOut: outAddr,
          fee: FEE_TIER,
          amountOutMin: IN,
        },
        await deadline(),
      ),
      target: f.uniswapAddr,
      cores: [
        {
          partial: await partialNote(freshWord()),
          asset: outAddr,
          minValue: 1n,
        },
      ],
    });
    await expect(f.send(s)).to.be.revertedWith("Too little received");
    expect(await f.darkPool.isNullifierSpent(s.pi[8])).to.equal(false);
  });
});
