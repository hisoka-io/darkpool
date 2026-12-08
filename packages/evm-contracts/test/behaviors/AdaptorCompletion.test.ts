import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import type { ContractTransactionReceipt } from "ethers";
import {
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  NoteDecryptError,
  completionActionParams,
  ecdhX,
  encryptWords,
  fixedBase,
  leafOf,
  mintPsi,
  noteCore,
  openNote,
  pointFromX,
  postingActionParams,
  selfPlaintext,
  type CoreBound,
  type Note,
} from "@hisoka/wallets/note";
import type {
  DarkPool,
  MockERC20,
  ScriptedAdaptor,
} from "../../typechain-types";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { SwapType, encodeUniswapCall } from "@hisoka/adaptors";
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

// The stubbed pool's compliance key is 7*G, so a test holding c = 7 decrypts what compliance decrypts.
const COMPLIANCE_SECRET = 7n;
const ANSWER = ethers.id("onAdaptorSpend(address,uint256,bytes)").slice(0, 10);
const abi = ethers.AbiCoder.defaultAbiCoder();
const TWO_POW_128 = 1n << 128n;

interface Partial {
  note: Note;
  core: bigint;
  ephX: bigint;
  ciphertext: bigint[];
}

/** A partial note to `owner` under compliance key c*G: asset and value zero, keyed by its core. */
async function partialNote(owner: bigint): Promise<Partial> {
  const c = await fixedBase(COMPLIANCE_SECRET);
  const eph = freshWord() % (1n << 250n);
  const minted = await mintPsi(eph, c);
  const note: Note = {
    noteVersion: NOTE_VERSION,
    assetId: 0n,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value: 0n,
    owner,
    psi: minted.leafPsi,
    parents: 0n,
    cMintX: c.x,
  };
  const core = await noteCore(note);
  const ciphertext = await encryptWords(
    minted.cek,
    { core },
    selfPlaintext(note, freshWord()),
  );
  return { note, core, ephX: minted.ephX, ciphertext };
}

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

function completions(pool: DarkPool, receipt: ContractTransactionReceipt) {
  const parsed = receipt.logs
    .map((l) => {
      try {
        return pool.interface.parseLog(l);
      } catch {
        return null;
      }
    })
    .filter((e) => e !== null);
  const notes = new Map<bigint, { leaf: bigint; ephX: bigint; ct: bigint[] }>();
  for (const e of parsed)
    if (e.name === "NewNote")
      notes.set(e.args.leafIndex, {
        leaf: BigInt(e.args.commitment),
        ephX: e.args.ephemeralPK_x,
        ct: e.args.packedCiphertext.map((w: string) => BigInt(w)),
      });
  return parsed
    .filter((e) => e.name === "NoteCompleted")
    .map((e) => ({
      leafIndex: e.args.leafIndex as bigint,
      core: BigInt(e.args.core),
      ...notes.get(e.args.leafIndex)!,
    }));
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
    const f = await loadFixture(fixture);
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
    const f = await loadFixture(fixture);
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
    const room = await f.darkPool.hatchRemaining(inAddr);
    await f.send(await mk());
    expect(await f.darkPool.hatchRemaining(inAddr)).to.equal(room - 10n);
    await f.darkPool.connect(f.hardPauser).hardPause();
    await expect(f.send(await mk())).to.be.revertedWithCustomError(
      f.darkPool,
      "HardPauseActive",
    );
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
    const f = await loadFixture(fixture);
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
});
