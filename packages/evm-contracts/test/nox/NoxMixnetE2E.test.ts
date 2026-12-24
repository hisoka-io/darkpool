import { expect } from "chai";
import { ethers } from "hardhat";
import type { JsonRpcProvider, Result, TransactionReceipt } from "ethers";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  buildBundle,
  bundleActionGasLimit,
  type BundleCall,
  encodeBundleExecute,
  howlCheckpointAction,
  howlPaymentGasLimit,
  HOWL_PAYMENT_PROFILE,
  howlPairedFrameGas,
  howlPaymentSource,
  type HowlPaymentSource,
  type PairedAction,
  pairedPoolAction,
} from "@hisoka/adaptors";
import { SeedRoot } from "@hisoka/wallets/keys";
import { assetId } from "@hisoka/wallets/note";
import {
  type AccountSigner,
  type ClientProvider,
  HowlWallet,
  type WalletProgress,
} from "@hisoka/wallet-runtime/client";
import { type OwnedNote, WITHDRAW_WORDS } from "@hisoka/wallets/tx";
import type {
  BundleExecutor,
  DarkPool,
  HowlPaymentAdapter,
  Keystore,
  MockERC20,
  MockTarget,
  NoxEntryPoint,
  NoxRewardPool,
} from "../../typechain-types";
import type {
  meshExits as MeshExits,
  MeshOptions,
  MeshResult,
} from "../../../nox-transport/src/paid";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { callsOf, frameGiven, gasFrames } from "../helpers/noxStack";
import { PoolWallet, type Proven } from "../helpers/poolWallet";

// A wallet pays a Nox exit from a private note to land an action it only proved: the quote request, the signed
// calldata and the reads of the settlement travel through three real Nox nodes, and the exit sends the transaction.
// Before the calldata enters the mesh the wallet simulates it at an RPC endpoint of its own choice (the preflight,
// here the local chain), so that endpoint sees both proofs and both nullifiers first. Run by run_mixnet_e2e.sh.

interface PaidMesh {
  readonly topologyUrl: string;
  readonly exit: string;
  readonly chainId: bigint;
  readonly rpcUrl: string;
  readonly entryPoint: string;
  readonly paymentAdapter: string;
  readonly rewardPool: string;
  readonly feeAsset: string;
}

interface Deployment {
  readonly startBlock: number;
  readonly darkPool: string;
  readonly keystore: string;
  readonly noxRegistry: string;
}

type PaidResult =
  | {
      readonly status: "settled";
      readonly executionId: string;
      readonly exit: string;
      readonly exitFee: bigint;
      readonly networkFee: bigint;
      readonly transactionHash: string;
      readonly blockNumber: bigint;
      readonly maximumTransactionGas: bigint;
      readonly timings: Readonly<Record<string, number>>;
    }
  | {
      readonly status: "paid-action-failed";
      readonly transactionHash: string;
      readonly blockNumber: bigint;
      readonly detail?: string;
    }
  | { readonly status: "dry-run"; readonly detail?: string }
  | {
      readonly status: "unknown";
      readonly executionId: string | null;
      readonly validUntilUnix: bigint | null;
      readonly detail: string;
    }
  | {
      readonly status: "not-paid";
      readonly stage: Extract<MeshResult, { status: "not-paid" }>["stage"];
      readonly code: string;
      readonly detail: string;
    };

/** `result` as a refusal: where it stopped and why. */
function refusalOf(result: PaidResult): { stage: string; code: string } {
  if (result.status !== "not-paid")
    throw new Error(`expected a refusal, got ${result.status}`);
  return { stage: result.stage, code: result.code };
}

/** A quote an exit signed, as the SDK hands it from `requestPaidQuote` to `submitPaidTransaction`. */
interface IssuedQuote {
  readonly quote: {
    readonly clientIntentId: Uint8Array;
    readonly paymentGasLimit: Uint8Array;
    readonly actionGasLimit: Uint8Array;
  };
}

type SubmitOutcome =
  | { readonly status: "submitted" }
  | { readonly status: "rejected"; readonly code: string };

/** The `NoxClient` methods `executePaid` uses. */
interface PaidExecutionClient {
  selectPaidExit(options?: object): object;
  requestPaidQuote(request: object, exit: object): Promise<object>;
  submitPaidTransaction(
    issued: IssuedQuote,
    calldata: Uint8Array,
  ): Promise<SubmitOutcome>;
  rpcCall(method: string, params: unknown, options?: object): Promise<unknown>;
}

interface PaidClient extends PaidExecutionClient {
  disconnect(): void;
}

interface SimulatedCall {
  readonly from?: string;
  readonly to: string;
  readonly data: string;
}

interface PaidChainReader {
  call(tx: SimulatedCall, block: bigint | "latest"): Promise<string>;
  estimateGas(tx: SimulatedCall): Promise<bigint>;
}

/** What this suite uses of @hisoka-io/nox-client. */
interface NoxSdk {
  readonly NoxClient: {
    connect(config: {
      readonly seeds: readonly string[];
      readonly ethRpcUrl: string;
      readonly registryAddress: string;
      readonly powDifficulty: number;
      readonly timeoutMs: number;
      readonly surbsPerRequest: number;
    }): Promise<PaidClient>;
  };
  rpcChainReader(
    send: (method: string, params: unknown[]) => Promise<unknown>,
  ): PaidChainReader;
  executePaid(
    client: PaidExecutionClient,
    options: {
      readonly chainId: bigint;
      readonly entryPoint: string;
      readonly action: {
        readonly target: string;
        readonly data: Uint8Array;
        readonly gasLimit: bigint;
      };
      readonly payment: HowlPaymentSource;
      readonly maxTotalFee: bigint;
      readonly intentSalt: Uint8Array;
      readonly preflight: PaidChainReader;
      readonly pending?: MeshOptions<PaidChainReader>["pending"];
    },
  ): Promise<PaidResult>;
}

function record(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`${what} must be an object`);
  return value as Record<string, unknown>;
}

function text(
  from: Record<string, unknown>,
  key: string,
  what: string,
): string {
  const value = from[key];
  if (typeof value !== "string" || value.length === 0)
    throw new Error(`${what}.${key} must be a non-empty string`);
  return value;
}

function count(
  from: Record<string, unknown>,
  key: string,
  what: string,
): number {
  const value = from[key];
  if (typeof value !== "number" || !Number.isSafeInteger(value))
    throw new Error(`${what}.${key} must be a safe integer`);
  return value;
}

function readMesh(path: string): PaidMesh {
  const mesh = record(JSON.parse(readFileSync(path, "utf8")), "mesh");
  const urls = mesh["topology_urls"];
  if (!Array.isArray(urls) || typeof urls[0] !== "string")
    throw new Error("mesh.topology_urls must name a topology URL");
  if (!urls[0].endsWith("/topology"))
    throw new Error(`topology URL must end with /topology: ${urls[0]}`);
  return {
    topologyUrl: urls[0].slice(0, -"/topology".length),
    exit: ethers.getAddress(
      text(
        record(mesh["selected_exit"], "mesh.selected_exit"),
        "address",
        "selected_exit",
      ),
    ),
    chainId: BigInt(count(mesh, "chain_id", "mesh")),
    rpcUrl: text(mesh, "rpc_url", "mesh"),
    entryPoint: ethers.getAddress(text(mesh, "entry_point_address", "mesh")),
    paymentAdapter: ethers.getAddress(
      text(mesh, "payment_adapter_address", "mesh"),
    ),
    rewardPool: ethers.getAddress(text(mesh, "reward_pool_address", "mesh")),
    feeAsset: ethers.getAddress(text(mesh, "fee_asset_address", "mesh")),
  };
}

function readDeployment(path: string): Deployment {
  const d = record(JSON.parse(readFileSync(path, "utf8")), "deployment");
  const contracts = record(d["contracts"], "deployment.contracts");
  return {
    startBlock: count(
      record(d["meta"], "deployment.meta"),
      "startBlock",
      "meta",
    ),
    darkPool: text(contracts, "darkPool", "contracts"),
    keystore: text(contracts, "keystore", "contracts"),
    noxRegistry: text(contracts, "noxRegistry", "contracts"),
  };
}

/** The wallet's side of the mesh, from the build of `@hisoka/nox-transport`: an ES module, which this package is not. */
async function loadMeshExits(): Promise<typeof MeshExits> {
  const url = pathToFileURL(
    resolve(__dirname, "../../../nox-transport/dist/paid.js"),
  ).href;
  return ((await import(url)) as { meshExits: typeof MeshExits }).meshExits;
}

async function loadSdk(root: string): Promise<NoxSdk> {
  const url = pathToFileURL(
    resolve(root, "packages/nox-client/dist/index.js"),
  ).href;
  const loaded = record(await import(url), `Nox SDK at ${url}`);
  for (const name of ["NoxClient", "rpcChainReader", "executePaid"])
    if (typeof loaded[name] !== "function")
      throw new Error(`Nox SDK at ${url} does not export ${name}`);
  return loaded as unknown as NoxSdk;
}

const USER = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const PAYEE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
/** Phrases of the wallets that open the shipped client. */
const VISITOR =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const FRIEND =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const FEE_NOTE_VALUE = ethers.parseEther("1000");
/** Gas for the mock target's one event and its echoed string. */
const GENERIC_ACTION_GAS = 100_000n;

const b32 = (v: bigint): string => ethers.toBeHex(v, 32);

describe("Nox paid mesh: a private note pays an exit to land a proven pool action", function () {
  this.timeout(900_000);

  let mesh: PaidMesh;
  let sdk: NoxSdk;
  let client: PaidClient;
  let chain: JsonRpcProvider;
  let preflight: PaidChainReader;
  let recording: PaidExecutionClient;
  /** What went to the exit, and what the preflight simulated, in order. */
  const submissions: { issued: IssuedQuote; calldata: Uint8Array }[] = [];
  const simulated: SimulatedCall[] = [];
  let pool: DarkPool;
  let token: MockERC20;
  let entryPoint: NoxEntryPoint;
  let adapter: HowlPaymentAdapter;
  let rewardPool: NoxRewardPool;
  let wallet: PoolWallet;
  let payee: PoolWallet;
  let asset: bigint;
  let deployment: Deployment;

  before(async function () {
    const meshPath = process.env["MESH_INFO_PATH"];
    const deploymentPath = process.env["DEPLOYMENT_RECORD_PATH"];
    const sdkRoot = process.env["NOX_SDK_DIR"];
    if (!meshPath || !deploymentPath || !sdkRoot) {
      if (process.env["REQUIRE_NOX_MESH"] === "1")
        throw new Error(
          "the paid mesh needs MESH_INFO_PATH, DEPLOYMENT_RECORD_PATH and NOX_SDK_DIR",
        );
      this.skip();
    }
    mesh = readMesh(meshPath);
    deployment = readDeployment(deploymentPath);
    const timeoutMs = Number(process.env["NOX_E2E_TIMEOUT_MS"] ?? "120000");
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0)
      throw new Error("NOX_E2E_TIMEOUT_MS must be a positive safe integer");
    expect(mesh.chainId).to.equal((await ethers.provider.getNetwork()).chainId);

    pool = (await ethers.getContractAt(
      "DarkPool",
      deployment.darkPool,
    )) as unknown as DarkPool;
    token = (await ethers.getContractAt(
      "MockERC20",
      mesh.feeAsset,
    )) as unknown as MockERC20;
    entryPoint = (await ethers.getContractAt(
      "NoxEntryPoint",
      mesh.entryPoint,
    )) as unknown as NoxEntryPoint;
    adapter = (await ethers.getContractAt(
      "HowlPaymentAdapter",
      mesh.paymentAdapter,
    )) as unknown as HowlPaymentAdapter;
    rewardPool = (await ethers.getContractAt(
      "NoxRewardPool",
      mesh.rewardPool,
    )) as unknown as NoxRewardPool;
    expect(await adapter.DARK_POOL()).to.equal(await pool.getAddress());
    expect(await adapter.ENTRY_POINT()).to.equal(mesh.entryPoint);
    asset = assetId(BigInt(mesh.feeAsset), mesh.chainId);
    const site = {
      pool,
      keystore: (await ethers.getContractAt(
        "Keystore",
        deployment.keystore,
      )) as unknown as Keystore,
      chainId: mesh.chainId,
      startBlock: deployment.startBlock,
    };
    wallet = await PoolWallet.open(USER, site);
    payee = await PoolWallet.open(PAYEE, site);

    chain = new ethers.JsonRpcProvider(mesh.rpcUrl);
    sdk = await loadSdk(sdkRoot);
    const ownEndpoint = sdk.rpcChainReader((method, params) =>
      chain.send(method, params),
    );
    preflight = {
      call: (tx, block) => {
        simulated.push(tx);
        return ownEndpoint.call(tx, block);
      },
      estimateGas: (tx) => {
        simulated.push(tx);
        return ownEndpoint.estimateGas(tx);
      },
    };
    client = await sdk.NoxClient.connect({
      seeds: [mesh.topologyUrl],
      ethRpcUrl: mesh.rpcUrl,
      registryAddress: deployment.noxRegistry,
      powDifficulty: 0,
      timeoutMs,
      surbsPerRequest: 10,
    });
    recording = {
      selectPaidExit: (options) => client.selectPaidExit(options),
      requestPaidQuote: (request, exit) =>
        client.requestPaidQuote(request, exit),
      submitPaidTransaction: (issued, calldata) => {
        submissions.push({ issued, calldata });
        return client.submitPaidTransaction(issued, calldata);
      },
      rpcCall: (method, params, options) =>
        client.rpcCall(method, params, options),
    };
  });

  after(function () {
    client?.disconnect();
    chain?.destroy();
  });

  async function note(value: bigint): Promise<OwnedNote> {
    const [holder] = await ethers.getSigners();
    return wallet.deposit(holder, asset, value);
  }

  interface Paying {
    readonly source: HowlPaymentSource;
    readonly action: ReturnType<typeof howlCheckpointAction>;
    readonly intentSalt: Uint8Array;
    readonly fees: Proven[];
    readonly feeNullifier: bigint;
  }

  /** How a payment's gas limit is sized beyond the profile's own figures. */
  interface Sizing {
    /** The traced frame of a paired action the profile holds no figure for. */
    readonly pairedFrameGas?: bigint;
    /** Sizes the tree allowance for the pool's leaf count at the quote instead of a full tree. */
    readonly byLeafCount?: boolean;
    /** The EntryPoint's own action in place of the pool's checkpoint. */
    readonly action?: Paying["action"];
  }

  async function paying(
    paired: PairedAction,
    feeNote: OwnedNote,
    sizing: Sizing = {},
  ): Promise<Paying> {
    const fees: Proven[] = [];
    const feeNullifier = await wallet.nullifierOf(feeNote);
    const leafCount = await pool.getNextLeafIndex();
    return {
      fees,
      feeNullifier,
      intentSalt: ethers.randomBytes(32),
      action:
        sizing.action ??
        howlCheckpointAction(await pool.getAddress(), leafCount),
      source: howlPaymentSource({
        ...(sizing.pairedFrameGas === undefined
          ? {}
          : { pairedFrameGas: sizing.pairedFrameGas }),
        ...(sizing.byLeafCount === true ? { leafCount } : {}),
        chainId: mesh.chainId,
        pool: await pool.getAddress(),
        adapter: mesh.paymentAdapter,
        feeAsset: mesh.feeAsset,
        feeNoteNullifier: b32(feeNullifier),
        feeNoteValue: feeNote.note.value,
        paired,
        proveFeeWithdraw: async (request) => {
          const fee = await wallet.proveFee(
            feeNote,
            request.amount,
            request.adapter,
            request.paired,
          );
          fees.push(fee);
          return fee;
        },
      }),
    };
  }

  async function execute(p: Paying): Promise<PaidResult> {
    // The fee is proven after the quote, against a root saved before it; the exit stamps validAfter with the latest
    // block's time, so a quiet chain would shorten the quote.
    await wallet.view();
    await chain.send("evm_mine", []);
    return sdk.executePaid(recording, {
      chainId: mesh.chainId,
      entryPoint: mesh.entryPoint,
      action: p.action,
      payment: p.source,
      maxTotalFee: FEE_NOTE_VALUE,
      intentSalt: p.intentSalt,
      preflight,
    });
  }

  /** The gas of the one call from `from` to `to` as anvil's call tracer reports it. */
  async function tracedCallGas(
    hash: string,
    from: string,
    to: string,
  ): Promise<bigint> {
    const pending = [
      record(
        await chain.send("debug_traceTransaction", [
          hash,
          { tracer: "callTracer" },
        ]),
        "call trace",
      ),
    ];
    const found: bigint[] = [];
    for (let f = pending.pop(); f !== undefined; f = pending.pop()) {
      if (
        typeof f["to"] === "string" &&
        ethers.getAddress(f["to"]) === to &&
        typeof f["from"] === "string" &&
        ethers.getAddress(f["from"]) === from
      )
        found.push(BigInt(text(f, "gasUsed", "call frame")));
      const calls = f["calls"];
      if (Array.isArray(calls))
        pending.push(...calls.map((c) => record(c, "call frame")));
    }
    if (found.length !== 1)
      throw new Error(
        `expected one call from ${from} to ${to}, found ${found.length}`,
      );
    return found[0];
  }

  /** Pays for `paired` through the mesh and checks the settlement the chain shows. */
  async function pay(
    label: string,
    paired: PairedAction,
    feeNote: OwnedNote,
    sizing: Sizing = {},
  ): Promise<{ receipt: TransactionReceipt; fee: Proven; paying: Paying }> {
    const p = await paying(paired, feeNote, sizing);
    const sent = submissions.length;
    const exitCredit = await rewardPool.claimableExit(mesh.exit, mesh.feeAsset);
    const exitNonce = await chain.getTransactionCount(mesh.exit, "latest");
    const result = await execute(p);
    if (result.status !== "settled")
      throw new Error(
        `executePaid ${label}: ${result.status} ${result.status === "not-paid" ? `${result.stage} ${result.code}` : ""} ${result.detail ?? ""}`,
      );
    expect(result.exit).to.equal(mesh.exit);
    const receipt = await chain.getTransactionReceipt(result.transactionHash);
    if (receipt === null) throw new Error(`${label}: no receipt`);
    expect(receipt.status).to.equal(1);
    expect(receipt.from).to.equal(mesh.exit);
    expect(receipt.to).to.equal(mesh.entryPoint);
    expect(receipt.gasUsed).to.be.lessThan(result.maximumTransactionGas);

    // The wallet reads the receipt back through the mesh, from the exit's endpoint.
    const anonymous = record(
      await client.rpcCall("eth_getTransactionReceipt", [
        result.transactionHash,
      ]),
      "receipt read through the mesh",
    );
    expect(text(anonymous, "transactionHash", "receipt")).to.equal(
      result.transactionHash,
    );
    expect(text(anonymous, "status", "receipt")).to.equal("0x1");
    expect(ethers.getAddress(text(anonymous, "from", "receipt"))).to.equal(
      mesh.exit,
    );
    expect(ethers.getAddress(text(anonymous, "to", "receipt"))).to.equal(
      mesh.entryPoint,
    );

    // One submission reached the exit; a second one of the same signed quote is refused and sends nothing.
    expect(submissions).to.have.length(sent + 1);
    const { issued, calldata } = submissions[sent];
    const duplicate = await client.submitPaidTransaction(issued, calldata);
    expect(duplicate).to.include({
      status: "rejected",
      code: "DuplicateExecution",
    });
    expect(await chain.getTransactionCount(mesh.exit, "latest")).to.equal(
      exitNonce + 1,
    );
    expect(p.fees).to.have.length(1);
    const fee = p.fees[0];
    expect(BigInt(fee.publicInputs[WITHDRAW_WORDS.value])).to.equal(
      result.exitFee + result.networkFee,
    );
    expect(await pool.isNullifierSpent(b32(p.feeNullifier))).to.equal(true);
    expect(await rewardPool.claimableExit(mesh.exit, mesh.feeAsset)).to.equal(
      exitCredit + result.exitFee,
    );
    expect(await token.balanceOf(mesh.paymentAdapter)).to.equal(0n);
    expect(await token.balanceOf(mesh.entryPoint)).to.equal(0n);
    expect(
      await token.allowance(mesh.paymentAdapter, await pool.getAddress()),
    ).to.equal(0n);
    expect(await token.allowance(mesh.entryPoint, mesh.rewardPool)).to.equal(
      0n,
    );
    const sandboxAddress = await entryPoint.predictSandbox(
      ethers.hexlify(issued.quote.clientIntentId),
    );
    const sandbox = await ethers.getContractAt(
      "NoxExecutionSandbox",
      sandboxAddress,
    );
    expect(await sandbox.finalized()).to.equal(true);
    expect(await token.balanceOf(sandboxAddress)).to.equal(0n);
    expect(await chain.getBalance(sandboxAddress)).to.equal(0n);
    expect(await token.allowance(sandboxAddress, p.action.target)).to.equal(0n);
    if (sizing.action === undefined)
      expect((await pool.latestCheckpoint())[1]).to.equal(
        await pool.getNextLeafIndex(),
      );
    const settled = receipt.logs
      .map((l) => entryPoint.interface.parseLog(l))
      .find((l) => l?.name === "PaidExecutionSettled");
    expect(settled?.args.executionId).to.equal(result.executionId);
    expect(settled?.args.paymentId).to.equal(
      ethers.hexlify(p.source.paymentId),
    );
    expect(settled?.args.actionSuccess).to.equal(true);

    const payFrame = frameGiven(
      await gasFrames(result.transactionHash),
      p.source.gasLimit,
    );
    const [pairedFrame] = callsOf(payFrame);
    // The second reading of the opcode trace, and each frame under the limit the exit signed for it.
    expect(payFrame.gasUsed).to.equal(
      await tracedCallGas(
        result.transactionHash,
        mesh.entryPoint,
        mesh.paymentAdapter,
      ),
    );
    const actionGas = await tracedCallGas(
      result.transactionHash,
      sandboxAddress,
      ethers.getAddress(p.action.target),
    );
    const paymentGasLimit = ethers.toBigInt(issued.quote.paymentGasLimit);
    const actionGasLimit = ethers.toBigInt(issued.quote.actionGasLimit);
    expect(paymentGasLimit).to.equal(p.source.gasLimit);
    expect(actionGasLimit).to.equal(p.action.gasLimit);
    expect(payFrame.gasUsed).to.be.lessThan(paymentGasLimit);
    expect(actionGas).to.be.lessThan(actionGasLimit);
    console.log(
      `[gas] case=${label} leaves=${await pool.getNextLeafIndex()} payment=${payFrame.gasUsed}` +
        ` paired=${pairedFrame.gasUsed} action=${actionGas} total=${receipt.gasUsed}` +
        ` cap=${result.maximumTransactionGas} paymentLimit=${paymentGasLimit} actionLimit=${actionGasLimit}` +
        ` fee=${result.exitFee + result.networkFee}`,
    );
    console.log(
      `[time] case=${label} ${Object.entries(result.timings)
        .map(([stage, ms]) => `${stage}=${ms}ms`)
        .join(" ")}`,
    );
    return { receipt, fee, paying: p };
  }

  it("a private send the wallet only proved lands, paid from another note, and a repeat pays nothing more", async function () {
    const sendNote = await note(ethers.parseEther("5"));
    const feeNote = await note(FEE_NOTE_VALUE);
    const send = await wallet.proveTransfer(
      sendNote,
      payee.own,
      ethers.parseEther("2"),
      mesh.paymentAdapter,
    );
    const paired = pairedPoolAction(
      await pool.getAddress(),
      pool.interface.encodeFunctionData("privateTransfer", [
        send.proof,
        send.publicInputs,
        send.context,
      ]),
    );
    const leaves = await pool.getNextLeafIndex();
    const {
      receipt,
      fee,
      paying: p,
    } = await pay("howl-send", paired, feeNote, { byLeafCount: true });
    // Sized for this tree, the limit the exit prices its fee on is well below the one that holds at every index.
    expect(p.source.gasLimit).to.equal(
      howlPaymentGasLimit(
        HOWL_PAYMENT_PROFILE,
        howlPairedFrameGas(HOWL_PAYMENT_PROFILE, paired.call),
        leaves,
      ),
    );
    expect(p.source.gasLimit).to.be.lessThan(
      howlPaymentGasLimit(
        HOWL_PAYMENT_PROFILE,
        howlPairedFrameGas(HOWL_PAYMENT_PROFILE, paired.call),
      ),
    );
    expect(await pool.isNullifierSpent(b32(send.nullifiers[0]))).to.equal(true);
    expect(await wallet.leafIndexIn(receipt, send.leaves[0])).to.equal(leaves);
    expect(await wallet.leafIndexIn(receipt, send.leaves[1])).to.equal(
      leaves + 1n,
    );
    expect(await wallet.leafIndexIn(receipt, fee.leaves[0])).to.equal(
      leaves + 2n,
    );

    const exitNonce = await chain.getTransactionCount(mesh.exit, "latest");
    const again = await execute(p);
    expect(again.status).to.equal("settled");
    if (again.status !== "settled")
      throw new Error("the repeat did not resume");
    expect(again.transactionHash).to.equal(receipt.hash);
    expect(p.fees).to.have.length(1);
    expect(await chain.getTransactionCount(mesh.exit, "latest")).to.equal(
      exitNonce,
    );
  });

  it("a withdraw the wallet only proved pays its recipient, and the user's own account sends nothing", async function () {
    const [holder] = await ethers.getSigners();
    const spend = await note(ethers.parseEther("3"));
    const feeNote = await note(FEE_NOTE_VALUE);
    const recipient = ethers.Wallet.createRandom().address;
    const withdraw = await wallet.proveWithdraw(
      spend,
      ethers.parseEther("1"),
      recipient,
      ethers.ZeroHash,
      mesh.paymentAdapter,
    );
    const paired = pairedPoolAction(
      await pool.getAddress(),
      pool.interface.encodeFunctionData("withdraw", [
        withdraw.proof,
        withdraw.publicInputs,
        withdraw.context,
        ethers.ZeroHash,
      ]),
    );
    const holderNonce = await chain.getTransactionCount(holder.address);
    const exitNative = await chain.getBalance(mesh.exit);
    await pay("howl-withdraw", paired, feeNote);
    expect(await token.balanceOf(recipient)).to.equal(ethers.parseEther("1"));
    expect(await pool.isNullifierSpent(b32(withdraw.nullifiers[0]))).to.equal(
      true,
    );
    expect(await chain.getTransactionCount(holder.address)).to.equal(
      holderNonce,
    );
    expect(await chain.getBalance(mesh.exit)).to.be.lessThan(exitNative);
  });

  it("a note-funded bundle the wallet only proved runs as the paired action", async function () {
    const [holder] = await ethers.getSigners();
    const poolAddress = await pool.getAddress();
    const executor = (await (
      await ethers.getContractFactory("BundleExecutor", holder)
    ).deploy(poolAddress)) as unknown as BundleExecutor;
    await executor.waitForDeployment();
    const executorAddress = await executor.getAddress();
    const target = (await (
      await ethers.getContractFactory("MockTarget", holder)
    ).deploy()) as unknown as MockTarget;
    await target.waitForDeployment();
    const targetAddress = await target.getAddress();
    const carol = ethers.Wallet.createRandom().address;
    const dave = ethers.Wallet.createRandom().address;
    const bundleValue = ethers.parseEther("10");
    const firstShare = ethers.parseEther("6");
    const bound = (to: string, data: string): BundleCall => ({
      target: to,
      data,
      value: 0n,
      requireSuccess: true,
      approveToken: ethers.ZeroAddress,
      approveAmount: 0n,
      gasLimit: 100_000n,
      returnDataLimit: 32n,
    });
    const block = await chain.getBlock("latest");
    if (block === null) throw new Error("no latest block");
    const bundle = buildBundle(
      {
        chainId: mesh.chainId,
        executor: executorAddress,
        darkPool: poolAddress,
      },
      [
        bound(
          mesh.feeAsset,
          token.interface.encodeFunctionData("transfer", [carol, firstShare]),
        ),
        bound(
          mesh.feeAsset,
          token.interface.encodeFunctionData("transfer", [
            dave,
            bundleValue - firstShare,
          ]),
        ),
        bound(
          targetAddress,
          target.interface.encodeFunctionData("successFn", ["paid bundle"]),
        ),
      ],
      BigInt(block.timestamp) + 600n,
      [mesh.feeAsset],
      [carol, dave],
    );
    expect(
      await executor.intentHashOf(
        bundle.boundCalls,
        bundle.deadline,
        bundle.trackedAssets,
        bundle.recipients,
      ),
    ).to.equal(bundle.intentHash.toBigInt());

    const funds = await note(bundleValue + 1n);
    const feeNote = await note(FEE_NOTE_VALUE);
    const pull = await wallet.proveWithdraw(
      funds,
      bundleValue,
      executorAddress,
      bundle.intentHash.toString(),
      executorAddress,
    );
    const call = encodeBundleExecute(bundle, pull);
    expect(call).to.equal(
      executor.interface.encodeFunctionData("execute", [
        pull.proof,
        pull.publicInputs,
        pull.context,
        bundle.boundCalls,
        bundle.deadline,
        bundle.trackedAssets,
        bundle.recipients,
      ]),
    );
    const paired = pairedPoolAction(executorAddress, call);
    expect(paired.key).to.equal(pull.nullifiers[0]);
    expect(paired.boundHash).to.equal(pull.boundParamsHash);

    const holderNonce = await chain.getTransactionCount(holder.address);
    const leaves = await pool.getNextLeafIndex();
    const { receipt, fee } = await pay("howl-bundle", paired, feeNote, {
      pairedFrameGas: bundleActionGasLimit(bundle),
      byLeafCount: true,
    });
    expect(await chain.getTransactionCount(holder.address)).to.equal(
      holderNonce,
    );
    expect(await token.balanceOf(carol)).to.equal(firstShare);
    expect(await token.balanceOf(dave)).to.equal(bundleValue - firstShare);
    expect(await token.balanceOf(executorAddress)).to.equal(0n);
    for (const spender of [mesh.feeAsset, targetAddress, carol, dave])
      expect(await token.allowance(executorAddress, spender)).to.equal(0n);
    const executorLogs = receipt.logs
      .filter((l) => l.address === executorAddress)
      .map((l) => executor.interface.parseLog(l));
    expect(executorLogs.map((l) => l?.name)).to.eql([
      "CallExecuted",
      "CallExecuted",
      "CallExecuted",
      "BundleExecuted",
    ]);
    expect(executorLogs.slice(0, 3).map((l) => l?.args.index)).to.eql([
      0n,
      1n,
      2n,
    ]);
    expect(executorLogs[3]?.args.nullifier).to.equal(b32(pull.nullifiers[0]));
    expect(executorLogs[3]?.args.intentHash).to.equal(
      bundle.intentHash.toBigInt(),
    );
    expect(executorLogs[3]?.args.callCount).to.equal(3n);
    const called = receipt.logs
      .filter((l) => l.address === targetAddress)
      .map((l) => target.interface.parseLog(l));
    expect(called.map((l) => l?.args.message)).to.eql(["paid bundle"]);
    expect(await pool.isNullifierSpent(b32(pull.nullifiers[0]))).to.equal(true);
    // The bundle's change, then the fee's.
    expect(await wallet.leafIndexIn(receipt, pull.leaves[0])).to.equal(leaves);
    expect(await wallet.leafIndexIn(receipt, fee.leaves[0])).to.equal(
      leaves + 1n,
    );
  });

  it("pays nothing for an action that spends the fee note or a note already spent, and the fee note then pays for another", async function () {
    const only = await note(FEE_NOTE_VALUE);
    const spendsFeeNote = await wallet.proveWithdraw(
      only,
      1n,
      ethers.Wallet.createRandom().address,
      ethers.ZeroHash,
    );
    const exitNonce = await chain.getTransactionCount(mesh.exit, "latest");
    const selfPaid = await paying(
      pairedPoolAction(
        await pool.getAddress(),
        pool.interface.encodeFunctionData("withdraw", [
          spendsFeeNote.proof,
          spendsFeeNote.publicInputs,
          spendsFeeNote.context,
          ethers.ZeroHash,
        ]),
      ),
      only,
    );
    expect(() => selfPaid.source.checkAction(selfPaid.action)).to.throw(
      /Paired action spends the fee note/,
    );
    const refused = refusalOf(await execute(selfPaid));
    expect(refused).to.eql({ stage: "precheck", code: "ACTION_REFUSED" });
    expect(selfPaid.fees).to.have.length(0);

    const spent = await note(ethers.parseEther("2"));
    const once = await wallet.proveWithdraw(
      spent,
      1n,
      ethers.Wallet.createRandom().address,
      ethers.ZeroHash,
    );
    const call = pool.interface.encodeFunctionData("withdraw", [
      once.proof,
      once.publicInputs,
      once.context,
      ethers.ZeroHash,
    ]);
    const [holder] = await ethers.getSigners();
    await (await holder.sendTransaction({ to: pool, data: call })).wait();
    const late = await paying(
      pairedPoolAction(await pool.getAddress(), call),
      only,
    );
    const sent = submissions.length;
    const simulations = simulated.length;
    const stale = refusalOf(await execute(late));
    expect(stale).to.eql({ stage: "preflight", code: "SIMULATION_FAILED" });
    expect(late.fees).to.have.length(1);
    expect(submissions).to.have.length(sent);
    expect(await pool.isNullifierSpent(b32(late.feeNullifier))).to.equal(false);
    expect(await chain.getTransactionCount(mesh.exit, "latest")).to.equal(
      exitNonce,
    );

    // The EntryPoint drops the payment's revert data, so the cause is read one frame down: the payment the preflight
    // simulated, replayed at the adapter, fails in its paired action on the spent nullifier.
    const refusedCall = simulated[simulated.length - 1];
    expect(simulated.length).to.be.greaterThan(simulations);
    expect(ethers.getAddress(refusedCall.to)).to.equal(mesh.entryPoint);
    const executed = entryPoint.interface.decodeFunctionData(
      "execute",
      refusedCall.data,
    );
    const quote = (executed[0] as Result).toObject() as {
      paymentId: string;
      feeAsset: string;
      exitFee: bigint;
      networkFee: bigint;
    };
    let payRevert: unknown;
    await chain
      .call({
        from: mesh.entryPoint,
        to: mesh.paymentAdapter,
        data: adapter.interface.encodeFunctionData("pay", [
          await chain.call({
            to: mesh.entryPoint,
            data: new ethers.Interface(
              entryPoint.interface.fragments,
            ).encodeFunctionData("executionId", [quote]),
          }),
          quote.paymentId,
          quote.feeAsset,
          quote.exitFee + quote.networkFee,
          executed[4] as string,
        ]),
      })
      .catch((e: unknown) => (payRevert = e));
    const payData = record(payRevert, "payment revert")["data"];
    if (typeof payData !== "string")
      throw new Error("the replayed payment did not revert with data");
    const pairedFailure = adapter.interface.parseError(payData);
    expect(pairedFailure?.name).to.equal("PairedActionFailed");
    expect(
      pool.interface.parseError(pairedFailure?.args.reason as string)?.name,
    ).to.equal("NullifierAlreadySpent");
    console.log(
      `[refusal] case=howl-refusals precheck=${refused.code} preflight=${stale.code} cause=NullifierAlreadySpent`,
    );

    // Neither refusal touched the fee note: it pays for a fresh action, here with a call of the wallet's choice to
    // another contract as the EntryPoint's own action.
    const target = (await (
      await ethers.getContractFactory("MockTarget", holder)
    ).deploy()) as unknown as MockTarget;
    await target.waitForDeployment();
    const targetAddress = await target.getAddress();
    const fresh = await wallet.proveWithdraw(
      await note(ethers.parseEther("2")),
      1n,
      ethers.Wallet.createRandom().address,
      ethers.ZeroHash,
      mesh.paymentAdapter,
    );
    const { receipt } = await pay(
      "howl-after-refusal",
      pairedPoolAction(
        await pool.getAddress(),
        pool.interface.encodeFunctionData("withdraw", [
          fresh.proof,
          fresh.publicInputs,
          fresh.context,
          ethers.ZeroHash,
        ]),
      ),
      only,
      {
        action: {
          target: targetAddress,
          data: ethers.getBytes(
            target.interface.encodeFunctionData("successFn", ["paid call"]),
          ),
          gasLimit: GENERIC_ACTION_GAS,
        },
      },
    );
    expect(await pool.isNullifierSpent(b32(fresh.nullifiers[0]))).to.equal(
      true,
    );
    const called = receipt.logs
      .filter((l) => l.address === targetAddress)
      .map((l) => target.interface.parseLog(l));
    expect(called.map((l) => l?.args.message)).to.eql(["paid call"]);
  });

  it("the wallet's call with a fee settles through the mesh: it names the fee first, and its account sends nothing", async function () {
    const [holder, anyone] = await ethers.getSigners();
    const told: WalletProgress[] = [];
    const meshExits = await loadMeshExits();
    const open = async (phrase: string) =>
      HowlWallet.open({
        provider: ethers.provider as unknown as ClientProvider,
        signer: holder as unknown as AccountSigner,
        config: {
          chainId: mesh.chainId,
          pool: await pool.getAddress(),
          keystore: deployment.keystore,
          startBlock: deployment.startBlock,
        },
        tokens: [{ symbol: "FEE", address: mesh.feeAsset, decimals: 18 }],
        seed: await SeedRoot.fromMnemonic(phrase),
        prover: LOCAL_PROVER,
        paid: {
          exits: meshExits({
            executePaid: (c: PaidExecutionClient, options) =>
              sdk.executePaid(c, options),
            client: recording,
            chainId: mesh.chainId,
            entryPoint: mesh.entryPoint,
            preflight,
          }),
          adapter: mesh.paymentAdapter,
          feeToken: mesh.feeAsset,
        },
        logSpan: 10_000,
        receiptPollMs: 100,
        receiptTimeoutMs: 30_000,
        log: () => undefined,
        progress: (at) => told.push(at),
      });
    const visitor = await open(VISITOR);
    const friend = await open(FRIEND);
    await visitor.shield("FEE", ethers.parseEther("5"));
    await visitor.shield("FEE", FEE_NOTE_VALUE);
    // By another account: the visitor's own saves no root for a paid action.
    await (await pool.connect(anyone).checkpoint()).wait();
    const held = (await visitor.balance()).tokens[0].total;
    const holderNonce = await chain.getTransactionCount(holder.address);
    const submitted = submissions.length;

    const { fee, max } = await visitor.estimateFee("pay");
    expect(submissions).to.have.length(submitted);
    const sent = await visitor.payWithFee(
      "FEE",
      ethers.parseEther("2"),
      await friend.newAddress(),
      max,
    );
    expect(submissions).to.have.length(submitted + 1);
    expect(sent.fee > 0n && sent.fee <= max).to.equal(true);
    expect(told).to.deep.include({
      step: "fee",
      token: mesh.feeAsset,
      amount: sent.fee,
    });
    const receipt = await chain.getTransactionReceipt(sent.txHash);
    expect(receipt?.from).to.equal(mesh.exit);
    expect(await chain.getTransactionCount(holder.address)).to.equal(
      holderNonce,
    );
    expect((await friend.balance()).tokens[0].total).to.equal(
      ethers.parseEther("2"),
    );
    expect((await visitor.balance()).tokens[0].total).to.equal(
      held - ethers.parseEther("2") - sent.fee,
    );
    console.log(
      `[wallet] estimate=${fee} max=${max} fee=${sent.fee} steps=${told.map((t) => t.step).join(",")}`,
    );
  });
});
